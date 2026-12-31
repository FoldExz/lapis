import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from experiments.benchmarks import eval_protocol as ep, eval_stats as es  # noqa: E402


def _legacy_protocol() -> dict:
    return {
        "output_root": "experiments/results/final_eval_r2",
        "protected_output_dirs": [
            "experiments/results/final_eval",
            "experiments/results/final_eval_r1",
        ],
        "standards_and_gates": {
            "rfc9411_sustain_min_s": 300.0,
            "rfc9411_sampling_interval_max_s": 2.0,
            "sampling_interval_s": 1.0,
            "rfc9411_rx_gap_max_pct": 5.0,
            "v5_block_ttl_s": 30.0,
            "recovery_min_margin_s": 15.0,
            "recovery_s": 60.0,
            "warmup_min_s": 25.0,
            "warmup_max_s": 90.0,
            "v5_warmup_min_pop_obs": 128,
            "require_ml_ready": True,
            "require_zero_gen_miss_in_stage0": True,
        },
        "statistics": {
            "alpha": 0.05,
            "min_n_wilcoxon_two_sided": 6,
            "recommended_n_holm_multi_engine": 10,
            "shuffle_engines_per_repeat": True,
            "bootstrap_resamples": 100,
        },
        "stage0_preflight": {
            "enabled": True,
            "smoke_pps": 50000,
            "smoke_sustain_s": 60.0,
            "smoke_recovery_s": 60.0,
            "smoke_repeats": 1,
            "seed_base": 9001,
            "smoke_engines": ["none", "lapis-two-tier-rule"],
        },
        "pillar1_ml": {
            "parity_script": "ml/pipelines/macro/verify_parity.py",
            "parity_args": ["--kernel"],
            "gate0_script": "ml/pipelines/micro/micro_loda_falsify.py",
            "ablation_script": "ml/pipelines/micro/ablation_sensitivity.py",
        },
        "pillar2_network_3vm": {
            "topology": "3vm_inline_xdp",
            "ip_mode": "disjoint",
            "disjoint_ips": 4096,
            "nfq_queues": 2,
            "nfq_fail_open": False,
            "campaigns": {
                "N1_clean_baseline": {
                    "runner": "experiments/benchmarks/live_ablation.py",
                    "out_subdir": "p2_n1_clean_baseline",
                    "scenarios": ["s3_benign_stress"],
                    "engines": ["none", "lapis-two-tier-rule"],
                    "repeats": 10,
                    "seed_base": 9101,
                    "sustain_s": 300.0,
                    "recovery_s": 60.0,
                    "statistical_mode": "confirmatory_wilcoxon_holm",
                },
                "N2_matched_load_multi_attack": {
                    "runner": "experiments/benchmarks/multi_attack_bench.py",
                    "out_subdir": "p2_n2_matched_load_50k",
                    "pps": 50000,
                    "sustain_s": 300.0,
                    "warmup_s": 25.0,
                    "max_warmup_s": 90.0,
                    "recovery_s": 60.0,
                    "repeats": 10,
                    "seed_base": 9201,
                    "morph_min_s": 5.0,
                    "morph_max_s": 10.0,
                    "ip_rot_min_s": 0.3,
                    "ip_rot_max_s": 1.8,
                    "primary_engines": ["none", "lapis-two-tier-rule", "xdpfw"],
                    "extended_engines": [],
                    "use_extended_engines": False,
                    "statistical_mode": "confirmatory_wilcoxon_holm",
                },
                "N3_breaking_point_sweep": {
                    "runner": "experiments/benchmarks/breaking_point.py",
                    "out_subdir": "p2_n3_breaking_point",
                    "profile": "mix",
                    "pps_list": [50000, 100000],
                    "sustain_s": 60.0,
                    "recovery_s": 60.0,
                    "msr_confirm_sustain_s": 300.0,
                    "msr_confirm_repeats": 3,
                    "msr_confirm_seed_base": 9351,
                    "msr_confirm_default_pps": 50000,
                    "msr_confirm_engines": ["none", "lapis-two-tier-rule"],
                    "warmup_s": 25.0,
                    "max_warmup_s": 90.0,
                    "repeats": 6,
                    "seed_base": 9301,
                    "engines": ["none", "lapis-two-tier-rule"],
                    "statistical_mode": "sweep_with_msr_confirmation",
                },
                "N4_tier2b_live_ablation": {
                    "runner": "experiments/benchmarks/live_ablation.py",
                    "out_subdir": "p2_n4_tier2b_ablation",
                    "scenarios": ["s1_lowrate_pulsing"],
                    "engines": ["lapis-two-tier-rule", "xdpfw"],
                    "repeats": 10,
                    "seed_base": 9401,
                    "sustain_s": 300.0,
                    "recovery_s": 60.0,
                    "statistical_mode": "confirmatory_wilcoxon_holm",
                },
            }
        },
        "pillar3_host_2vm": {
            "status": "ready",
            "runner": "experiments/benchmarks/compare_host_2vm.py",
            "security_scenarios_runner": "experiments/benchmarks/host_2vm_security_scenarios.py",
            "out_subdir": "p3_host_2vm_abi15",
            "baseline_s": 25.0,
            "campaigns": {
                "H1_host_clean_and_egress": {
                    "pps": 0,
                    "sustain_s": 300.0,
                    "recovery_s": 60.0,
                    "repeats": 6,
                    "seed_base": 9501,
                    "engines": ["none", "lapis-two-tier-rule"],
                },
                "H2_H3_host_under_attack_and_mgmt": {
                    "pps": 50000,
                    "sustain_s": 300.0,
                    "recovery_s": 60.0,
                    "repeats": 10,
                    "seed_base": 9601,
                    "engines": ["none", "lapis-two-tier-rule"],
                },
            },
        },
    }


class TestEvalProtocol(unittest.TestCase):
    def test_eval_stats_matches_legacy_reference_engine(self):
        cfg = ep.load_protocol()
        cfg["statistics"]["bootstrap_resamples"] = 10
        rows = [
            {"engine": "lapis-v5-twotier", "seed": 1, "l3_attack_reduction_pct": 99.0},
            {"engine": "other-engine", "seed": 1, "l3_attack_reduction_pct": 90.0},
        ]

        result = es.compare_engines(
            rows, "lapis-two-tier-rule", "l3_attack_reduction_pct", cfg
        )

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["ref_engine"], "lapis-two-tier-rule")
        self.assertEqual(result[0]["n_paired"], 1)

    def test_compare_engines_refuses_silent_pair_loss(self):
        # Audit F16: rows without the metric (e.g. failed runs) must not silently shrink n.
        cfg = ep.load_protocol()
        cfg["statistics"]["bootstrap_resamples"] = 10
        rows = [{"engine": "lapis-two-tier-rule", "seed": s, "l3_attack_reduction_pct": 99.0} for s in (1, 2, 3)]
        rows += [{"engine": "xdpfw", "seed": 1, "l3_attack_reduction_pct": 90.0},
                 {"engine": "xdpfw", "seed": 2, "l3_attack_reduction_pct": None},
                 {"engine": "xdpfw", "seed": 3, "l3_attack_reduction_pct": None}]
        res = es.compare_engines(rows, "lapis-two-tier-rule", "l3_attack_reduction_pct", cfg)
        self.assertEqual((res[0]["n_paired"], res[0]["rows_missing_metric"]["cmp"]), (1, 2))
        with self.assertRaisesRegex(ValueError, "expected 3"):
            es.compare_engines(rows, "lapis-two-tier-rule", "l3_attack_reduction_pct", cfg, expected_pairs=3)

    def test_default_protocol_is_valid(self):
        cfg = ep.load_protocol()
        self.assertEqual(ep.validate_protocol(cfg), [])
        self.assertEqual(ep.validate_protocol(_legacy_protocol()), [])

    def test_active_protocol_validation_not_bypassed(self):
        # B15: eval_protocol.validate_protocol() must delegate active protocol checks to manifest.validate_protocol()
        bad_repeats = copy.deepcopy(ep.load_protocol())
        bad_repeats["statistics"]["minimum_paired_repeats"] = 3
        errs = ep.validate_protocol(bad_repeats)
        self.assertTrue(errs, "mutated active protocol minimum_paired_repeats must be rejected")

        bad_recovery = copy.deepcopy(ep.load_protocol())
        bad_recovery["schedules"]["confirmatory"]["recovery_s"] = 10
        errs2 = ep.validate_protocol(bad_recovery)
        self.assertTrue(errs2, "mutated active protocol recovery_s must be rejected")

    def test_rejects_protected_output_dir(self):
        cfg = copy.deepcopy(_legacy_protocol())
        cfg["output_root"] = "experiments/results/final_eval_r1"
        errs = ep.validate_protocol(cfg)
        self.assertTrue(any("protected directory" in e for e in errs))

    def test_rejects_insufficient_recovery_margin(self):
        cfg = copy.deepcopy(_legacy_protocol())
        cfg["standards_and_gates"]["recovery_s"] = 30.0
        errs = ep.validate_protocol(cfg)
        self.assertTrue(any("block_ttl+margin" in e for e in errs))

    def test_rejects_underpowered_wilcoxon_and_holm(self):
        cfg = copy.deepcopy(_legacy_protocol())
        cfg["pillar2_network_3vm"]["campaigns"]["N2_matched_load_multi_attack"]["repeats"] = 6
        errs = ep.validate_protocol(cfg)
        self.assertTrue(any("Holm-Bonferroni" in e for e in errs))

        cfg["pillar2_network_3vm"]["campaigns"]["N2_matched_load_multi_attack"]["repeats"] = 3
        errs2 = ep.validate_protocol(cfg)
        self.assertTrue(any("min_n_wilcoxon_two_sided" in e for e in errs2))

    def test_rejects_short_sustain_on_steady_state(self):
        cfg = copy.deepcopy(_legacy_protocol())
        cfg["pillar2_network_3vm"]["campaigns"]["N4_tier2b_live_ablation"]["sustain_s"] = 60.0
        errs = ep.validate_protocol(cfg)
        self.assertTrue(any("rfc9411_sustain_min_s" in e for e in errs))

    def test_zero_hardcode_dynamic_config_override(self):
        cfg = copy.deepcopy(_legacy_protocol())
        cfg["output_root"] = "eval_results_custom_test"
        cfg["pillar2_network_3vm"]["campaigns"]["N2_matched_load_multi_attack"]["pps"] = 75000
        cfg["pillar2_network_3vm"]["campaigns"]["N2_matched_load_multi_attack"]["repeats"] = 12
        cfg["pillar2_network_3vm"]["campaigns"]["N2_matched_load_multi_attack"]["sustain_s"] = 360.0

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "custom.json"
            p.write_text(json.dumps(cfg), encoding="utf-8")
            loaded = ep.load_protocol(p)
            self.assertEqual(ep.validate_protocol(loaded), [])
            cmds = ep.build_stage_commands(loaded, "p2_n2", resume=True)
            self.assertEqual(len(cmds), 1)
            joined = " ".join(cmds[0])
            self.assertIn("--pps 75000", joined)
            self.assertIn("--repeats 12", joined)
            self.assertIn("--seconds 360.0", joined)
            self.assertIn("--require-ml-ready", joined)
            self.assertIn("--shuffle-engines", joined)
            self.assertIn("--resume", joined)
            self.assertIn("eval_results_custom_test/p2_n2_matched_load_50k", joined)

    def test_p3_2vm_is_safely_gated_when_not_ready_and_builds_when_ready(self):
        cfg = copy.deepcopy(_legacy_protocol())
        cmds = ep.build_stage_commands(cfg, "p3_2vm", resume=True)
        self.assertEqual(len(cmds), 2)
        self.assertIn("lapis-two-tier-rule", " ".join(cmds[0]))
        self.assertIn("--seconds 300", " ".join(cmds[0]))
        self.assertIn("--recovery-s 60", " ".join(cmds[0]))

        cfg["pillar3_host_2vm"]["status"] = "requires_abi15_runner_port"
        with self.assertRaises(RuntimeError):
            ep.build_stage_commands(cfg, "p3_2vm")

    def test_p2_n3_confirm_and_p1_ml_include_ablation_and_recovery(self):
        cfg = _legacy_protocol()
        p1_cmds = ep.build_stage_commands(cfg, "p1_ml")
        self.assertEqual(len(p1_cmds), 3)
        self.assertIn("ablation_sensitivity.py", " ".join(p1_cmds[2]))

        n3_c = ep.build_stage_commands(cfg, "p2_n3_confirm")
        self.assertEqual(len(n3_c), 1)
        joined = " ".join(n3_c[0])
        self.assertIn("--seconds 300.0", joined)
        self.assertIn("--recovery-s 60.0", joined)

    def test_verify_stage0_smoke_enforces_zero_miss_and_rx_gap(self):
        cfg = _legacy_protocol()
        with tempfile.TemporaryDirectory() as td:
            sdir = Path(td)
            (sdir / "multi5_summary.json").write_text(json.dumps([
                {"run_id": "r1", "benign_generator_miss": 0, "rx_gap_pct": 0.2, "ml_ready_gate_ok": True, "recovery": {"recovery_stuck_blocks": 0}},
                {"run_id": "r2", "benign_generator_miss": 0, "rx_gap_pct": 0.4, "ml_ready_gate_ok": True, "recovery": {"recovery_stuck_blocks": 0}},
            ]), encoding="utf-8")
            ok, reasons = ep.verify_stage0_smoke(cfg, smoke_dir=sdir)
            self.assertTrue(ok, reasons)

            (sdir / "multi5_summary.json").write_text(json.dumps([
                {"run_id": "r1", "benign_generator_miss": 2, "rx_gap_pct": 6.0, "ml_ready_gate_ok": False, "recovery": {"recovery_stuck_blocks": 1}},
            ]), encoding="utf-8")
            ok2, reasons2 = ep.verify_stage0_smoke(cfg, smoke_dir=sdir)
            self.assertFalse(ok2)
            self.assertGreaterEqual(len(reasons2), 4)

    def test_eval_stats_wilcoxon_holm_cliffs_delta(self):
        from experiments.benchmarks import eval_stats as es
        xs = [90.0, 92.0, 94.0, 96.0, 98.0, 100.0, 102.0, 104.0, 106.0, 108.0]
        ys = [10.0, 11.0, 12.0, 13.0, 14.0, 15.0, 16.0, 17.0, 18.0, 19.0]
        w, p = es.wilcoxon_signed_rank_two_sided(xs, ys)
        self.assertEqual(w, 0.0)
        self.assertLess(p, 0.005)
        self.assertEqual(es.cliffs_delta(xs, ys), 1.0)
        self.assertEqual(es.holm_bonferroni([0.00195, 0.03]), [0.0039, 0.03])
        # MATH-AUD-07: cliffs_delta respects TIE_TOLERANCE consistently with Wilcoxon.
        self.assertEqual(es.cliffs_delta([1.0 + 1e-15] * 5, [1.0] * 5), 0.0)

    def test_v5_engine_resolution(self):
        from experiments.benchmarks import engine_names as en
        canonical = en.normalize_lapis_engine_name("lapis-two-tier-rule")
        self.assertEqual(canonical, "lapis-two-tier-rule")
        with self.assertWarns(FutureWarning):
            legacy = en.normalize_lapis_engine_name("lapis-v5-twotier")
        self.assertEqual(legacy, "lapis-two-tier-rule")


if __name__ == "__main__":
    unittest.main()

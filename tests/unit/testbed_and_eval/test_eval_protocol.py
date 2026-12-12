import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from experiments.benchmarks import eval_protocol as ep, eval_stats as es  # noqa: E402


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

    def test_default_protocol_is_valid(self):
        cfg = ep.load_protocol()
        self.assertEqual(ep.validate_protocol(cfg), [])

    def test_rejects_protected_output_dir(self):
        cfg = copy.deepcopy(ep.load_protocol())
        cfg["output_root"] = "experiments/results/final_eval_r1"
        errs = ep.validate_protocol(cfg)
        self.assertTrue(any("protected directory" in e for e in errs))

    def test_rejects_insufficient_recovery_margin(self):
        cfg = copy.deepcopy(ep.load_protocol())
        cfg["standards_and_gates"]["recovery_s"] = 30.0
        errs = ep.validate_protocol(cfg)
        self.assertTrue(any("block_ttl+margin" in e for e in errs))

    def test_rejects_underpowered_wilcoxon_and_holm(self):
        cfg = copy.deepcopy(ep.load_protocol())
        cfg["pillar2_network_3vm"]["campaigns"]["N2_matched_load_multi_attack"]["repeats"] = 6
        errs = ep.validate_protocol(cfg)
        self.assertTrue(any("Holm-Bonferroni" in e for e in errs))

        cfg["pillar2_network_3vm"]["campaigns"]["N2_matched_load_multi_attack"]["repeats"] = 3
        errs2 = ep.validate_protocol(cfg)
        self.assertTrue(any("min_n_wilcoxon_two_sided" in e for e in errs2))

    def test_rejects_short_sustain_on_steady_state(self):
        cfg = copy.deepcopy(ep.load_protocol())
        cfg["pillar2_network_3vm"]["campaigns"]["N4_tier2b_live_ablation"]["sustain_s"] = 60.0
        errs = ep.validate_protocol(cfg)
        self.assertTrue(any("rfc9411_sustain_min_s" in e for e in errs))

    def test_zero_hardcode_dynamic_config_override(self):
        cfg = copy.deepcopy(ep.load_protocol())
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
        cfg = copy.deepcopy(ep.load_protocol())
        cmds = ep.build_stage_commands(cfg, "p3_2vm", resume=True)
        self.assertEqual(len(cmds), 2)
        self.assertIn("lapis-two-tier-rule", " ".join(cmds[0]))
        self.assertIn("--sustain-s 300", " ".join(cmds[0]))
        self.assertIn("--recovery-s 60", " ".join(cmds[0]))

        cfg["pillar3_host_2vm"]["status"] = "requires_abi15_runner_port"
        with self.assertRaises(RuntimeError):
            ep.build_stage_commands(cfg, "p3_2vm")

    def test_p2_n3_confirm_and_p1_ml_include_ablation_and_recovery(self):
        cfg = ep.load_protocol()
        p1_cmds = ep.build_stage_commands(cfg, "p1_ml")
        self.assertEqual(len(p1_cmds), 3)
        self.assertIn("ablation_sensitivity.py", " ".join(p1_cmds[2]))

        n3_c = ep.build_stage_commands(cfg, "p2_n3_confirm")
        self.assertEqual(len(n3_c), 1)
        joined = " ".join(n3_c[0])
        self.assertIn("--seconds 300.0", joined)
        self.assertIn("--recovery-s 60.0", joined)

    def test_verify_stage0_smoke_enforces_zero_miss_and_rx_gap(self):
        cfg = ep.load_protocol()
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

    def test_host_2vm_v5_engine_resolution(self):
        from experiments.benchmarks import compare_host_2vm as h2
        sp = h2.resolve_engine_spec("lapis-two-tier-rule")
        self.assertEqual(sp["profile"], "v5")
        self.assertEqual(sp["v5_mode"], "two-tier")
        self.assertEqual(sp["model"], "rule")
        with self.assertWarns(FutureWarning):
            legacy_sp = h2.resolve_engine_spec("lapis-v5-twotier")
        self.assertEqual(legacy_sp["name"], "lapis-two-tier-rule")


if __name__ == "__main__":
    unittest.main()

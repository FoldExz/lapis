import copy
import io
import json
import os
import stat
import subprocess
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from experiments.benchmarks import baselines, engine_names, eval_stats
from experiments.benchmarks.campaign import (
    live_exec,
    manifest,
    metrics as m,
    orchestrator,
    scenarios,
    traffic,
)
from experiments.benchmarks.campaign.traffic import VIP, probe_commands

_EXAMPLE_CONFIG_PATH = manifest.ROOT / "experiments" / "testbed" / "config.env.example"
_MODULE_PATCHES = []


def setUpModule():
    clean_env = {k: v for k, v in os.environ.items() if not k.startswith("LAPIS_") or k == "LAPIS_TEST_OUT"}
    for p in (
        patch.object(live_exec, "DEFAULT_CONFIG_PATH", _EXAMPLE_CONFIG_PATH),
        patch.dict(os.environ, clean_env, clear=True),
    ):
        p.start()
        _MODULE_PATCHES.append(p)


def tearDownModule():
    while _MODULE_PATCHES:
        _MODULE_PATCHES.pop().stop()


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.protocol = manifest.load_protocol()

    def test_catalog(self):
        p = self.protocol
        self.assertEqual(len(p["engines"]), 22)
        self.assertEqual(set(p["scenarios"]), manifest.SCENARIOS)
        self.assertEqual(set(p["profiles"]), {"smoke", "core", "extended", "soak"})
        self.assertEqual(p["scenarios"]["S4.4"]["acl_path"], "xdp.frags")
        self.assertEqual(p["scenarios"]["S6.2"]["variants"], ["0", "100", "512", "1024"])
        self.assertEqual(p["scenarios"]["S1.2"]["ipv6_minimum_frames"], {
            "64": "l3_only", "84": "udp_with_frame_id",
        })
        self.assertEqual(p["wire_max"]["finalist_s"], 600)

    def test_mutated_protocol_rejected(self):
        p = copy.deepcopy(self.protocol)
        p["engines"]["ebpf-firewall"]["capabilities"]["ipv6"] = True
        with self.assertRaisesRegex(ValueError, "capabilities"):
            manifest.validate_protocol(p)
        p = copy.deepcopy(self.protocol)
        p["profiles"]["smoke"]["runs"].pop()
        with self.assertRaisesRegex(ValueError, "18 runs"):
            manifest.validate_protocol(p)
        p = copy.deepcopy(self.protocol)
        p["schedules"]["confirmatory"]["sustain_s"] = 301
        with self.assertRaisesRegex(ValueError, "sustain"):
            manifest.validate_protocol(p)
        p = copy.deepcopy(self.protocol)
        p["profiles"]["core"]["batches"][0]["budget_hours"]["10"] = 99.0
        with self.assertRaisesRegex(ValueError, "budget_hours"):
            manifest.validate_protocol(p)
        p = copy.deepcopy(self.protocol)
        s31_batch = next(b for b in p["profiles"]["core"]["batches"] if b["scenarios"] == ["S3.1"])
        s31_batch["engines"].append("ebpf-firewall")
        s31_batch["budget_hours"]["10"] += 1.25
        with self.assertRaisesRegex(ValueError, "orphan stratum"):
            manifest.validate_protocol(p)

    def test_parallel_interface_fallback(self):
        expected_tracks, expected_supervised = manifest.engine_contract(self.protocol)
        expected_capabilities = manifest.capability_contract(self.protocol)
        tracks, supervised = expected_tracks.copy(), set(expected_supervised)
        with patch.object(manifest, "engine_names", object()), patch.object(manifest, "baselines", object()):
            manifest.validate_protocol(self.protocol)
            fallback_tracks, fallback_supervised = manifest.engine_contract(self.protocol)
            self.assertEqual(fallback_tracks, {k: v for k, v in tracks.items()
                                               if k != "lapis-shadow-rule"})
            self.assertEqual(fallback_supervised, supervised)
            self.assertEqual(manifest.capability_contract(self.protocol), expected_capabilities)

    def test_smoke_and_opt_in(self):
        smoke = scenarios.build_plan(self.protocol, "smoke")
        self.assertEqual(len(smoke), 18)
        self.assertEqual({r["group"] for r in smoke}, set(manifest.GROUPS[:-1]))
        self.assertEqual(scenarios.plan_budget(self.protocol, "smoke", smoke, 1)["scheduled_seconds"], 3300)
        wire, = (r for r in smoke if r["variant"] == "wire_max")
        self.assertEqual((wire["schedule"]["sustain_s"], wire["target_pps"]), (120, 0))
        self.assertEqual(sum(r["status"] == "opt_in_required" for r in smoke), 2)
        opted = scenarios.build_plan(self.protocol, "smoke", allow_supervised_engines=True)
        self.assertTrue(all(r["status"] == "ready" for r in opted))
        shift, = (r for r in opted if r["scenario"] == "S8.1")
        self.assertEqual(shift["model_evaluation"], "zero_shot_synthetic_baseline")
        self.assertEqual({r["track"] for r in opted if r["engine"].startswith("lapis-")},
                         {"adaptive_inline_ml", "supervised_reference_ml"})
        core = scenarios.build_plan(self.protocol, "core")
        self.assertEqual({r["track"] for r in core if r["engine"].startswith("lapis-")},
                         {"deterministic", "adaptive_inline_ml", "supervised_reference_ml"})

    def test_core_budget_and_wire_max(self):
        plan = scenarios.build_plan(self.protocol, "core")
        self.assertEqual(scenarios.plan_budget(self.protocol, "core", plan, 10)
                         ["reference_budget_hours"], 184.6)
        wire = [r for r in plan if r["variant"] == "wire_max"]
        self.assertEqual(len(wire), 120)
        self.assertTrue(all(r["schedule"]["sustain_s"] == 300 for r in wire))
        core_scenarios = {r["scenario"] for r in plan}
        self.assertIn("S2.4b", core_scenarios)
        s31_engines = {r["engine"] for r in plan if r["scenario"] == "S3.1"}
        self.assertNotIn("ebpf-firewall", s31_engines)
        self.assertTrue({"nftables-tuned", "suricata-tuned", "snort3-tuned"} <= s31_engines)
        s2_engines = {r["engine"] for r in plan if r["scenario"] == "S2.4"}
        self.assertIn("ebpf-firewall", s2_engines)
        self.assertTrue({"nftables-tuned", "suricata-tuned", "snort3-tuned"} <= s2_engines)
        s7_engines = {r["engine"] for r in plan if r["scenario"] == "S7.1"}
        self.assertTrue({"suricata", "snort3"} <= s7_engines)
        with self.assertRaisesRegex(ValueError, "at least 10 pairs"):
            scenarios.build_plan(self.protocol, "core", repeats=9)

    def test_interleaving_and_unsupported(self):
        plan = scenarios.build_plan(self.protocol, "core", groups=("S5",))
        other_seed = scenarios.build_plan(self.protocol, "core", groups=("S5",), seed=9)
        comparator = [r for r in plan if r["engine"] == "ebpf-firewall"]
        self.assertEqual(comparator, [])
        self.assertTrue(all(r["family_status"] == {"ipv6": "supported"} for r in plan))
        n_eng = len({r["engine"] for r in plan})
        first, second = plan[:n_eng], plan[n_eng:2 * n_eng]
        self.assertEqual(len({r["seed"] for r in first}), 1)
        self.assertEqual({r["repeat"] for r in first + second}, {1, 2})
        self.assertEqual({r["engine"] for r in first}, {r["engine"] for r in second})
        self.assertNotEqual([r["engine"] for r in plan], [r["engine"] for r in other_seed])
        self.assertEqual(len({r["run_id"] for r in plan}), len(plan))

    def test_extended_finalist_retrain_and_soak(self):
        extended = scenarios.build_plan(
            self.protocol, "extended", groups=("S1", "S8"), allow_supervised_engines=True,
            finalist_engines=("lapis-two-tier-rule",), in_domain_retrain=True,
        )
        final = [r for r in extended if r["variant"] == "wire_max_finalist"]
        self.assertEqual(len(final), 10)
        self.assertTrue(all(r["schedule"]["sustain_s"] == 600 for r in final))
        retrain = [r for r in extended if r["scenario"] == "S8.1b"]
        self.assertEqual(len(retrain), 3)
        self.assertTrue(all(r["topology"] == "offline" for r in retrain))
        full = scenarios.build_plan(self.protocol, "extended")
        seconds = scenarios.plan_budget(self.protocol, "extended", full, 10)["scheduled_seconds"]
        self.assertEqual(round(seconds / 3600, 1), 429.2)
        for seconds in (1800, 14400, 86400):
            soak = scenarios.build_plan(self.protocol, "soak", soak_seconds=seconds)
            self.assertEqual(len(soak), 2)
            self.assertTrue(all(r["schedule"]["sustain_s"] == seconds for r in soak))


class MetricsTests(unittest.TestCase):
    def test_packet_and_calibration(self):
        result = m.packet_reconciliation(offered=1000, rx=985, forwarded=900,
                                         dut_dropped=85, nic_delta=15, seconds=2)
        self.assertEqual(result["offered_residual"], 0)
        self.assertEqual(result["dut_difference"], 0)
        # Audit F5: same L2-local accounting for engines that drop explicitly and those that do not.
        for drop, fwd, ovl in ((0, 13_468, 6_000_000), (6_000_000, 13_468, 0)):
            r = m.packet_reconciliation(offered=6_013_468, rx=6_013_468, forwarded=fwd, dut_dropped=drop,
                                        nic_delta=0, seconds=10, l2_local_offered=6_000_000)
            self.assertEqual(r["dut_overload_loss"], ovl if drop == 0 else 0)
            self.assertEqual(r["dut_overload_loss_excl_l2"], 0)
        # Hidden benign loss must stay visible: 5000 benign L3 frames lost on top of the ARP flood.
        r = m.packet_reconciliation(offered=6_013_468, rx=6_013_468, forwarded=8_468, dut_dropped=0,
                                    nic_delta=0, seconds=10, l2_local_offered=6_000_000)
        self.assertEqual(r["dut_overload_loss_excl_l2"], 5_000)
        self.assertEqual(result["pps"]["offered"], 500)
        self.assertEqual(m.generator_loss_pct(tx_dropped=1, qdisc_dropped=2, tx_attempted=3000), 0.1)
        flags = dict(target_saturated_first=False, preflight_ok=True)
        self.assertEqual(m.validity(generator_tx_loss_pct=0.1, **flags)["status"], "valid")
        self.assertEqual(m.validity(generator_tx_loss_pct=0.1001, **flags)["invalid_reasons"],
                         ["generator_tx_loss"])
        invalid = m.validity(generator_tx_loss_pct=0, target_saturated_first=True, preflight_ok=False,
                             lock_acquired=False, unexpected_crash=True)
        self.assertEqual(len(invalid["invalid_reasons"]), 4)
        # Audit F1: a testbed that never reached quiescence must not yield a valid run.
        q = m.validity(generator_tx_loss_pct=0, quiescence_ok=False, **flags)
        self.assertEqual((q["status"], q["invalid_reasons"]), ("invalid", ["testbed_not_quiescent"]))
        self.assertEqual(m.validity(generator_tx_loss_pct=0, quiescence_ok=True, **flags)["status"], "valid")
        self.assertEqual(m.validity(generator_tx_loss_pct=0, **flags)["status"], "valid")  # no cooldown evidence
        st = m.validity(generator_tx_loss_pct=0, max_steal_pct=7.5, **flags)  # audit F19
        self.assertEqual(st["invalid_reasons"], ["hypervisor_steal"])
        self.assertEqual(m.validity(generator_tx_loss_pct=0, max_steal_pct=5.0, **flags)["status"], "valid")
        # Audit F13: the live hook must parse paced_gen's stdout JSON (noise lines before it are ignored).
        cfg = {}
        live_exec._record_generator_report(cfg, "paced_gen.py", subprocess.CompletedProcess(
            [], 0, 'warn\n{"mode": "live", "tx_packets": 900, "offered_pps_drift_pct": -11.5, '
                   '"max_abs_drift_pct": 20.0, "send_errors": 3}\n', ""))
        self.assertEqual(cfg["_gen_reports"][0]["offered_pps_drift_pct"], -11.5)
        self.assertEqual(m.validity(generator_tx_loss_pct=0, generator_reports=cfg["_gen_reports"],
                                    **flags)["invalid_reasons"], ["generator_underdelivery"])
        # Audit F13 / F25 / B10: multi_attack_gen is gated with realistic burst contract; unseeded calls refused.
        cfg2 = {}
        live_exec._record_generator_report(cfg2, "multi_attack_gen.py", subprocess.CompletedProcess(
            [], 0, '{"seed": 1, "raw_tx_packets": 500, "raw_achieved_pps": 50.0, "target_pps": 100, '
                   '"raw_send_errors": 400}\n', ""))
        self.assertIs(cfg2["_gen_reports"][0]["gated"], True)
        self.assertEqual(m.validity(generator_tx_loss_pct=0, generator_reports=cfg2["_gen_reports"],
                                    **flags)["invalid_reasons"], ["generator_underdelivery"])
        with self.assertRaisesRegex(RuntimeError, "explicit --seed"):
            live_exec._run_node1_script(None, {"remote_node1_dir": "/x", "node1_ssh": "n1"},
                                        "multi_attack_gen.py", ["--pps", "1"])
        # Audit F26: client-side resource exhaustion (ablation_gen) is reported as send_errors.
        abl = [{"script": "ablation_gen.py", "tx_packets": 1000, "offered_pps_drift_pct": 0.0, "send_errors": 50}]
        self.assertEqual(m.validity(generator_tx_loss_pct=0, generator_reports=abl, **flags)["invalid_reasons"],
                         ["generator_underdelivery"])
        # Audit B10: non-JSON stdout from a seeded generator must fail-closed (report_missing -> invalid).
        live_exec._record_generator_report(cfg, "paced_gen.py", subprocess.CompletedProcess([], 0, "not json", ""))
        self.assertEqual(len(cfg["_gen_reports"]), 2)
        self.assertTrue(cfg["_gen_reports"][-1]["report_missing"])
        self.assertEqual(m.validity(generator_tx_loss_pct=0, generator_reports=[cfg["_gen_reports"][-1]],
                                    **flags)["invalid_reasons"], ["generator_underdelivery"])
        good = [{"tx_packets": 1000, "offered_pps_drift_pct": -4.9, "send_errors": 0}]
        bad = [{"tx_packets": 1000, "offered_pps_drift_pct": -30.0, "send_errors": 0}]
        err = [{"tx_packets": 1000, "offered_pps_drift_pct": 0.0, "send_errors": 5}]
        self.assertEqual(m.validity(generator_tx_loss_pct=0, generator_reports=good, **flags)["status"], "valid")
        for rep in (bad, err):  # audit F13: generator under-delivery / send errors must invalidate
            self.assertEqual(m.validity(generator_tx_loss_pct=0, generator_reports=rep, **flags)["invalid_reasons"],
                             ["generator_underdelivery"])

    def test_capacity(self):
        limits = m.observed_rate_limits([
            {"pps": 100, "mbps": 0.12, "offered": 1000, "forwarded": 1000},
            {"pps": 200, "offered": 1000, "forwarded": 999},
            {"pps": 400, "offered": 1000, "forwarded": 990},
        ])
        self.assertEqual((limits["ndr_pps"], limits["ndr_mbps"], limits["pdr_0.1_pps"],
                          limits["pdr_1.0_pps"]), (100, 0.12, 200, 400))
        self.assertEqual(m.breaking_point([
            {"pps": 100, "bsr_pct": 98, "control_stable": True},
            {"pps": 200, "bsr_pct": 97, "control_stable": False},
            {"pps": 400, "bsr_pct": 35, "control_stable": True},
        ]), {"msr_pps": 100, "collapse_pps": 200})

    def test_latency_and_iperf(self):
        result = m.latency_summary([1, 2, 3])
        self.assertEqual((result["min"], result["mean"], result["p50"], result["jitter"]), (1, 2, 2, 1))
        self.assertAlmostEqual(result["p99.9"], 2.998)
        self.assertEqual(m.daemon_callbacks(['{"cb_ns":10}', '{"event":"other"}', '{"cb_ns":20}']),
                         {
                             "cb_ns_semantics": "cumulative_session_hwm",
                             "mean_hwm_cb_ns": 15,
                             "hwm_final_cb_ns": 20,
                             "hwm_jump_count": 1,
                             "mean_cb_ns": 15,
                             "max_cb_ns": 20,
                             "samples": 2,
                         })
        self.assertEqual(m.xdp_processing([1, 101]), {"mean_ns": 51, "p99_ns": 100})
        self.assertEqual(m.iperf_metrics({"end": {
            "sum_received": {"bits_per_second": 5e6},
            "sum_sent": {"retransmits": 2, "segments_sent": 100},
        }}), {"goodput_mbps": 5, "retransmits": 2, "retransmit_pct": 2, "retransmits_per_mb": None})

    def test_security_timing_and_cohorts(self):
        rates = m.security_rates(pure_benign=(99, 100), cgnat_benign=(9, 10),
                                 attack=(19, 20), collateral=(1, 4))
        self.assertEqual(list(rates.values()), [99, 90, 95, 25])
        result = m.security_timing([
            {"time_s": 8, "state": "ATTACK", "adr_pct": 95, "bsr_pct": 99},
            {"time_s": 11, "state": "SUSPECT", "adr_pct": 80, "bsr_pct": 99},
            {"time_s": 12, "state": "ATTACK", "adr_pct": 90, "bsr_pct": 95},
            {"time_s": 23, "state": "NORMAL", "adr_pct": 0, "bsr_pct": 98},
        ], attack_onset_s=10, attack_stop_s=20)
        self.assertEqual(result, {"ttd_s": 1, "ttm_s": 2, "ttr_s": 3, "service_ttr_s": 3})

    def test_resources(self):
        before = m.parse_proc_stat("cpu 10 0 10 70 0 0 10 0 1 0\ncpu0 10 0 10 70 0 0 10 0 1 0")
        after = m.parse_proc_stat("cpu 20 0 30 120 0 0 20 10 2 0\ncpu0 20 0 30 120 0 0 20 10 2 0")
        expected = dict(total=50, user=10, sys=20, softirq=10, steal=10)
        self.assertEqual(m.cpu_utilization(before, after), {"cpu": expected, "cpu0": expected})
        # AUD-CPU-CLIFF: continuous wall_busy correction for all jcr < 1.0 (no 0.95 step cliff),
        # while jcr >= 1.0 retains raw_total with no downward bias or 0.0 clamp.
        b0 = m.parse_proc_stat("cpu 0 0 0 0 0 0 0 0 0 0\ncpu0 0 0 0 0 0 0 0 0 0")
        a_951 = m.parse_proc_stat("cpu 5 0 5 930 0 0 11 0 0 0\ncpu0 5 0 5 930 0 0 11 0 0 0")
        u_951 = m.cpu_utilization(b0, a_951, seconds=10.0, hz=100)["cpu"]
        self.assertAlmostEqual(u_951["jiffy_conservation_ratio"], 0.951, places=3)
        self.assertAlmostEqual(u_951["total"], 7.0, places=2)
        self.assertAlmostEqual(u_951["wall_total"], 7.0, places=2)
        self.assertAlmostEqual(u_951["raw_total"], 21 / 951 * 100, places=2)
        a_102 = m.parse_proc_stat("cpu 10 0 10 1000 0 0 0 0 0 0\ncpu0 10 0 10 1000 0 0 0 0 0")
        u_102 = m.cpu_utilization(b0, a_102, seconds=10.0, hz=100)["cpu"]
        self.assertAlmostEqual(u_102["jiffy_conservation_ratio"], 1.02, places=3)
        self.assertAlmostEqual(u_102["total"], 20 / 1020 * 100, places=2)
        self.assertNotIn("raw_total", u_102)
        self.assertEqual(m.process_resources([
            {"time_s": 0, "rss_bytes": 2**20, "fds": 10},
            {"time_s": 1800, "rss_bytes": 3 * 2**20, "fds": 11},
        ]), {"rss_peak_mib": 3, "fd_peak": 11, "rss_mib_per_hour": 4, "fd_per_hour": 2})
        self.assertEqual(m.map_health(entries=50, max_entries=100, evictions=8, seconds=2),
                         {"occupancy_pct": 50, "evictions_per_s": 4, "occupancy_pct_per_hour": None})
        self.assertEqual(m.oob_latency([10, 20], timeouts=2),
                         {"p95_ms": 19.5, "p99_ms": 19.9, "timeout_pct": 50})

    def test_classification_and_drift(self):
        inputs = dict(labels=[1, 1, 0, 0, 0], predictions=[1, 0, 1, 0, 0],
                      scores=[0.9, 0.8, 0.5, 0.3, 0.2])
        levels = m.classification_levels(macro_epoch=inputs, micro_source=inputs)
        for result in levels.values():
            self.assertEqual([result[k] for k in ("tp", "tn", "fp", "fn")], [1, 2, 1, 1])
            self.assertAlmostEqual(result["accuracy"], 3 / 5)
            self.assertAlmostEqual(result["macro_average_recall"], (1 / 2 + 2 / 3) / 2)
            self.assertAlmostEqual(result["precision"], 0.5)
            self.assertAlmostEqual(result["recall"], 0.5)
            self.assertAlmostEqual(result["fpr"], 1 / 3)
            self.assertAlmostEqual(result["specificity"], 2 / 3)
            self.assertAlmostEqual(result["macro_f1"], (0.5 + 2 / 3) / 2)
            self.assertEqual((result["roc_auc"], result["pr_auc"]), (1, 1))
        self.assertEqual(m.classification([0, 1], [1, 1], [1, 1])["roc_auc"], 0.5)
        self.assertEqual(m.classification([0, 1], [1, 1], [1, 1])["pr_auc"], 0.5)
        self.assertAlmostEqual(m.macro_average_recall([0, 1, 2], [0, 0, 2]), 2 / 3)
        self.assertEqual(m.macro_drift([10, 18, 2, 11, -6])["step_cap_violations"], 2)
        micro = m.micro_drift([{"mu": 2048, "anchor_mu": 0, "mad": 10, "anchor_mad": 5},
                               {"mu": 2049, "anchor_mu": 0, "mad": 11, "anchor_mad": 5}], max_mad=20)
        self.assertEqual((micro["anchor_mu_violations"], micro["anchor_mad_violations"]), (1, 1))

    def test_paired_comparison_reuses_eval_stats(self):
        rows = [
            {"status": "valid" if (engine != "short" or seed != 1) else "invalid",
             "engine": engine, "seed": seed, "variant": "case", "scenario": "S3.1",
             "profile": "core", "metric": offset + seed}
            for engine, offset in (("none", 10), ("nftables", 20), ("suricata", 30), ("short", 40))
            for seed in range(1, 11)
        ]
        with patch.object(eval_stats, "compare_engines", wraps=eval_stats.compare_engines) as wrapped:
            comparisons = m.paired_comparisons(
                rows, ref_engine="none", metric="metric", protocol=manifest.load_protocol(),
            )
        wrapped.assert_called_once()
        self.assertEqual({r["cmp_engine"] for r in comparisons}, {"nftables", "suricata"})
        for row in comparisons:
            self.assertEqual(row["n_paired"], 10)
            self.assertAlmostEqual(row["p_raw"], 2 / (1 << 10), places=12)
            # S02: "short" is excluded (9 valid pairs < 10) but planned_family_size stays 3.
            self.assertEqual(row["planned_family_size"], 3)
            self.assertEqual(row["surviving_family_size"], 2)
            self.assertAlmostEqual(row["p_holm"], 3 * (2 / (1 << 10)), places=12)
            self.assertEqual(row["planned_members"], ["nftables", "short", "suricata"])
            self.assertEqual([e["engine"] for e in row["excluded_members"]], ["short"])
            self.assertEqual(row["excluded_members"][0]["reason"], "insufficient_paired_repeats")
            self.assertEqual(row["cliffs_delta"], -1)
            self.assertTrue(row["significant_alpha"])

    def test_s01_family_stratum_and_acquisition_env_isolation(self):
        protocol = manifest.load_protocol()
        # Dual-stack reference vs IPv4-only comparator must NOT pair on pooled metrics.
        rows = [
            {"status": "valid", "engine": "lapis-two-tier-rule", "seed": s, "variant": "v",
             "scenario": "S3.1", "profile": "core",
             "family_status": {"ipv4": "supported", "ipv6": "supported"},
             "hardware_profile": "virtio_single_queue", "protocol_sha256": "p1",
             "git_head": "a" * 40, "xdp_attach_mode": {"outside": "xdpgeneric"},
             "metric": 90.0}
            for s in range(1, 11)
        ] + [
            {"status": "valid", "engine": "ebpf-firewall", "seed": s, "variant": "v",
             "scenario": "S3.1", "profile": "core",
             "family_status": {"ipv4": "supported", "ipv6": "unsupported"},
             "hardware_profile": "virtio_single_queue", "protocol_sha256": "p1",
             "git_head": "a" * 40, "xdp_attach_mode": {"outside": "xdpgeneric"},
             "metric": 100.0}
            for s in range(1, 11)
        ]
        self.assertEqual(
            m.paired_comparisons(rows, ref_engine="lapis-two-tier-rule", metric="metric", protocol=protocol),
            [],
        )
        # Mismatched git_head or xdp_attach_mode must also prevent pairing.
        bad_git = [
            {"status": "valid", "engine": "lapis-two-tier-rule", "seed": s, "variant": "v",
             "scenario": "S3.1", "profile": "core", "family": "dual_stack",
             "hardware_profile": "virtio_single_queue", "protocol_sha256": "p1",
             "git_head": "a" * 40, "xdp_attach_mode": {"outside": "xdpgeneric"},
             "metric": 90.0}
            for s in range(1, 11)
        ] + [
            {"status": "valid", "engine": "lapis-two-tier-loda", "seed": s, "variant": "v",
             "scenario": "S3.1", "profile": "core", "family": "dual_stack",
             "hardware_profile": "virtio_single_queue", "protocol_sha256": "p1",
             "git_head": "b" * 40, "xdp_attach_mode": {"outside": "xdpgeneric"},
             "metric": 95.0}
            for s in range(1, 11)
        ]
        self.assertEqual(
            m.paired_comparisons(bad_git, ref_engine="lapis-two-tier-rule", metric="metric", protocol=protocol),
            [],
        )
        bad_xdp = [
            {**r, "git_head": "a" * 40,
             "xdp_attach_mode": {"outside": "xdpdrv"} if r["engine"] == "lapis-two-tier-loda" else r["xdp_attach_mode"]}
            for r in bad_git
        ]
        self.assertEqual(
            m.paired_comparisons(bad_xdp, ref_engine="lapis-two-tier-rule", metric="metric", protocol=protocol),
            [],
        )

    def test_s02_missing_comparator_preserves_planned_holm_family_size(self):
        protocol = manifest.load_protocol()
        # Audit S02 counterexample: A has 6 diffs of +1 and 4 zeros (raw p=0.03125);
        # B has 1 missing metric so only 9 valid pairs (<10). Holm must stay 2*0.03125=0.0625.
        rows = []
        for s in range(1, 11):
            rows.append({"status": "valid", "engine": "none", "seed": s, "variant": "v",
                         "scenario": "S3.1", "profile": "core", "family": "ipv4", "metric": 10.0})
            rows.append({"status": "valid", "engine": "cmp_a", "seed": s, "variant": "v",
                         "scenario": "S3.1", "profile": "core", "family": "ipv4",
                         "metric": 9.0 if s <= 6 else 10.0})
            rows.append({"status": "valid", "engine": "cmp_b", "seed": s, "variant": "v",
                         "scenario": "S3.1", "profile": "core", "family": "ipv4",
                         "metric": None if s == 1 else 10.0})
        res = m.paired_comparisons(rows, ref_engine="none", metric="metric", protocol=protocol)
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0]["cmp_engine"], "cmp_a")
        self.assertAlmostEqual(res[0]["p_raw"], 0.03125, places=12)
        self.assertAlmostEqual(res[0]["p_holm"], 0.0625, places=12)
        self.assertFalse(res[0]["significant_alpha"])
        self.assertEqual(res[0]["planned_family_size"], 2)
        self.assertEqual(res[0]["excluded_members"][0]["engine"], "cmp_b")

    def test_s03_block_level_aggregation_prevents_pseudoreplication(self):
        cfg = manifest.load_protocol()
        cfg["statistics"]["bootstrap_resamples"] = 200
        # 10 seeds sharing 1 reset block -> 1 independent block -> p_raw = 1.0
        one_block = []
        ten_blocks = []
        for s in range(1, 11):
            one_block.append({"status": "valid", "engine": "ref", "seed": s, "block_id": "blk-shared", "m": 2.0})
            one_block.append({"status": "valid", "engine": "cmp", "seed": s, "block_id": "blk-shared", "m": 1.0})
            ten_blocks.append({"status": "valid", "engine": "ref", "seed": s, "block_id": f"blk-{s}", "m": 2.0})
            ten_blocks.append({"status": "valid", "engine": "cmp", "seed": s, "block_id": f"blk-{s}", "m": 1.0})
        res1 = eval_stats.compare_engines(one_block, "ref", "m", cfg)
        res10 = eval_stats.compare_engines(ten_blocks, "ref", "m", cfg)
        self.assertEqual(res1[0]["inference_unit"], "block")
        self.assertEqual(res1[0]["n_blocks"], 1)
        self.assertEqual(res1[0]["n_paired_seeds"], 10)
        self.assertEqual(res1[0]["p_raw"], 1.0)
        self.assertEqual(res10[0]["n_blocks"], 10)
        self.assertAlmostEqual(res10[0]["p_raw"], 2 / (1 << 10), places=12)

    def test_s06_s18_full_precision_alpha_propagation_and_strict_validation(self):
        cfg = manifest.load_protocol()
        cfg["statistics"]["alpha"] = 0.10
        cfg["statistics"]["bootstrap_resamples"] = 200
        # S06: 22 same-sign pairs -> 2^-21 must NOT round to 0.0
        rows22 = [
            {"status": "valid", "engine": "ref", "seed": s, "m": float(s + 1)}
            for s in range(1, 23)
        ] + [
            {"status": "valid", "engine": "cmp", "seed": s, "m": float(s)}
            for s in range(1, 23)
        ]
        res22 = eval_stats.compare_engines(rows22, "ref", "m", cfg)
        self.assertGreater(res22[0]["p_raw"], 0.0)
        self.assertAlmostEqual(res22[0]["p_raw"], 2 ** -21, places=15)
        self.assertEqual(res22[0]["n_total"], 22)
        self.assertEqual(res22[0]["n_nonzero"], 22)
        self.assertEqual(res22[0]["n_zero"], 0)
        self.assertEqual(res22[0]["n_ties"], 21)
        self.assertEqual(res22[0]["attainable_p_floor"], 2 ** -21)
        self.assertEqual(res22[0]["alpha"], 0.10)
        self.assertIn("shift", res22[0]["estimands"])
        self.assertIn("mean_diff", res22[0]["estimands"])
        self.assertAlmostEqual(res22[0]["estimands"]["mean_diff"]["confidence_level"], 0.90)

        # S18: reject unequal lengths, mixed strata, and invalid status
        with self.assertRaises(ValueError):
            eval_stats.wilcoxon_signed_rank_two_sided([1.0, 2.0], [1.0])
        with self.assertRaises(ValueError):
            eval_stats.bootstrap_ci_mean_diff([1.0, 2.0], [1.0])
        with self.assertRaises(ValueError):
            eval_stats.compare_engines([
                {"status": "invalid", "engine": "ref", "seed": 1, "m": 1.0},
                {"status": "valid", "engine": "cmp", "seed": 1, "m": 2.0},
            ], "ref", "m", cfg)
        with self.assertRaises(ValueError):
            eval_stats.compare_engines([
                {"status": "valid", "engine": "ref", "scenario": "S1.1", "seed": 1, "m": 1.0},
                {"status": "valid", "engine": "cmp", "scenario": "S1.1", "seed": 1, "m": 2.0},
                {"status": "valid", "engine": "ref", "scenario": "S2.1", "seed": 2, "m": 1.0},
                {"status": "valid", "engine": "cmp", "scenario": "S2.1", "seed": 2, "m": 2.0},
            ], "ref", "m", cfg)

    def test_s07_censored_latency_and_attempt_coverage_wired(self):
        probe_data = {
            "service_latency": {"http": [1.0]},
            "censored_latency_ms": {"http": [1000.0] * 99},
            "per_service": {"http": {"attempted": 100, "completed": 1, "timeouts": 99, "bsr_pct": 1.0}},
        }
        structured = live_exec._require_service_latency(probe_data)
        summary = m.latency_summary(structured["http"])
        self.assertEqual(summary["p95"], 1.0)
        self.assertEqual(summary["n_attempted"], 100)
        self.assertEqual(summary["n_completed"], 1)
        self.assertEqual(summary["n_timeouts"], 99)
        self.assertAlmostEqual(summary["success_coverage_pct"], 1.0)
        self.assertAlmostEqual(summary["timeout_pct"], 99.0)
        self.assertAlmostEqual(summary["restricted_mean_ms"], (1.0 + 99 * 1000.0) / 100.0)
        self.assertEqual(summary["restricted_p95_ms"], 1000.0)


class ArtifactTests(unittest.TestCase):
    def test_lock_contention_and_symlink(self):
        with tempfile.TemporaryDirectory() as folder:
            lock = Path(folder) / "lock"
            with manifest.testbed_lock(lock):
                self.assertEqual(stat.S_IMODE(lock.stat().st_mode), 0o600)
                with self.assertRaises(BlockingIOError), manifest.testbed_lock(lock):
                    self.fail("lock unexpectedly acquired")
            with manifest.testbed_lock(lock):
                self.assertTrue(lock.exists())
            alias = lock.with_name("alias")
            alias.symlink_to(lock)
            with self.assertRaises(OSError), manifest.testbed_lock(alias):
                self.fail("symlink unexpectedly accepted")

    def test_binary_fallback(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            custom, sbin, build = root / "custom", root / "sbin", root / "build"
            for directory in (custom, sbin, build):
                directory.mkdir()
            for name in ("lapis_run", "lapisctl"):
                for directory in (custom, sbin, build):
                    path = directory / name
                    path.touch()
                    path.chmod(0o700)
                options = dict(root=root, environ={"LAPIS_BIN_DIR": str(custom)}, sbin=sbin)
                self.assertEqual(orchestrator.resolve_binary(name, **options), custom / name)
                (custom / name).chmod(0o600)
                self.assertEqual(orchestrator.resolve_binary(name, **options), build / name)
                (build / name).unlink()
                self.assertEqual(orchestrator.resolve_binary(name, **options), sbin / name)

    def test_evidence_manifest_and_resume(self):
        p = manifest.load_protocol()
        run = next(r for r in scenarios.build_plan(p, "smoke") if r["scenario"] == "S1.1")
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            archived = {
                "run_id": run["run_id"], "seed": run["seed"], "engine": run["engine"],
                "git_head": "a" * 40, "hardware_profile": "virtio_single_queue",
                "preflight": {"ok": True},
                "ethtool_k": dict.fromkeys(("node1:ens21", "node2:ens18", "node2:ens20",
                                           "node3:ens18"), "generic-receive-offload: off"),
                "calibration": {"target_saturated_first": False, "unexpected_crash": False,
                                "generator": {"tx_dropped": 0, "qdisc_dropped": 0, "tx_attempted": 100}},
                "measurements": {
                    "security": {"pure_benign": [100, 100], "cgnat_benign": [0, 0],
                                 "attack": [0, 0], "collateral": [0, 0]},
                    "packet": {"offered": 100, "rx": 100, "forwarded": 100,
                               "dut_dropped": 0, "nic_delta": 0, "seconds": 1},
                    "iperf": {"report": {"end": {"sum_received": {"bits_per_second": 1e6},
                                                 "sum_sent": {"retransmits": 0}}}},
                    "service_latency": {"http": [1, 2, 3]},
                },
            }
            source = root / f"{run['run_id']}.json"
            manifest.write_json(source, archived)
            out = root / "out"
            expected = out / run["run_id"] / "run_manifest.json"
            with patch.object(manifest, "git_head", return_value="b" * 40), redirect_stdout(io.StringIO()):
                opts = dict(evidence_dir=root, out_dir=out)
                self.assertEqual(orchestrator.run_evidence(p, [run], resume=False, **opts), 0)
                recorded = manifest.read_json(expected)
                self.assertEqual(recorded["git_head"], "a" * 40)
                self.assertEqual(recorded["prng_seed"], run["seed"])
                self.assertEqual(recorded["metrics"]["security"]["pure_benign_bsr_pct"], 100)
                source.unlink()
                self.assertEqual(orchestrator.run_evidence(p, [run], resume=True, **opts), 0)
                self.assertEqual(manifest.read_json(out / "analysis.json")["resumed"], 1)
                recorded["status"] = "invalid"
                manifest.write_json(expected, recorded)
                self.assertEqual(orchestrator.run_evidence(p, [run], resume=True, **opts), 1)
                self.assertEqual(manifest.read_json(out / "analysis.json")["resumed"], 0)

    def test_recorded_acl_multibuffer_verdict_parity(self):
        protocol = manifest.load_protocol()
        run = next(r for r in scenarios.build_plan(protocol, "smoke") if r["scenario"] == "S4.4")
        evidence = {
            "measurements": {
                "packet": dict(offered=100, rx=100, forwarded=75, dut_dropped=25, nic_delta=0, seconds=1),
                "security": dict(pure_benign=(100, 100), cgnat_benign=(0, 0),
                                 attack=(25, 25), collateral=(0, 1)),
            },
            "observations": dict(acl_path="xdp.frags", gro=True, non_linear_frames=50,
                                 comparable_acl_frames=100, acl_verdict_mismatches=1),
        }
        result = scenarios.evaluate_measurements(protocol, run, evidence)
        self.assertFalse(result["acl_parity"]["identical_verdicts"])
        evidence["observations"]["non_linear_frames"] = 0
        with self.assertRaisesRegex(ValueError, "non-linear ACL evidence"):
            scenarios.evaluate_measurements(protocol, run, evidence)

    def test_http_probe_preserves_body_validation_and_tracks_timeout(self):
        def simulate(argv, **kwargs):
            url = argv[-1]
            if url.startswith("http://"):
                return subprocess.CompletedProcess(argv, 0, b"A" * 1024 + b"\nLAPIS_TIMING 0.012 0.019\n", b"")
            if url.startswith("https://"):
                raise subprocess.CalledProcessError(28, argv, stderr=b"operation timed out")
            return subprocess.CompletedProcess(argv, 0, b"", b"")

        with patch.object(traffic.subprocess, "run", side_effect=simulate):
            with patch.object(traffic, "udp_echo", return_value=True):
                rows = {row["service"]: row for row in traffic.probe_once("ipv4", 1, "lab", Path("key"))}
        self.assertEqual(rows["http"]["ttfb_ms"], 12)
        self.assertEqual(rows["http"]["transfer_ms"], 19)
        self.assertEqual(rows["http"]["completed"], 1)
        self.assertEqual(rows["https"]["completed"], 0)
        self.assertTrue(rows["https"]["timed_out"])
        self.assertIsNone(rows["https"]["latency_ms"])

    def test_probe_commands(self):
        cmds = probe_commands("ipv6", ssh_user="lab", ssh_key=Path("key"))
        self.assertIn(f"https://[{VIP['ipv6']}]:8443/16k.bin", cmds["https"])
        self.assertIn("--interface", cmds["http"])
        self.assertIn("2001:2:0:10::10", cmds["http"])
        self.assertIn("-b", cmds["dns"])
        self.assertIn("2001:2:0:10::10", cmds["dns"])
        self.assertIn("AAAA", cmds["dns"])
        self.assertIn("-b", cmds["ssh"])
        self.assertIn("2222", cmds["ssh"])
        self.assertIn("StrictHostKeyChecking=accept-new", cmds["ssh"])
        self.assertIn(f"UserKnownHostsFile={traffic.DEFAULT_KNOWN_HOSTS}", cmds["ssh"])
        self.assertIn("-B", cmds["iperf3"])
        self.assertIn("5201", cmds["iperf3"])
        self.assertNotIn("--insecure", cmds["http"])

        cmds4 = probe_commands("ipv4", ssh_user="lab", ssh_key=Path("key"))
        self.assertIn("198.18.10.10", cmds4["http"])
        self.assertIn("198.18.10.10", cmds4["dns"])
        self.assertIn("198.18.10.10", cmds4["ssh"])
        self.assertIn("198.18.10.10", cmds4["iperf3"])


class _FakeProc:
    def __init__(self, argv, pid=4242, log_path=None, stdout_path=None, stdout_text=None, rc=0):
        self.argv = list(argv)
        self.pid = pid
        self.returncode = None
        self._exit_rc = rc
        self.terminated = False
        self.killed = False
        if log_path is not None:
            Path(log_path).parent.mkdir(parents=True, exist_ok=True)
            rows = []
            for ep, (t_v, mode_v, off_v, wd_v, rs_v, base_v, cb_v) in enumerate((
                (1.0, 0, 100, 0, 100, 100, 10000),
                (2.0, 0, 120, 0, 150, 104, 11000),
                (35.0, 2, 50000, 49500, 900, 108, 12000),
                (45.0, 2, 50000, 49800, 950, 110, 13000),
                (95.0, 0, 100, 0, 120, 108, 13000),
            ), start=1):
                for cls_id in range(5):
                    rows.append(json.dumps({
                        "ev": "window", "t": t_v, "epoch": ep, "window_gen_id": 1,
                        "cls": cls_id, "valid": 1, "mode": mode_v, "enforce": 1,
                        "off_pkts": off_v, "would_drop": wd_v, "macro_r_score": rs_v,
                        "ewma_base": base_v, "cb_ns": cb_v,
                    }))
            Path(log_path).write_text("\n".join(rows) + "\n", encoding="utf-8")
        if stdout_path is not None and stdout_text is not None:
            Path(stdout_path).parent.mkdir(parents=True, exist_ok=True)
            Path(stdout_path).write_text(stdout_text, encoding="utf-8")

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminated = True
        self.returncode = 0

    def kill(self):
        self.killed = True
        self.returncode = -9

    def wait(self, timeout=None):
        if self.returncode is None:
            self.returncode = self._exit_rc
        return self.returncode


class _MockLiveRunner(live_exec.Runner):
    """Deterministic mock runner recording every command and supplying realistic telemetry."""

    def __init__(
        self,
        *,
        tx_drop_delta=0,
        fail_on_substring=None,
        s7_warmup_polls=2,
        probe_fail=False,
        empty_telemetry=False,
        zero_fwd=False,
        zero_non_linear=False,
        zero_micro_drift=False,
        lapisd_active=False,
        lapisctl_fail_cmd=None,
    ):
        self.calls = []
        self.popens = []
        self.tx_drop_delta = tx_drop_delta
        self.fail_on_substring = fail_on_substring
        self.s7_warmup_polls = s7_warmup_polls
        self.probe_fail = probe_fail
        self.empty_telemetry = empty_telemetry
        self.zero_fwd = zero_fwd
        self.zero_non_linear = zero_non_linear
        self.zero_micro_drift = zero_micro_drift
        self.lapisd_active = lapisd_active
        self.lapisctl_fail_cmd = lapisctl_fail_cmd
        self._ddos_status_calls = 0
        self._gro_on = False
        self._tick = 0
        self._mock_pkts = 10000
        self._n1_tx_calls = 0
        self._lock = threading.Lock()
        self._clock = 0.0
        self._next_pid = 5000
        self._active_rules = 0
        self._acl_hits = 0
        self._macro_state_polls = {}
        self._child_dead = set()

    def clock(self):
        self._clock += 0.25
        return self._clock

    def sleep(self, seconds):
        self._clock += float(seconds)

    def _ok(self, argv, stdout="", stderr="", rc=0):
        return subprocess.CompletedProcess(list(argv), rc, stdout, stderr)

    def _probe_payload(self):
        return {
            "attempted": 12, "completed": 12, "bsr_pct": 100.0, "start_wall_s": 1800000000.0,
            "per_service": {svc: {"attempted": 2, "completed": 2, "bsr_pct": 100.0} for svc in traffic.SERVICES},
            "service_latency": {"http": [1.2, 1.5], "https": [3.1], "dns": [0.8], "ssh": [4.2], "udp_echo": [0.5], "iperf3": [10.0]},
            "iperf_report": {"end": {"sum_received": {"bits_per_second": 5e7},
                                     "sum_sent": {"retransmits": 0, "segments_sent": 200}}},
            "buckets": [
                {"time_s": 0.0, "attempted": 6, "completed": 6, "bsr_pct": 100.0},
                {"time_s": 35.0, "attempted": 6, "completed": 6, "bsr_pct": 100.0},
                {"time_s": 95.0, "attempted": 6, "completed": 6, "bsr_pct": 100.0},
            ],
        }

    def run(self, argv, timeout=120):
        cmd = [str(a) for a in argv]
        self.calls.append(cmd)
        joined = " ".join(cmd)
        if self.fail_on_substring and self.fail_on_substring in joined:
            raise RuntimeError(f"injected failure on {self.fail_on_substring}")
        if self._gro_on and getattr(self, "gro_only_failure", None) in ("iperf3",) and "iperf3 -4 -B" in joined:
            raise RuntimeError("injected failure during the GRO-on transfer")

        if cmd[:3] == ["systemctl", "is-active", "--quiet"] and "lapisd.service" in cmd:
            return self._ok(cmd, rc=0 if self.lapisd_active else 3)
        if "systemctl" in cmd and "stop" in cmd and "lapisd.service" in cmd:
            self.lapisd_active = False
            return self._ok(cmd)
        if "systemctl" in cmd and "start" in cmd and "lapisd.service" in cmd:
            self.lapisd_active = True
            return self._ok(cmd)

        if cmd[0] == "pgrep" and "-P" in cmd:
            parent = int(cmd[-1])
            if parent >= 20000:
                return self._ok(cmd, "", rc=1)
            child = parent + 10000
            if child in self._child_dead:
                return self._ok(cmd, "", rc=1)
            return self._ok(cmd, f"{child}\n")
        if cmd[0] == "pgrep" and "-f" in cmd:
            return self._ok(cmd, "", rc=1)
        if "pkill" in cmd and "-P" in cmd:
            parent = int(cmd[-1])
            if parent < 20000:
                self._child_dead.add(parent + 10000)
            return self._ok(cmd)
        if "kill" in cmd and "-0" in cmd:
            pid = int(cmd[-1])
            return self._ok(cmd, rc=1 if pid in self._child_dead else 0)
        if "kill" in cmd and "-KILL" in cmd:
            pid = int(cmd[-1])
            self._child_dead.add(pid)
            return self._ok(cmd)

        if self.lapisctl_fail_cmd and "lapisctl" in joined and self.lapisctl_fail_cmd in joined:
            return self._ok(cmd, "ERR -EINVAL simulated failure\n", rc=1)

        if "ethtool" in cmd and "-K" in cmd:
            if "gro" in cmd:
                idx = cmd.index("gro")
                if idx + 1 < len(cmd):
                    self._gro_on = cmd[idx + 1] == "on"
            return self._ok(cmd)
        if "ethtool" in cmd and "-k" in cmd:
            gro_state = "on" if self._gro_on else "off"
            return self._ok(cmd, f"generic-receive-offload: {gro_state}\ngeneric-segmentation-offload: off\n")
        if "ethtool -k " in joined:
            return self._ok(cmd, "tcp-segmentation-offload: off\ngeneric-segmentation-offload: off\n")
        if "ip -j link show dev " in joined:
            iface = joined.split("ip -j link show dev ", 1)[1].split()[0]
            return self._ok(cmd, json.dumps([{"ifname": iface, "mtu": 1500, "xdp": {"attached": 1}}]))
        if "ethtool" in cmd and "-S" in cmd:
            if self._gro_on and not self.zero_non_linear:
                return self._ok(cmd, "tx_queue_0_packets: 1000\nrx_gro_coalesced: 64\n")
            return self._ok(cmd, "tx_queue_0_packets: 1000\nrx_gro_coalesced: 0\n")
        if "qdisc" in joined:
            return self._ok(cmd, "qdisc fq_codel 0: root Sent 1000 bytes 1000 pkt (dropped 0, overlimits 0)\n")
        if "/sys/class/net/" in joined and "tx_packets" in joined:
            with self._lock:
                self._tick += 1
                pkts = self._mock_pkts
                if "ssh" in cmd[0]:
                    self._n1_tx_calls += 1
                    drops = self.tx_drop_delta if self._n1_tx_calls >= 2 else 0
                    return self._ok(cmd, f"{pkts}\n{pkts * 128}\n{drops}\n")
                fwd = (pkts * 8) // 10
                return self._ok(cmd, f"{fwd}\n{fwd * 128}\n")
        if "/sys/class/net/" in joined and "rx_packets" in joined:
            with self._lock:
                self._tick += 1
                pkts = self._mock_pkts
            if "ssh" in cmd[0]:
                if self.zero_fwd:
                    return self._ok(cmd, "0\n0\n0\n")
                fwd = (pkts * 8) // 10
                return self._ok(cmd, f"{fwd}\n{fwd * 128}\n0\n")
            return self._ok(cmd, f"{pkts}\n{pkts * 128}\n0\n")
        if "/proc/stat" in joined:
            with self._lock:
                t = (self._mock_pkts - 10000) // 1000
            return self._ok(cmd, f"cpu {100 + t} 0 {50 + t} {800 + t * 5} 0 0 {20 + t} 0 0 0\n"
                                 f"cpu0 {50 + t} 0 {25 + t} {400 + t * 2} 0 0 {10 + t} 0 0 0\n")
        if "bpftool" in cmd and "verdict_stats" in joined:
            with self._lock:
                self._tick += 1
                rx = self._mock_pkts
                drop = (rx * 2) // 10
                redir = getattr(self, "acl_redirects", 0)
            passed = max(0, rx - drop - redir)
            dump = [
                # total (0..4)
                {"formatted": {"key": 0, "values": [{"value": 0}]}},
                {"formatted": {"key": 1, "values": [{"value": drop}]}},
                {"formatted": {"key": 2, "values": [{"value": passed}]}},
                {"formatted": {"key": 3, "values": [{"value": 0}]}},
                {"formatted": {"key": 4, "values": [{"value": redir}]}},
                # outside (8..12)
                {"formatted": {"key": 8, "values": [{"value": 0}]}},
                {"formatted": {"key": 9, "values": [{"value": drop}]}},
                {"formatted": {"key": 10, "values": [{"value": passed}]}},
                {"formatted": {"key": 11, "values": [{"value": 0}]}},
                {"formatted": {"key": 12, "values": [{"value": redir}]}},
                # inside (16..20)
                {"formatted": {"key": 16, "values": [{"value": 0}]}},
                {"formatted": {"key": 17, "values": [{"value": 0}]}},
                {"formatted": {"key": 18, "values": [{"value": passed}]}},
                {"formatted": {"key": 19, "values": [{"value": 0}]}},
                {"formatted": {"key": 20, "values": [{"value": 0}]}},
            ]
            return self._ok(cmd, json.dumps(dump))
        if "bpftool" in cmd and "why_cnt" in joined:
            n_why = len(live_exec.bpf_metrics.CLS_NAMES) * len(live_exec.bpf_metrics.WHY_NAMES)
            return self._ok(cmd, json.dumps({"formatted": {"values": [{"value": [0] * n_why}]}}))
        if "bpftool" in cmd and "verified_host" in joined:
            return self._ok(cmd, json.dumps([{"key": [100, 64, 24, 10]}, {"key": [100, 64, 24, 100]}]))
        if "bpftool" in cmd and "macro_state" in joined:
            cls_idx = 0
            if "key" in cmd:
                kpos = cmd.index("key")
                if len(cmd) >= kpos + 5:
                    map_idx = int.from_bytes(bytes(int(x, 16) for x in cmd[kpos + 1:kpos + 5]), "little")
                    cls_idx = map_idx % 5
            step = self._macro_state_polls.get(cls_idx, 0)
            self._macro_state_polls[cls_idx] = step + 1
            state = bytearray(live_exec.bpf_metrics.MACRO_CLS_STATE_SIZE)
            live_exec.struct.pack_into("<Ii", state, 0, 5 + step, 100 + 2 * step)
            state[60] = 1  # initialized=1 in struct macro_norm (offset 60)
            live_exec.struct.pack_into("<I", state, 588, 10 + step)  # eval_count (offset 588)
            return self._ok(cmd, json.dumps({"value": [f"0x{byte:02x}" for byte in state]}))
        if "bpftool" in cmd and "micro_pop_state" in joined:
            if self.zero_micro_drift:
                return self._ok(cmd, "", rc=1)
            return self._ok(cmd, json.dumps({
                "formatted": {
                    "value": {
                        "norm": {
                            "ready_obs": 140, "initialized": 1, "anchor_locked": 1,
                            "mu": [1000, 900, 800, 700, 600, 500],
                            "mad": [120, 110, 100, 90, 80, 70],
                            "anchor_mu": [950, 880, 790, 690, 590, 490],
                            "anchor_mad": [100, 100, 100, 100, 100, 100],
                        }
                    }
                }
            }))
        if "inspect" in cmd and "ddos" in cmd and "status" in cmd:
            self._ddos_status_calls += 1
            ready = 1 if self._ddos_status_calls >= self.s7_warmup_polls else 0
            obs = 140 if ready else 64
            return self._ok(cmd, f"OK v5_mode=two-tier macro_engine=loda ml_ready={ready} pop_ready_obs={obs} override_triggered=1\n")
        if "inspect" in cmd and "ddos" in cmd and "sources" in cmd:
            if self._ddos_status_calls < self.s7_warmup_polls:
                return self._ok(cmd, "OK\n(none)\n")
            return self._ok(cmd, "OK\nip=100.64.24.100 action=block loda_score=850 cusum=1100 ttl_rem_s=25\n")
        if "inspect" in cmd and "acl" in cmd and "policy" in cmd:
            rules = [{"seq": 10 + i * 10, "action": "drop"} for i in range(self._active_rules)]
            pol = {"version": 1, "abi": 15, "acls": [{"acl_id": 1, "def_act": "permit-inspect", "rules": rules}]}
            return self._ok(cmd, "OK " + json.dumps(pol) + "\n")
        if "inspect" in cmd and "running" in cmd and "acl" not in cmd:
            return self._ok(cmd, "OK commit_preparing=0 pending_confirm=1\n")
        if "inspect" in cmd and "acl" in cmd and "stats" in cmd:
            hits = self._acl_hits
            self._acl_hits += 128
            rows = [f"OK slot=0 rules={self._active_rules} total={self._active_rules} offset=0 limit=256 counter_epoch=1"]
            if self._active_rules == 14:
                actions = [1, 2, 3, 4, 5, 1, 2, 3, 4, 5]
                for i, action in enumerate(actions):
                    rows.append(f"rule={i} acl_id=1 seq={(i + 1) * 10} dir=ingress stage=pre if=2 "
                                f"act={action} pkts={hits} bytes={hits * 128} rl_drops=0 last_ns=100")
                for j, (pseq, phits) in enumerate(((110, hits), (120, 0), (160, hits), (170, 0)), start=10):
                    rows.append(f"rule={j} acl_id=2 seq={pseq} dir=ingress stage=post if=2 "
                                f"act=1 pkts={phits} bytes={phits * 128} rl_drops=0 last_ns=100")
            else:
                actions = [2] * min(2, self._active_rules)
                for i, action in enumerate(actions):
                    rows.append(f"rule={i} acl_id=1 seq={(i + 1) * 10} dir=ingress stage=pre if=2 "
                                f"act={action} pkts={hits} bytes={hits * 128} rl_drops=0 last_ns=100")
            return self._ok(cmd, "\n".join(rows) + "\n")
        if "tx" in cmd and "commit" in cmd:
            self._committed_rules = self._active_rules
            return self._ok(cmd, "OK\n")
        if "tx" in cmd and "discard" in cmd:
            self._active_rules = getattr(self, "_committed_rules", self._active_rules)
            return self._ok(cmd, "OK\n")
        if "tx" in cmd and "rollback" in cmd and "s6-2-trial" in joined:
            self._active_rules -= 1
            self._committed_rules = self._active_rules
            return self._ok(cmd, "OK\n")
        if "acl" in cmd and "rule" in cmd and "add" in cmd:
            if "acl=0" in cmd:
                return self._ok(cmd, "ERR invalid acl=0\n", rc=1)
            if any(tok.startswith("redirect-if=ens") for tok in cmd):
                return self._ok(cmd, "ERR invalid redirect-if\n", rc=1)
            self._active_rules += 1
            return self._ok(cmd, "OK\n")
        if "acl" in cmd and "attach" in cmd and "set" in cmd:
            if any(tok == "acls=0" or tok.startswith("acls=0,") for tok in cmd):
                return self._ok(cmd, "ERR invalid acls=0\n", rc=1)
            return self._ok(cmd, "OK\n")
        if "acl" in cmd and "clear" in cmd:
            self._active_rules = 0
            return self._ok(cmd, "OK\n")
        if "inspect" in cmd and "kernel" in cmd:
            kern = {
                "abi": 15,
                "running": True,
                "attached": True,
                "xdp_mode": "native",
                "bpf_maps": [
                    {"name": "blocked", "entries": 128, "max_entries": 65536, "utilization_pct": 0.2, "memory_bytes": "1024"},
                    {"name": "ops_blocks", "entries": 4, "max_entries": 4096, "utilization_pct": 0.1, "memory_bytes": "512"},
                ],
                "hook_capabilities": {"xdp_native": True, "xdp_generic": True, "tc_egress": True, "xdp_frags": True},
                "map_full_errors": "0",
            }
            return self._ok(cmd, "OK " + json.dumps(kern) + "\n")
        if "inspect" in cmd and "tcp-observer" in cmd:
            return self._ok(cmd, "OK sock_ops=attached established=42\n")
        if "inspect" in cmd and "status" in cmd:
            return self._ok(cmd, "OK state=running\n")
        if "ps" in cmd and "-o" in cmd:
            return self._ok(cmd, "24576\n")
        if "/proc/" in joined and "/fd" in joined:
            return self._ok(cmd, "0\n1\n2\n3\n4\n5\n")
        if "probe-loop" in joined:
            if self.probe_fail:
                return self._ok(cmd, "", "probe failed\n", rc=1)
            with self._lock:
                self._mock_pkts += 10000
            return self._ok(cmd, json.dumps(self._probe_payload()))
        if "iperf3 -4 -B" in joined or "iperf3 -6 -B" in joined:
            with self._lock:
                self._mock_pkts += 10000
            return self._ok(cmd, json.dumps({"end": {"sum_sent": {"bytes": 300_000},
                                                      "sum_received": {"bytes": 300_000}}}, indent=2))
        if "--xdp-buffer-parity-json" in cmd:
            nl = 0 if self.zero_non_linear else 4
            return self._ok(
                cmd,
                "Running LAPIS 0.1.0 kernel checks\n"
                + json.dumps({
                    "acl_path": "xdp.frags",
                    "non_linear_frames": nl,
                    "comparable_acl_frames": 4,
                    "acl_verdict_mismatches": 0,
                    "families": ["ipv4", "ipv6"],
                })
                + "\n54 checks passed, 0 failed\n",
            )
        if "--mode acl-service-probe" in joined:
            outcomes = {str(seq): "delivered" for seq in range(10, 101, 10)}
            if self._active_rules == 14:
                outcomes.update({
                    "30": "timeout", "40": "refused", "50": "timeout",
                    "80": "timeout", "90": "refused", "100": "timeout",
                })
                self.acl_redirects = self._acl_hits * 2
            return self._ok(cmd, json.dumps(outcomes))
        if "paced_gen.py" in joined:
            with self._lock:
                self._mock_pkts += 10000
            return self._ok(cmd, json.dumps({
                "mode": "live", "tx_packets": 10000, "achieved_pps": 1000.0,
                "offered_pps_drift_pct": 0.0, "max_abs_drift_pct": 0.5, "send_errors": 0,
            }))
        if "multi_attack_gen.py" in joined:
            with self._lock:
                self._mock_pkts += 10000
            return self._ok(cmd, json.dumps({"raw_tx_packets": 50000, "raw_achieved_pps": 50000}))
        if (
            "burst_sender.py" in joined or "frag-suite" in joined or "ipv6-suite" in joined
            or "single-vector" in joined or "acl-hit-probe" in joined
            or "frame-sweep" in joined or "domain-shift" in joined
        ):
            with self._lock:
                self._mock_pkts += 10000
            return self._ok(cmd, json.dumps({"tx_packets": 50000, "achieved_pps": 50000}))
        if "# lapis_s10_acl_probe" in joined:
            return self._ok(cmd, json.dumps({"acl_probe_tx": 2}) + "\n")
        if "verify_parity.py" in joined:
            if "--out-json" in cmd:
                out_p = Path(cmd[cmd.index("--out-json") + 1])
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_text(json.dumps({"track_a": {"python_vs_host_c_mismatches": 0, "total_steps": 100,
                                                    "kernel_bpf": {"v4_parity_steps": 100, "mismatches": 0}}}), encoding="utf-8")
            return self._ok(cmd, "OK parity\n")
        if "eval_layer1.py" in joined:
            if "--out-dir" in cmd:
                out_d = Path(cmd[cmd.index("--out-dir") + 1])
                out_d.mkdir(parents=True, exist_ok=True)
                (out_d / "metrics.json").write_text(json.dumps({
                    "suite_1a_in_dist": {"v4A-LODA": {"tp": 95, "tn": 98, "fp": 2, "fn": 5}},
                    "suite_1b_unseen_attacks": {"v4A-LODA": {"tp": 92, "tn": 97, "fp": 3, "fn": 8}},
                }), encoding="utf-8")
            return self._ok(cmd, "OK layer1\n")
        return self._ok(cmd, "OK\n")

    def popen(self, argv, stderr_path=None, cwd=None, stdout_path=None):
        cmd = [str(a) for a in argv]
        self.popens.append(cmd)
        self._next_pid += 1
        joined = " ".join(cmd)
        log_path = None
        stdout_text = None
        rc = 0
        if any("lapis_run" in part for part in cmd):
            for tok in cmd:
                if tok.endswith("lapis_telemetry.jsonl"):
                    log_path = None if self.empty_telemetry else tok
                    if self.empty_telemetry:
                        Path(tok).parent.mkdir(parents=True, exist_ok=True)
                        Path(tok).write_text("", encoding="utf-8")
                    break
        elif "probe-loop" in joined:
            if self.probe_fail:
                rc = 1
                stdout_text = ""
            else:
                with self._lock:
                    self._mock_pkts += 10000
                stdout_text = json.dumps(self._probe_payload()) + "\n"
        elif "tcpdump" in joined and not self.zero_non_linear:
            stdout_text = "\n".join(
                f"12:00:00.{i:06d} IP 198.19.1.1.42000 > 198.18.20.10.9000: UDP, length 2900"
                for i in range(64)
            ) + "\n"
        elif "multi_attack_gen.py" in joined:
            pps = 50000
            for tok in joined.split():
                if tok.startswith("--pps="):
                    pps = int(tok.split("=", 1)[1])
            parts = joined.split()
            if "--pps" in parts:
                idx = parts.index("--pps")
                if idx + 1 < len(parts):
                    try:
                        pps = int(parts[idx + 1].strip("'\""))
                    except ValueError:
                        pass
            stdout_text = json.dumps({
                "raw_tx_packets": pps * 10, "raw_achieved_pps": float(pps),
                "target_pps": pps, "offered_pps_drift_pct": 0.0, "send_errors": 0,
            }) + "\n"
        elif "ablation_gen.py" in joined:
            with self._lock:
                self._mock_pkts += 10000
        elif "burst_sender.py" in joined or "single-vector" in joined or "ipv6-suite" in joined:
            pps = 50000
            parts = joined.split()
            if "--pps" in parts:
                idx = parts.index("--pps")
                if idx + 1 < len(parts):
                    try:
                        pps = int(parts[idx + 1].strip("'\""))
                    except ValueError:
                        pass
            stdout_text = json.dumps({
                "tx_packets": pps * 10, "achieved_pps": float(pps),
                "target_pps": pps, "offered_pps_drift_pct": 0.0, "send_errors": 0,
            }) + "\n"
        return _FakeProc(cmd, pid=self._next_pid, log_path=log_path, stdout_path=stdout_path,
                         stdout_text=stdout_text, rc=rc)

    def put(self, host, local, remote):
        self.calls.append(["scp-put", host, str(local), str(remote)])
        return self._ok(["scp", str(local), f"{host}:{remote}"])

    def get(self, host, remote, local):
        self.calls.append(["scp-get", host, str(remote), str(local)])
        if "ablation_out" in str(local):
            Path(local).parent.mkdir(parents=True, exist_ok=True)
            Path(local).write_text(json.dumps({
                "pure_benign": {"succeeded": 100, "attempted": 100},
                "benign": {"succeeded": 100, "attempted": 100},
                "cgnat_benign": {
                    "succeeded": 100, "attempted": 100, "blocked_ips": 0, "total_ips": 2,
                    "per_ip": {
                        "100.64.24.10": {"attempted": 50, "succeeded": 50},
                        "100.64.24.11": {"attempted": 50, "succeeded": 50},
                    },
                },
                "bots": {
                    "count": 2, "verified_handshake_count": 2,
                    "tx_packets": 100, "offered_packets": 100, "rx_packets": 4, "blocked_packets": 96,
                    "per_ip": {
                        "100.64.24.100": {"tx_pkts": 50, "rx_pkts": 2, "verified_handshake_ok": True},
                        "100.64.24.101": {"tx_pkts": 50, "rx_pkts": 2, "verified_handshake_ok": True},
                    },
                },
            }), encoding="utf-8")
        elif "probe_" in str(local) and not self.probe_fail:
            Path(local).parent.mkdir(parents=True, exist_ok=True)
            Path(local).write_text(json.dumps(self._probe_payload()), encoding="utf-8")
        return self._ok(["scp", remote, str(local)])


class LiveExecutionTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {"LAPIS_BENCHMARK_HISTORY_DIR": ""}))
        self.protocol = manifest.load_protocol()
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.cfg = live_exec.load_testbed_config(environ={
            "LAPIS_NODE1_SSH": "lab@10.0.0.101",
            "LAPIS_NODE3_SSH": "lab@10.0.0.103",
            "LAPIS_BENIGN_SSH_USER": "lab",
        })

    def tearDown(self):
        self.tmp.cleanup()

    def _run_spec(self, scenario, engine="lapis-two-tier-rule", variant="default",
                  profile="smoke", allow_supervised=False, soak_seconds=None):
        spec = self.protocol["scenarios"][scenario]
        caps = manifest.capability_contract(self.protocol)
        tracks, supervised = manifest.engine_contract(self.protocol)
        flags = caps.get(engine, dict.fromkeys(("inline", "host", "ipv4", "ipv6"), True))
        family_status = {
            fam: "supported" if flags[fam] and flags.get(spec["topology"], True) else "unsupported"
            for fam in spec["families"]
        }
        if spec["topology"] == "offline" and engine in caps:
            family_status = dict.fromkeys(family_status, "unsupported")
        sched = dict(self.protocol["schedules"]["soak" if scenario == "S11" else "smoke"])
        if soak_seconds is not None:
            sched["sustain_s"] = soak_seconds
        return {
            "run_id": f"{scenario}-{engine}-{variant}",
            "profile": profile,
            "scenario": scenario,
            "group": scenario.split(".")[0],
            "variant": variant,
            "engine": engine,
            "track": tracks.get(engine, "comparator"),
            "topology": spec["topology"],
            "family_status": family_status,
            "status": "ready",
            "repeat": 1,
            "seed": 2026,
            "schedule": sched,
            "allow_supervised_engines": allow_supervised,
            "requires_supervised_engines": engine in supervised,
        }

    def test_lapis_commands_all_12_variants_and_supervised_opt_in(self):
        log_p = self.root / "log.jsonl"
        cfg_p = self.root / "cfg.bin"
        aud_p = self.root / "audit.jsonl"
        for engine, entry in self.protocol["engines"].items():
            if "mode" not in entry:
                continue
            supervised = engine in engine_names.SUPERVISED_LAPIS_ENGINES
            if supervised:
                with self.assertRaisesRegex(ValueError, "allow-supervised-engines"):
                    live_exec.build_lapis_command(
                        engine, topology="inline", cfg=self.cfg, log_path=log_p,
                        config_file=cfg_p, audit_path=aud_p, allow_supervised_engines=False,
                    )
            cmd_inline = live_exec.build_lapis_command(
                engine, topology="inline", cfg=self.cfg, log_path=log_p,
                config_file=cfg_p, audit_path=aud_p, allow_supervised_engines=supervised,
            )
            self.assertIn("--detection-mode", cmd_inline)
            self.assertEqual(cmd_inline[cmd_inline.index("--detection-mode") + 1], entry["mode"])
            self.assertEqual(cmd_inline[cmd_inline.index("--macro-engine") + 1], entry["macro_engine"])
            self.assertIn("ens18", cmd_inline)
            self.assertIn("ens20", cmd_inline)
            self.assertEqual("--allow-supervised-engines" in cmd_inline, supervised)

            cmd_host = live_exec.build_lapis_command(
                engine, topology="host", cfg=self.cfg, log_path=log_p,
                config_file=cfg_p, audit_path=aud_p, allow_supervised_engines=supervised,
            )
            self.assertIn("--host", cmd_host)
            self.assertIn("--tcp-observer-cgroup", cmd_host)
            self.assertEqual("--allow-supervised-engines" in cmd_host, supervised)

    def test_comparator_activation_and_ebpf_firewall_ipv6_guard(self):
        runner = _MockLiveRunner()
        run_nft = self._run_spec("S1.1", engine="nftables")
        with patch.object(baselines, "activate_baseline", wraps=baselines.activate_baseline) as act:
            ev = live_exec.execute_live_run(
                self.protocol, run_nft, work_dir=self.root / "nft", cfg=self.cfg,
                runner=runner, monotonic=runner.clock,
            )
        act.assert_called_once()
        self.assertEqual(act.call_args.kwargs["protected_ip"], VIP["ipv4"])
        self.assertEqual(act.call_args.kwargs["protected_ip6"], VIP["ipv6"])
        analyzed = orchestrator.analyze_run(self.protocol, run_nft, ev)
        self.assertEqual(analyzed["status"], "valid")

        # ebpf-firewall on IPv6-only S5.1 must be rejected as unsupported
        run_ebpf_v6 = self._run_spec("S5.1", engine="ebpf-firewall")
        self.assertEqual(run_ebpf_v6["family_status"], {"ipv6": "unsupported"})
        with self.assertRaisesRegex(ValueError, "unsupported"):
            with live_exec.activate_engine(self.protocol, run_ebpf_v6, work_dir=self.root / "ebpf",
                                           cfg=self.cfg, runner=runner):
                self.fail("ebpf-firewall should not activate on IPv6-only scenario")

    def test_live_s1_s2_s3_s5_end_to_end(self):
        cases = [
            ("S1.1", "lapis-two-tier-rule", "default", False),
            ("S1.2", "lapis-two-tier-loda", "default", False),
            ("S1.3", "lapis-two-tier-rule", "wire_max", False),
            ("S1.3", "lapis-two-tier-rule", "50000", False),
            ("S2.1", "lapis-two-tier-rule", "default", False),
            ("S2.2", "lapis-two-tier-rule", "default", False),
            ("S2.3", "lapis-two-tier-rule", "default", False),
            ("S2.4", "lapis-two-tier-rule", "default", False),
            ("S2.5", "lapis-two-tier-loda", "default", False),
            ("S2.6", "lapis-two-tier-rule", "default", False),
            ("S3.1", "lapis-two-tier-rule", "default", False),
            ("S3.2", "lapis-two-tier-rf", "default", True),
            ("S3.3", "lapis-two-tier-hst", "default", False),
            ("S5.1", "lapis-two-tier-rule", "default", False),
            ("S5.2", "lapis-two-tier-rule", "default", False),
        ]
        for scenario, engine, variant, allow_sup in cases:
            with self.subTest(scenario=scenario, engine=engine, variant=variant):
                runner = _MockLiveRunner()
                run = self._run_spec(scenario, engine=engine, variant=variant, allow_supervised=allow_sup)
                ev = live_exec.execute_live_run(
                    self.protocol, run, work_dir=self.root / f"{scenario}_{variant}", cfg=self.cfg,
                    runner=runner, monotonic=runner.clock,
                )
                analyzed = orchestrator.analyze_run(self.protocol, run, ev)
                self.assertEqual(analyzed["status"], "valid", analyzed)
                joined = "\n".join(" ".join(c) for c in runner.calls)
                if scenario == "S3.1":
                    self.assertIn("reflector.py setup", joined)
                    self.assertIn("reflector.py remove", joined)
                    popens_joined = "\n".join(" ".join(c) for c in runner.popens)
                    self.assertIn("--vector ntp_amp", popens_joined)
                if scenario == "S3.2":
                    self.assertIn("--morph-min-s 5 --morph-max-s 10", joined)
                if scenario == "S1.3" and variant == "wire_max":
                    expected_wm = self.protocol["hardware_profiles"]["virtio_single_queue"]["wire_max_pps"]
                    self.assertIn(f"--pps {expected_wm}", joined)
                if scenario == "S1.2":
                    self.assertIn("84", analyzed["metrics"]["rate_search"]["ipv6"])
                    self.assertIn("64", analyzed["metrics"]["rate_search"]["ipv6"])

    def test_live_s4_gro_toggle_and_guaranteed_restore(self):
        runner = _MockLiveRunner()
        run = self._run_spec("S4.4", engine="lapis-two-tier-rule")
        ev = live_exec.execute_live_run(
            self.protocol, run, work_dir=self.root / "s4_4", cfg=self.cfg,
            runner=runner, monotonic=runner.clock,
        )
        analyzed = orchestrator.analyze_run(self.protocol, run, ev)
        self.assertEqual(analyzed["status"], "valid", analyzed)
        self.assertTrue(analyzed["metrics"]["acl_parity"]["identical_verdicts"])
        self.assertEqual(analyzed["metrics"]["acl_parity"]["non_linear_frames"], 4)
        self.assertEqual(ev["observations"]["acl_path"], "xdp.frags")
        off, on = (ev["observations"][f"gro_{state}_pass"] for state in ("off", "on"))
        self.assertEqual(set(off["families"]), {"ipv4", "ipv6"})
        self.assertEqual(set(on["families"]), {"ipv4", "ipv6"})
        self.assertEqual(sum(sample["seconds"] for phase in (off, on) for sample in phase["families"].values()),
                         run["schedule"]["sustain_s"])
        gro_cmds = [" ".join(c) for c in runner.calls if "ethtool" in c and "-K" in c]
        self.assertTrue(any("gro on" in c for c in gro_cmds))
        self.assertTrue(gro_cmds[-1].startswith("sudo -n ethtool -K ens18 gro off"))

        # Even if traffic fails mid-run, gro off MUST still be restored in finally
        runner_err = _MockLiveRunner()
        runner_err.gro_only_failure = "iperf3"
        with self.assertRaisesRegex(RuntimeError, "injected failure"):
            live_exec.execute_live_run(
                self.protocol, run, work_dir=self.root / "s4_4_err", cfg=self.cfg,
                runner=runner_err, monotonic=runner_err.clock,
            )
        gro_err_cmds = [" ".join(c) for c in runner_err.calls if "ethtool" in c and "-K" in c]
        self.assertTrue(any("gro on" in c for c in gro_err_cmds))
        self.assertTrue(any("gro off" in c for c in gro_err_cmds))

    def test_comparator_detaches_stale_xdp_and_micro_ground_truth_keeps_fp_honest(self):
        # 1. Even a comparator-only run must detach stale XDP and stop lapisd.service
        runner = _MockLiveRunner()
        run_none = self._run_spec("S1.1", engine="none")
        ev = live_exec.execute_live_run(
            self.protocol, run_none, work_dir=self.root / "none_clean", cfg=self.cfg,
            runner=runner, monotonic=runner.clock,
        )
        self.assertEqual(orchestrator.analyze_run(self.protocol, run_none, ev)["status"], "valid")
        joined = "\n".join(" ".join(c) for c in runner.calls)
        self.assertIn("ip link set dev ens18 xdp off", joined)
        self.assertIn("rm -rf -- /sys/fs/bpf/lapis", joined)

        # 2. A falsely blocked benign IP MUST be scored as False Positive (label=0, pred=1), NEVER TP!
        cls = live_exec._build_micro_source_classification(
            [
                {"ip": "198.18.10.10", "action": "block", "loda_score": 820},
                {"ip": "198.19.1.5", "action": "block", "loda_score": 950},
            ],
            ["ipv4"],
        )
        self.assertEqual(cls["labels"], [0, 1])
        self.assertEqual(cls["predictions"], [1, 1])

    def test_live_s6_valid_actions_and_scale_1024(self):
        runner1 = _MockLiveRunner()
        run1 = self._run_spec("S6.1", engine="lapis-two-tier-rule")
        ev1 = live_exec.execute_live_run(
            self.protocol, run1, work_dir=self.root / "s6_1", cfg=self.cfg,
            runner=runner1, monotonic=runner1.clock,
        )
        self.assertEqual(orchestrator.analyze_run(self.protocol, run1, ev1)["status"], "valid")
        self.assertEqual(set(ev1["observations"]["actions"]),
                         {"permit-inspect", "permit-bypass", "drop", "reject", "redirect"})

        runner2 = _MockLiveRunner()
        run2 = self._run_spec("S6.2", engine="lapis-two-tier-rule", variant="1024")
        ev2 = live_exec.execute_live_run(
            self.protocol, run2, work_dir=self.root / "s6_2_1024", cfg=self.cfg,
            runner=runner2, monotonic=runner2.clock,
        )
        self.assertEqual(orchestrator.analyze_run(self.protocol, run2, ev2)["status"], "valid")
        self.assertEqual(ev2["observations"]["loaded_rules"], 1024)
        joined1 = "\n".join(" ".join(c) for c in runner1.calls)
        self.assertIn("acl=1", joined1)
        self.assertIn("redirect-if=inside", joined1)
        self.assertNotIn("acl=0", joined1)
        self.assertNotIn("redirect-if=ens20", joined1)
        joined = "\n".join(" ".join(c) for c in runner2.calls)
        self.assertIn("acls=1,2,3,4,5,6,7,8", joined)
        self.assertNotIn("acl=0", joined)
        self.assertIn("tx rollback --persist-id s6-2-trial", joined)

    def test_live_s7_micro_warmup_gate_and_cleanup(self):
        for scenario, expected_ablation in (("S7.1", "s2_shared24_mixed"), ("S7.2", "s1_lowrate_pulsing")):
            with self.subTest(scenario=scenario):
                runner = _MockLiveRunner(s7_warmup_polls=2)
                run = self._run_spec(scenario, engine="lapis-two-tier-loda")
                ev = live_exec.execute_live_run(
                    self.protocol, run, work_dir=self.root / scenario, cfg=self.cfg,
                    runner=runner, monotonic=runner.clock,
                )
                analyzed = orchestrator.analyze_run(self.protocol, run, ev)
                self.assertEqual(analyzed["status"], "valid", analyzed)
                self.assertTrue(ev["observations"]["ml_ready"])
                self.assertGreaterEqual(ev["observations"]["population_observations"], 128)
                self.assertGreater(ev["observations"]["verified_sources"], 0)
                self.assertEqual(ev["observations"]["ablation_scenario"], expected_ablation)
                joined = "\n".join(" ".join(c) for c in runner.calls)
                self.assertIn("ablation_gen.py setup-ips", joined)
                self.assertIn("ablation_gen.py cleanup-ips", joined)
                # Ensure trigger file touch happens AFTER ml_ready polling (distinct from end-of-run pop_ready_obs read)
                touch_idx = next(i for i, c in enumerate(runner.calls) if "touch" in " ".join(c))
                pre_touch_status = [
                    i for i, c in enumerate(runner.calls)
                    if "ddos" in c and "status" in c and i < touch_idx
                ]
                self.assertGreaterEqual(len(pre_touch_status), 2)
                self.assertGreater(touch_idx, max(pre_touch_status))

    def test_live_s8_domain_shift_offline_parity_and_boiling_frog(self):
        for scenario, engine, allow_sup in (
            ("S8.1", "lapis-two-tier-rf", True),
            ("S8.2", "lapis-two-tier-loda", False),
            ("S8.3", "lapis-two-tier-loda", False),
        ):
            with self.subTest(scenario=scenario):
                runner = _MockLiveRunner()
                run = self._run_spec(scenario, engine=engine, allow_supervised=allow_sup)
                ev = live_exec.execute_live_run(
                    self.protocol, run, work_dir=self.root / scenario, cfg=self.cfg,
                    runner=runner, monotonic=runner.clock,
                )
                analyzed = orchestrator.analyze_run(self.protocol, run, ev)
                self.assertEqual(analyzed["status"], "valid", analyzed)
                joined = "\n".join(" ".join(c) for c in runner.calls)
                if scenario == "S8.1":
                    self.assertIn("paced_gen.py --regime flash_crowd", joined)
                    self.assertIn("multi_attack_gen.py", joined)
                elif scenario == "S8.2":
                    self.assertIn("verify_parity.py --kernel", joined)
                    self.assertIn("eval_layer1.py", joined)
                else:
                    self.assertIn("paced_gen.py --regime low_and_slow_ramp", joined)
                    self.assertIn("macro_drift", analyzed["metrics"])
                    self.assertIn("micro_drift", analyzed["metrics"])

    def test_live_s9_2_host_mode_and_guaranteed_inline_restore(self):
        for variant in ("H1", "H2_H3"):
            with self.subTest(variant=variant):
                runner = _MockLiveRunner()
                run = self._run_spec("S9.2", engine="lapis-two-tier-rule", variant=variant)
                ev = live_exec.execute_live_run(
                    self.protocol, run, work_dir=self.root / f"s9_2_{variant}", cfg=self.cfg,
                    runner=runner, monotonic=runner.clock,
                )
                analyzed = orchestrator.analyze_run(self.protocol, run, ev)
                self.assertEqual(analyzed["status"], "valid", analyzed)
                setup_modes = [
                    c[c.index("--mode") + 1]
                    for c in runner.calls
                    if any("setup_testbed_v2.sh" in tok for tok in c) and "--mode" in c
                ]
                self.assertEqual(setup_modes[0], "host-2vm")
                self.assertIn("check", setup_modes)
                self.assertEqual(setup_modes[-1], "inline-3vm")
                self.assertTrue(any("--host" in p and "--tcp-observer-cgroup" in p for p in runner.popens))

        # Guaranteed restore to inline-3vm even when an exception occurs mid-H2_H3
        runner_fail = _MockLiveRunner(fail_on_substring="multi_attack_gen.py")
        run_fail = self._run_spec("S9.2", engine="lapis-two-tier-rule", variant="H2_H3")
        with self.assertRaisesRegex(RuntimeError, "injected failure"):
            live_exec.execute_live_run(
                self.protocol, run_fail, work_dir=self.root / "s9_2_fail", cfg=self.cfg,
                runner=runner_fail, monotonic=runner_fail.clock,
            )
        setup_modes_fail = [
            c[c.index("--mode") + 1]
            for c in runner_fail.calls
            if any("setup_testbed_v2.sh" in tok for tok in c) and "--mode" in c
        ]
        self.assertEqual(setup_modes_fail[0], "host-2vm")
        self.assertEqual(setup_modes_fail[-1], "inline-3vm")

    def test_live_s10_sigkill_adoption_and_s11_soak(self):
        runner10 = _MockLiveRunner()
        run10 = self._run_spec("S10", engine="lapis-two-tier-rule")
        ev10 = live_exec.execute_live_run(
            self.protocol, run10, work_dir=self.root / "s10", cfg=self.cfg,
            runner=runner10, monotonic=runner10.clock,
        )
        analyzed10 = orchestrator.analyze_run(self.protocol, run10, ev10)
        self.assertEqual(analyzed10["status"], "valid", analyzed10)
        self.assertTrue(analyzed10["metrics"]["adoption"]["meets_target"])
        self.assertTrue(any("pgrep" in c and "-P" in c for c in runner10.calls))
        self.assertTrue(any("pkill" in c and "-KILL" in c and "-P" in c for c in runner10.calls))
        self.assertTrue(any("probe-loop" in " ".join(p) for p in runner10.popens))
        lapis_launches = [p for p in runner10.popens if any("lapis_run" in tok for tok in p)]
        self.assertEqual(len(lapis_launches), 2)

        runner11 = _MockLiveRunner()
        run11 = self._run_spec("S11", engine="lapis-two-tier-loda", profile="soak", soak_seconds=12)
        ev11 = live_exec.execute_live_run(
            self.protocol, run11, work_dir=self.root / "s11", cfg=self.cfg,
            runner=runner11, monotonic=runner11.clock,
            soak_options={"tx_interval_s": 4.0, "wave_interval_s": 4.0, "sample_interval_s": 3.0},
        )
        analyzed11 = orchestrator.analyze_run(self.protocol, run11, ev11)
        latency = json.loads((self.root / "s11" / "benchmark_latency.json").read_text())
        self.assertGreaterEqual(len(latency["intervals"]), 2)
        self.assertEqual(latency["intervals"][0]["services"]["https"]["attempted"], 2)
        self.assertEqual(latency["intervals"][0]["oob"]["samples"], 2)
        self.assertEqual(analyzed11["status"], "valid", analyzed11)
        self.assertGreaterEqual(ev11["observations"]["tx_cycles"], 1)
        self.assertGreaterEqual(ev11["observations"]["attack_waves"], 1)
        self.assertIsNotNone(analyzed11["metrics"]["callbacks"]["mean_cb_ns"])
        self.assertIsNotNone(analyzed11["metrics"]["process"]["rss_mib_per_hour"])
        self.assertIsNotNone(analyzed11["metrics"]["map"]["occupancy_pct_per_hour"])

    def test_live_campaign_resume_tx_loss_invalidation_and_cli_wire(self):
        out_dir = self.root / "live_out"
        run_ok = self._run_spec("S1.1", engine="lapis-two-tier-rule")
        runner = _MockLiveRunner()
        with redirect_stdout(io.StringIO()):
            rc = live_exec.run_live_campaign(
                self.protocol, [run_ok], out_dir=out_dir, resume=False,
                runner=runner, monotonic=runner.clock,
            )
        self.assertEqual(rc, 0)
        self.assertTrue((out_dir / "evidence" / f"{run_ok['run_id']}.json").is_file())
        self.assertEqual(manifest.read_json(out_dir / "analysis.json")["completed"], 1)

        # Resume skips already-valid live run
        runner_resume = _MockLiveRunner()
        with redirect_stdout(io.StringIO()):
            rc2 = live_exec.run_live_campaign(
                self.protocol, [run_ok], out_dir=out_dir, resume=True,
                runner=runner_resume, monotonic=runner_resume.clock,
            )
        self.assertEqual(rc2, 0)
        self.assertEqual(manifest.read_json(out_dir / "analysis.json")["resumed"], 1)
        self.assertEqual(runner_resume.calls, [])

        # Generator TX loss > 0.1% automatically invalidates live run
        runner_loss = _MockLiveRunner(tx_drop_delta=500)
        ev_loss = live_exec.execute_live_run(
            self.protocol, run_ok, work_dir=self.root / "loss", cfg=self.cfg,
            runner=runner_loss, monotonic=runner_loss.clock,
        )
        analyzed_loss = orchestrator.analyze_run(self.protocol, run_ok, ev_loss)
        self.assertEqual(analyzed_loss["status"], "invalid")
        self.assertIn("generator_tx_loss", analyzed_loss["invalid_reasons"])

        # CLI --run --live wiring
        with patch.object(live_exec, "run_live_campaign", return_value=0) as mock_live, \
                patch.object(manifest, "testbed_lock") as mock_lock, \
                redirect_stdout(io.StringIO()):
            mock_lock.return_value.__enter__.return_value = None
            mock_lock.return_value.__exit__.return_value = None
            rc_cli = orchestrator.main(["--profile", "smoke", "--run", "--live",
                                        "--out-dir", str(self.root / "cli_out")])
        self.assertEqual(rc_cli, 0)
        mock_live.assert_called_once()

    def test_traffic_probe_loop_and_packet_builders(self):
        now = [0.0]

        def fake_mono():
            return now[0]

        def fake_sleep(sec):
            now[0] += sec

        def fake_probe(family, seed, ssh_user, ssh_key):
            return [
                {"service": svc, "family": family, "attempted": 1, "completed": 1, "latency_ms": 1.5}
                for svc in traffic.SERVICES
            ]

        summary = traffic.run_probe_loop(
            ("ipv4", "ipv6"), 2.0, 2026, "lab", Path("key"),
            interval_s=1.0, probe_fn=fake_probe, monotonic=fake_mono, sleep=fake_sleep,
        )
        self.assertEqual(summary["attempted"], 24)
        self.assertEqual(summary["completed"], 24)
        self.assertEqual(len(summary["buckets"]), 2)

        smac, dmac = "bc:24:11:81:19:8b", "bc:24:11:62:80:25"
        self.assertEqual(len(traffic.build_frame_sweep_packet("ipv6", 64, smac, dmac, 1)), 60)
        self.assertEqual(len(traffic.build_frame_sweep_packet("ipv6", 84, smac, dmac, 1)), 80)
        self.assertEqual(len(traffic.build_frame_sweep_packet("ipv4", 64, smac, dmac, 1)), 60)
        self.assertGreater(len(traffic.build_ntp_amp_frame(smac, dmac, 1)), 400)
        self.assertEqual(len(traffic.build_fragment_frames("torture", "ipv4", smac, dmac)), 4)
        self.assertEqual(len(traffic.build_fragment_frames("torture", "ipv6", smac, dmac)), 3)
        self.assertEqual(len(traffic.build_ipv6_torture_frames(smac, dmac)), 8)
        self.assertEqual(len(traffic.build_ipv6_torture_frames(smac, dmac, include_bad_checksum=True)), 9)

    def test_byte_level_rfc_checksums_across_all_generators(self):
        import shutil
        import socket
        import struct
        import sys

        node1_dir = Path(__file__).resolve().parents[3] / "experiments" / "testbed" / "node1"
        if str(node1_dir) not in sys.path:
            sys.path.insert(0, str(node1_dir))
        import burst_sender  # noqa: E402
        import frames as lab_frames  # noqa: E402

        def _verify_l2_frame(pkt: bytes, *, expect_valid_l4: bool = True):
            self.assertGreaterEqual(len(pkt), 60, f"L2 frame shorter than 60B: {len(pkt)}")
            off = 12
            etype = struct.unpack_from("!H", pkt, off)[0]
            off += 2
            if etype == 0x8100:
                etype = struct.unpack_from("!H", pkt, off + 2)[0]
                off += 4
            if etype == 0x0806:
                return
            if etype == 0x0800:
                ihl = (pkt[off] & 0x0F) * 4
                tot_len = struct.unpack_from("!H", pkt, off + 2)[0]
                self.assertLessEqual(off + tot_len, len(pkt))
                self.assertEqual(lab_frames.checksum(pkt[off:off + ihl]), 0, "bad IPv4 header checksum")
                frag_off = struct.unpack_from("!H", pkt, off + 6)[0] & 0x1FFF
                mf = bool(struct.unpack_from("!H", pkt, off + 6)[0] & 0x2000)
                if frag_off > 0 or mf or not expect_valid_l4:
                    return
                proto = pkt[off + 9]
                l4 = pkt[off + ihl:off + tot_len]
                if proto == 1:
                    self.assertEqual(lab_frames.checksum(l4), 0, "bad ICMPv4 checksum")
                elif proto in (6, 17):
                    pseudo = pkt[off + 12:off + 20] + struct.pack("!BBH", 0, proto, len(l4))
                    self.assertEqual(lab_frames.checksum(pseudo + l4), 0, f"bad IPv4 proto={proto} checksum")
                return
            if etype == 0x86DD:
                plen = struct.unpack_from("!H", pkt, off + 4)[0]
                nh = pkt[off + 6]
                src6 = pkt[off + 8:off + 24]
                dst6 = pkt[off + 24:off + 40]
                cur = off + 40
                end = cur + plen
                self.assertLessEqual(end, len(pkt))
                # Walk IPv6 extension headers (RH0=43, Frag=44, DestOpts=60)
                while nh in (43, 44, 60):
                    if nh == 44:
                        fh_next = pkt[cur]
                        off_flags = struct.unpack_from("!H", pkt, cur + 2)[0]
                        cur += 8
                        nh = fh_next
                        if (off_flags & 0xFFF9) != 0:
                            # Non-atomic fragment; L4 checksum spans reassembled packet
                            return
                    elif nh == 43:
                        ext_len = (pkt[cur + 1] + 1) * 8
                        nh = pkt[cur]
                        cur += ext_len
                    else:
                        ext_len = (pkt[cur + 1] + 1) * 8
                        nh = pkt[cur]
                        cur += ext_len
                if nh == 59 or not expect_valid_l4:
                    return
                l4 = pkt[cur:end]
                pseudo = src6 + dst6 + struct.pack("!IHBB", len(l4), 0, 0, nh)
                self.assertEqual(lab_frames.checksum(pseudo + l4), 0, f"bad IPv6 nh={nh} checksum")
                if nh == 17:
                    udp_ck = struct.unpack_from("!H", l4, 6)[0]
                    self.assertNotEqual(udp_ck, 0, "RFC 8200 forbids zero UDPv6 checksum")
                if nh == 58 and l4[0] == 2:
                    # Also verify quoted UDP checksum inside Forged PTB
                    q_ip6 = l4[8:48]
                    q_l4 = l4[48:]
                    q_pseudo = q_ip6[8:24] + q_ip6[24:40] + struct.pack("!IHBB", len(q_l4), 0, 0, q_ip6[6])
                    self.assertEqual(lab_frames.checksum(q_pseudo + q_l4), 0, "bad quoted UDPv6 checksum in PTB")
                return
            self.fail(f"unexpected EtherType 0x{etype:04x}")

        smac, dmac = "bc:24:11:81:19:8b", "bc:24:11:62:80:25"
        # 1. traffic: frame sweep, NTP amp, S4.1/S4.2/S4.3 fragments, S5.2 torture, VLAN hit-path
        for fam, sizes in (("ipv4", (64, 128, 512, 1518, "IMIX")), ("ipv6", (64, 84, 128, 512, 1518, "IMIX"))):
            for sz in sizes:
                _verify_l2_frame(traffic.build_frame_sweep_packet(fam, sz, smac, dmac, 3))
        _verify_l2_frame(traffic.build_ntp_amp_frame(smac, dmac, 5))
        for fam in ("ipv4", "ipv6"):
            for sub in ("valid", "torture", "flood"):
                for f in traffic.build_fragment_frames(sub, fam, smac, dmac, seed=7):
                    _verify_l2_frame(f)
            _verify_l2_frame(traffic.build_vlan_udp_packet(fam, smac, dmac, 227, 1))
        for idx, f in enumerate(traffic.build_ipv6_torture_frames(smac, dmac, seed=3)):
            with self.subTest(ipv6_torture_idx=idx):
                _verify_l2_frame(f)
        # 2. frames.py templates & burst_sender pool
        tpl = lab_frames.make_template(lab_frames.mac_bytes(smac), lab_frames.mac_bytes(dmac))
        for prof in ("arp", "syn", "icmp", "udp", "dns-amp"):
            _verify_l2_frame(tpl({"profile": prof, "size": 64}, 2))
        for mode in ("shared24", "disjoint"):
            for f in burst_sender._build_pool("mix", smac, dmac, pool_size=16, ip_mode=mode, seed=11):
                _verify_l2_frame(f)
        # 3. lapis_txgen --dump-frames byte-level verification
        txgen_bin = traffic.resolve_txgen_binary()
        if txgen_bin is not None:
            for fam, prof in (("ipv4", "syn"), ("ipv4", "udp"), ("ipv4", "icmp"), ("ipv4", "dns"),
                              ("ipv6", "syn"), ("ipv6", "udp"), ("ipv6", "icmpv6"), ("ipv6", "imix")):
                r = subprocess.run(
                    [str(txgen_bin), "--family", fam, "--profile", prof, "--dump-frames", "4"],
                    check=True, capture_output=True, text=True,
                )
                lines = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
                self.assertEqual(len(lines), 4)
                for ln in lines:
                    _verify_l2_frame(bytes.fromhex(ln))

    def test_protocol_driven_scenarios_and_preflight_cli(self):
        # 1. S2.5 must NEVER pass --dns-direct and MUST send pure DNS amp via traffic.py (not 5-vector multi_attack_gen)
        runner_s25 = _MockLiveRunner()
        run_s25 = self._run_spec("S2.5", engine="lapis-two-tier-rule")
        ev_s25 = live_exec.execute_live_run(
            self.protocol, run_s25, work_dir=self.root / "s2_5_check", cfg=self.cfg,
            runner=runner_s25, monotonic=runner_s25.clock,
        )
        self.assertEqual(orchestrator.analyze_run(self.protocol, run_s25, ev_s25)["status"], "valid")
        joined_s25 = "\n".join(" ".join(c) for c in runner_s25.calls)
        self.assertNotIn("--dns-direct", joined_s25)
        self.assertNotIn("multi_attack_gen.py", joined_s25)
        self.assertIn("--vector dns_amp", joined_s25)

        # 2. S4.2 & S5.2 must honor schedule sustain_s (not hardcoded 5s)
        for sc in ("S4.2", "S5.2"):
            runner_s = _MockLiveRunner()
            run_s = self._run_spec(sc, engine="lapis-two-tier-rule")
            run_s["schedule"]["sustain_s"] = 17
            ev_s = live_exec.execute_live_run(
                self.protocol, run_s, work_dir=self.root / f"sched_{sc}", cfg=self.cfg,
                runner=runner_s, monotonic=runner_s.clock,
            )
            self.assertEqual(ev_s["observations"]["sustain_s"], 17)
            joined_s = "\n".join(" ".join(c) for c in runner_s.calls)
            self.assertIn("--duration-s 17", joined_s)

        # 3. Orchestrator --preflight --dry-run passes for both VM virtio & Baremetal 10GbE X540-T
        for prof, hw in (("smoke", "virtio_single_queue"), ("core", "bare_metal_multi_queue")):
            out_dir = self.root / f"preflight_{prof}_{hw}"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = orchestrator.main([
                    "--profile", prof, "--hardware-profile", hw,
                    "--preflight", "--dry-run", "--out-dir", str(out_dir),
                ])
            self.assertEqual(rc, 0, buf.getvalue())
            self.assertIn(f"Preflight OK ({hw})", buf.getvalue())
            plan = manifest.read_json(out_dir / "plan.json")
            self.assertTrue(plan["preflight"]["ok"])
            self.assertEqual(len(plan["preflight"]["checks"]["reflector_subnets"]["reflectors"]), 4)

    def test_sync_node1_bundle_lapisd_stop_restore_and_recover_systemd(self):
        runner = _MockLiveRunner(lapisd_active=True)
        res = live_exec.sync_node1_bundle(runner, self.cfg)
        self.assertIn("experiments/benchmarks/campaign", res["synced_paths"])
        self.assertIn("experiments/testbed/node1", res["synced_paths"])
        joined = "\n".join(" ".join(c) for c in runner.calls)
        self.assertIn("scp-put", joined)
        self.assertIn("node1_gen.py", joined)
        self.assertIn("attack_profiles.py", joined)

        # Active lapisd.service is stopped before lapis_run and restored in finally
        run = self._run_spec("S1.1", engine="lapis-two-tier-rule")
        ev = live_exec.execute_live_run(
            self.protocol, run, work_dir=self.root / "lapisd_lifecycle", cfg=self.cfg,
            runner=runner, monotonic=runner.clock,
        )
        self.assertEqual(orchestrator.analyze_run(self.protocol, run, ev)["status"], "valid")
        self.assertTrue(runner.lapisd_active)
        joined2 = "\n".join(" ".join(c) for c in runner.calls)
        self.assertIn("systemctl stop lapisd.service", joined2)
        self.assertIn("systemctl start lapisd.service", joined2)
        self.assertIn("lapis-bench-nginx.service", joined2)
        self.assertNotIn("node3_service.py", joined2)

    def test_zero_fabrication_negative_gates_mark_invalid(self):
        # 1. Failed benign probe MUST produce status=invalid (never 100% BSR fallback)
        run_s1 = self._run_spec("S1.1", engine="lapis-two-tier-rule")
        out_probe = self.root / "neg_probe"
        with redirect_stdout(io.StringIO()):
            rc = live_exec.run_live_campaign(
                self.protocol, [run_s1], out_dir=out_probe, resume=False,
                runner=_MockLiveRunner(probe_fail=True),
            )
        self.assertEqual(rc, 1)
        rec = manifest.read_json(out_probe / run_s1["run_id"] / "run_manifest.json")
        self.assertEqual(rec["status"], "invalid")

        # 2. S1.2 zero forwarded packets MUST NOT fabricate forwarded == offered
        run_s12 = self._run_spec("S1.2", engine="lapis-two-tier-loda")
        runner_z = _MockLiveRunner(zero_fwd=True)
        ev_s12 = live_exec.execute_live_run(
            self.protocol, run_s12, work_dir=self.root / "neg_s12", cfg=self.cfg,
            runner=runner_z, monotonic=runner_z.clock,
        )
        an_s12 = orchestrator.analyze_run(self.protocol, run_s12, ev_s12)
        self.assertIsNone(an_s12["metrics"]["rate_search"]["ipv4"]["64"]["ndr_pps"])
        self.assertEqual(ev_s12["measurements"]["rate_search"]["ipv4"]["64"][0]["forwarded"], 0)

        # 3. Empty daemon JSONL (missing cb_ns) MUST produce status=invalid (never cb_ns=12000 fallback)
        out_cb = self.root / "neg_cb"
        with redirect_stdout(io.StringIO()):
            rc_cb = live_exec.run_live_campaign(
                self.protocol, [run_s1], out_dir=out_cb, resume=False,
                runner=_MockLiveRunner(empty_telemetry=True),
            )
        self.assertEqual(rc_cb, 1)
        rec_cb = manifest.read_json(out_cb / run_s1["run_id"] / "run_manifest.json")
        self.assertEqual(rec_cb["status"], "invalid")

        # 4. lapisctl non-zero rc / ERR MUST fail loud -> status=invalid
        run_s6 = self._run_spec("S6.1", engine="lapis-two-tier-rule")
        out_ctl = self.root / "neg_ctl"
        with redirect_stdout(io.StringIO()):
            rc_ctl = live_exec.run_live_campaign(
                self.protocol, [run_s6], out_dir=out_ctl, resume=False,
                runner=_MockLiveRunner(lapisctl_fail_cmd="acl rule add"),
            )
        self.assertEqual(rc_ctl, 1)
        rec_ctl = manifest.read_json(out_ctl / run_s6["run_id"] / "run_manifest.json")
        self.assertEqual(rec_ctl["status"], "invalid")

        # 5. S4.4 zero observed non-linear frames MUST produce status=invalid (never tx_sent // 2)
        run_s44 = self._run_spec("S4.4", engine="lapis-two-tier-rule")
        runner_nl = _MockLiveRunner(zero_non_linear=True)
        ev_s44 = live_exec.execute_live_run(
            self.protocol, run_s44, work_dir=self.root / "neg_s44", cfg=self.cfg,
            runner=runner_nl, monotonic=runner_nl.clock,
        )
        an_s44 = orchestrator.analyze_run(self.protocol, run_s44, ev_s44)
        self.assertEqual(an_s44["status"], "invalid")

        # 6. S8.3 missing real micro_drift BPF map MUST produce status=invalid (never hardcoded samples)
        run_s83 = self._run_spec("S8.3", engine="lapis-two-tier-loda")
        out_s83 = self.root / "neg_s83"
        with redirect_stdout(io.StringIO()):
            rc_s83 = live_exec.run_live_campaign(
                self.protocol, [run_s83], out_dir=out_s83, resume=False,
                runner=_MockLiveRunner(zero_micro_drift=True),
            )
        self.assertEqual(rc_s83, 1)
        rec_s83 = manifest.read_json(out_s83 / run_s83["run_id"] / "run_manifest.json")
        self.assertEqual(rec_s83["status"], "invalid")

    def test_meta_audit_regressions_dns_amp_frames_reflector_cleanup_and_probe_co(self):
        import struct
        import frames as lab_frames

        def _assert_v4_checksums(frame: bytes) -> None:
            ip = frame[14:34]
            self.assertEqual(lab_frames.checksum(ip), 0)
            ip_tot = struct.unpack_from("!H", ip, 2)[0]
            proto = ip[9]
            l4 = frame[34:14 + ip_tot]
            pseudo = ip[12:20] + struct.pack("!BBH", 0, proto, len(l4))
            self.assertEqual(lab_frames.checksum(pseudo + l4), 0)

        # 1. traffic.build_dns_amp_frame builds valid RFC 1035 DNS response (sport=53, QR=1)
        smac, dmac = "02:24:11:00:00:01", "bc:24:11:62:80:25"
        dns_frame = traffic.build_dns_amp_frame(smac, dmac, 7)
        _assert_v4_checksums(dns_frame)
        sport, dport = struct.unpack_from("!HH", dns_frame, 34)
        dns_flags = struct.unpack_from("!H", dns_frame, 44)[0]
        self.assertEqual(sport, 53)
        self.assertGreaterEqual(dport, 50000)
        self.assertTrue(dns_flags & 0x8000, "DNS response must set QR=1")

        # 2. frames.py masks ident >= 65536 and avoids excess L2 zero padding on large SYN
        tpl = lab_frames.make_template(lab_frames.mac_bytes(smac), lab_frames.mac_bytes(dmac))
        big_syn = tpl({"profile": "syn", "size": 512, "src_ip": "198.19.1.1", "dst_ip": "198.18.20.10"}, 70000)
        _assert_v4_checksums(big_syn)
        self.assertEqual(len(big_syn), 512)
        self.assertEqual(14 + struct.unpack_from("!H", big_syn, 16)[0], 512)

        # 3. _reflectors_active cleans up node1 reflector netns if node2 route setup fails
        class _FailRouteRunner(_MockLiveRunner):
            def run(self, argv, timeout=60):
                if "ip" in argv and "route" in argv and "replace" in argv:
                    return self._ok(argv, "", "route fail", rc=1)
                return super().run(argv, timeout=timeout)

        fr = _FailRouteRunner()
        with self.assertRaisesRegex(RuntimeError, "reflector route on node2"):
            with live_exec._reflectors_active(fr, self.cfg):
                pass
        calls_joined = [" ".join(c) for c in fr.calls]
        setup_idx = next(i for i, c in enumerate(calls_joined) if "reflector.py setup" in c)
        self.assertTrue(any("reflector.py remove" in c for c in calls_joined[setup_idx + 1:]))

        # 4. _measure_probe measures latency from scheduled_at (eliminates residual thread-pool CO)
        ticks = iter([10.050, 10.060])  # started 50ms after scheduled due=10.000, finished at +60ms
        with patch.object(traffic, "udp_echo", return_value=True):
            row = traffic._measure_probe(
                "udp_echo", "ipv4", 1, None, scheduled_at=10.000, monotonic=lambda: next(ticks),
            )
        self.assertAlmostEqual(row["schedule_lag_ms"], 50.0, places=2)
        self.assertAlmostEqual(row["ok_latency_ms"], 60.0, places=2)

    def test_campaign_audit_regressions(self):
        from experiments.benchmarks import baselines

        # 1. iproute2 6.x returns xdp.attached as a list of dicts and xdp.mode as int
        class _IpLinkRunner(_MockLiveRunner):
            def __init__(self, payload):
                super().__init__()
                self._payload = payload

            def run(self, argv, timeout=60):
                if argv[:4] == ["ip", "-j", "link", "show"]:
                    return self._ok(argv, json.dumps(self._payload))
                return super().run(argv, timeout=timeout)

        modern = [{"ifname": "ens18", "xdp": {"mode": 1, "prog": {"id": 9}, "attached": [{"mode": 1, "prog": {"id": 9}}]}}]
        legacy = [{"ifname": "ens18", "xdp": {"attached": 2}}]
        attached_only = [{"ifname": "ens18", "xdp": {"attached": [{"mode": 1, "prog": {"id": 9}}]}}]
        self.assertEqual(baselines.read_xdp_attach_mode(_IpLinkRunner(modern), "ens18"), "native")
        self.assertEqual(baselines.read_xdp_attach_mode(_IpLinkRunner(legacy), "ens18"), "generic")
        self.assertEqual(baselines.read_xdp_attach_mode(_IpLinkRunner(attached_only), "ens18"), "native")
        self.assertIsNone(baselines.read_xdp_attach_mode(_IpLinkRunner([{"ifname": "ens18"}]), "ens18"))

        # 2. _commit_and_confirm waits through writing -> finishing -> idle (never exits on writing)
        states = iter([
            "OK commit_preparing=0 persistence=writing\n",
            "OK commit_preparing=0 persistence=finishing\n",
            "OK commit_preparing=0 persistence=idle\n",
        ])

        class _PersistRunner(_MockLiveRunner):
            def run(self, argv, timeout=60):
                if "inspect" in argv and "running" in argv and "acl" not in argv:
                    self.calls.append([str(a) for a in argv])
                    return self._ok(argv, next(states, "OK commit_preparing=0 persistence=idle\n"))
                return super().run(argv, timeout=timeout)

        pr = _PersistRunner()
        self.assertTrue(live_exec._commit_and_confirm(pr, self.cfg, "test-persist"))
        running_polls = [c for c in pr.calls if "inspect" in c and "running" in c]
        self.assertGreaterEqual(len(running_polls), 3)

        # 3. _parse_driver_stats aggregates virtio_net multi-queue counters and attributes XDP baseline drops
        eth_s = (
            "NIC statistics:\n"
            "     rx_queue_0_packets: 12000\n"
            "     rx_queue_0_xdp_drops: 9500\n"
            "     rx_queue_0_xdp_tx: 40\n"
        )
        parsed = live_exec._parse_driver_stats(eth_s)
        self.assertEqual(parsed["rx_packets"], 12000)
        self.assertEqual(parsed["xdp_drop"], 9500)
        self.assertEqual(parsed["xdp_tx"], 40)
        pkt_args, _ = live_exec.build_packet_reconciliation(
            {"tx_packets": 0, "tx_bytes": 0, "tx_dropped": 0, "qdisc_dropped": 0},
            {"tx_packets": 10000, "tx_bytes": 640000, "tx_dropped": 0, "qdisc_dropped": 0},
            {"outside": {"rx_packets": 0, "rx_bytes": 0}, "inside": {"tx_packets": 0, "tx_bytes": 0},
             "nic_stats": {"rx_packets": 0, "xdp_drop": 0, "xdp_tx": 0}},
            {"outside": {"rx_packets": 10000, "rx_bytes": 640000}, "inside": {"tx_packets": 460, "tx_bytes": 29440},
             "nic_stats": {"rx_packets": 10000, "xdp_drop": 9500, "xdp_tx": 40}},
            {"nic": {"rx_packets": 0, "rx_bytes": 0}},
            {"nic": {"rx_packets": 460, "rx_bytes": 29440}},
            seconds=1.0, topology="inline", is_lapis=False,
            baseline_diag={"engine": "xdpfw"},
        )
        self.assertEqual(pkt_args["dut_dropped"], 9500)
        self.assertEqual(pkt_args["dut_tx"], 40)
        self.assertEqual(pkt_args["dut_overload_loss"], 0)

        # 4. Non-LAPIS OOB management probe checks node2 OOB SSH (not stopped WebUI)
        oob_runner = _MockLiveRunner()
        oob = live_exec.probe_oob_management(oob_runner, self.cfg, is_lapis=False, samples=2, monotonic=oob_runner.clock)
        self.assertEqual(oob["timeouts"], 0)
        self.assertTrue(all(c[0] == "ssh-keyscan" and self.cfg["mgmt_node2_ip"] in c for c in oob_runner.calls))

        # 5. S6.2 uses port-set 0 (dport-set=0 for TSS placement) and trial rule on acl=9
        s6_runner = _MockLiveRunner()
        run_s62 = self._run_spec("S6.2", engine="lapis-two-tier-rule", variant="1024")
        live_exec.execute_live_run(
            self.protocol, run_s62, work_dir=self.root / "s62_reg" / "work", cfg=self.cfg,
            runner=s6_runner, monotonic=s6_runner.clock,
        )
        s6_joined = "\n".join(" ".join(c) for c in s6_runner.calls)
        self.assertIn("acl set port add 0 9001", s6_joined)
        self.assertIn("dport-set=0", s6_joined)
        self.assertNotIn("dport=9001", s6_joined)
        self.assertIn("seq=9990 acl=9", s6_joined)

        # 6. S1.2 runs LAPIS in observe mode and uses wide 4096-source sweep pools
        s12_runner = _MockLiveRunner()
        run_s12 = self._run_spec("S1.2", engine="lapis-two-tier-rule")
        ev_s12 = live_exec.execute_live_run(
            self.protocol, run_s12, work_dir=self.root / "s12_reg" / "work", cfg=self.cfg,
            runner=s12_runner, monotonic=s12_runner.clock,
        )
        lapis_s12_cmd = next(p for p in s12_runner.popens if any("lapis_run" in t for t in p))
        self.assertNotIn("--enforce", lapis_s12_cmd)
        self.assertEqual(ev_s12["observations"].get("lapis_mode"), "observe")
        self.assertEqual(len(traffic.FRAME_SWEEP_V4_POOL), 4096)
        self.assertEqual(len(traffic.FRAME_SWEEP_V6_POOL), 4096)
        self.assertNotIn(traffic.BENIGN_SOURCE["ipv4"], traffic.FRAME_SWEEP_V4_POOL)
        self.assertNotIn(traffic.BENIGN_SOURCE["ipv6"], traffic.FRAME_SWEEP_V6_POOL)

        # 7. S3.1 quotes remote bash -lc command and avoids ControlMaster=auto on popen SSH
        s3_runner = _MockLiveRunner()
        run_s31 = self._run_spec("S3.1", engine="lapis-two-tier-rule")
        live_exec.execute_live_run(
            self.protocol, run_s31, work_dir=self.root / "s31_reg" / "work", cfg=self.cfg,
            runner=s3_runner, monotonic=s3_runner.clock,
        )
        ssh_popens = [p for p in s3_runner.popens if p and p[0] == "ssh"]
        self.assertTrue(ssh_popens)
        for p in ssh_popens:
            self.assertIn("ControlMaster=no", p)
            self.assertNotIn("ControlMaster=auto", p)
            # Single remote command arg after host
            self.assertEqual(p.index("--") + 3, len(p))

        # 8. S11 soak extracts directional outside drops (non-zero ADR)
        s11_runner = _MockLiveRunner()
        run_s11 = self._run_spec("S11", engine="lapis-two-tier-loda", profile="soak", soak_seconds=12)
        ev_s11 = live_exec.execute_live_run(
            self.protocol, run_s11, work_dir=self.root / "s11_reg" / "work", cfg=self.cfg,
            runner=s11_runner, monotonic=s11_runner.clock,
            soak_options={"tx_interval_s": 4.0, "wave_interval_s": 4.0, "sample_interval_s": 3.0},
        )
        self.assertGreater(ev_s11["measurements"]["security"]["attack"][0], 0)

    def test_cooldown_quiescence_gate_and_step_drain(self):
        from experiments.testbed.common import runner_util

        # 1. Config loader parses cooldown, quiescence, step drain, and service reset knobs
        cfg_custom = live_exec.load_testbed_config(environ={
            "LAPIS_NODE1_SSH": "lab@10.0.0.101",
            "LAPIS_NODE3_SSH": "lab@10.0.0.103",
            "LAPIS_INTER_RUN_COOLDOWN_S": "15.5",
            "LAPIS_QUIESCENCE_TIMEOUT_S": "45",
            "LAPIS_STEP_DRAIN_S": "1.5",
            "LAPIS_RESET_BENCH_SERVICES": "0",
        })
        self.assertEqual(cfg_custom["inter_run_cooldown_s"], 15.5)
        self.assertEqual(cfg_custom["quiescence_timeout_s"], 45.0)
        # Audit F1-F3: default drain must outlast Linux TIME_WAIT (60 s), else tcp_time_wait<=32 is unreachable.
        cfg_default = live_exec.load_testbed_config(environ={
            "LAPIS_NODE1_SSH": "lab@10.0.0.101", "LAPIS_NODE3_SSH": "lab@10.0.0.103"})
        self.assertGreater(10.0 + cfg_default["quiescence_timeout_s"], 60.0)
        self.assertGreater(10.0 + runner_util.DEFAULT_QUIESCENCE_TIMEOUT_S, 60.0)
        self.assertEqual(cfg_custom["step_drain_s"], 1.5)
        self.assertFalse(cfg_custom["reset_bench_services"])
        with self.assertRaises(ValueError):
            live_exec.load_testbed_config(environ={
                "LAPIS_NODE1_SSH": "lab@10.0.0.101",
                "LAPIS_NODE3_SSH": "lab@10.0.0.103",
                "LAPIS_INTER_RUN_COOLDOWN_S": "-1",
            })

        # 2. Quiescence gate polls until link PPS, CPU/softirq/steal, conntrack, and endpoint TIME_WAIT settle
        class _QuiescenceRunner(runner_util.Runner):
            def __init__(self, samples, tw_samples=None):
                self.samples = list(samples)
                self.tw_samples = list(tw_samples or [])
                self.cmds = []
                self.sleeps = []

            def run(self, argv, timeout=120):
                self.cmds.append(list(argv))
                joined = " ".join(map(str, argv))
                if "---NIC---" in joined and self.samples:
                    return subprocess.CompletedProcess(argv, 0, self.samples.pop(0), "")
                if "state time-wait" in joined and self.tw_samples:
                    return subprocess.CompletedProcess(argv, 0, f"{self.tw_samples.pop(0)}\n", "")
                return subprocess.CompletedProcess(argv, 0, "", "")

            def sleep(self, seconds):
                self.sleeps.append(seconds)

        def _snap(user, idle, softirq, steal, rx_pkts, tx_pkts, ct, ct_proc=12):
            return (
                f"cpu {user} 0 0 {idle} 0 0 {softirq} {steal} 0 0\n"
                "---NIC---\n"
                f"  ens18: 0 {rx_pkts} 0 0 0 0 0 0 0 {tx_pkts} 0 0 0 0 0 0\n"
                "---CT---\n"
                f"{ct}\n"
                "---CT_PROC---\n"
                f"{ct_proc}\n"
            )

        q_runner = _QuiescenceRunner(
            [
                _snap(100, 900, 10, 0, 1000, 1000, 5),     # initial
                _snap(120, 950, 20, 10, 1500, 1500, 3),    # poll 1: busy (skips SSH!)
                _snap(124, 1044, 21, 11, 1505, 1505, 0),   # poll 2: locally quiet -> checks SSH (tw=45, sr=2)
                _snap(130, 1050, 21, 11, 1505, 1505, 0),   # re-baseline after SSH (prevents SSH CPU observer bias)
                _snap(134, 1144, 22, 12, 1510, 1510, 0),   # poll 3: locally quiet -> checks SSH (tw=4, sr=0) -> PASS
            ],
            tw_samples=["tw=25 sr=2", "tw=20 sr=0", "tw=2 sr=0", "tw=2 sr=0"],
        )
        report = runner_util.recover_between_passes(
            {
                "outside": "ens18",
                "inside": "ens20",
                "node1": "lab@10.0.0.101",
                "node1_if": "ens21",
                "node3": "lab@10.0.0.103",
                "node3_if": "ens18",
                "topology": "inline",
                "hardware_profile": "bare_metal_multi_queue",
                "quiescence_timeout_s": 5.0,
            },
            q_runner,
        )
        self.assertEqual(report["cooldown_s"], 20.0)
        self.assertTrue(report["quiescence_ok"])
        self.assertEqual(report["polls"], 3)
        self.assertEqual(report["checks"]["conntrack_entries"], 0)
        self.assertEqual(report["checks"]["nf_conntrack_count"], 12)
        self.assertEqual(report["checks"]["tcp_time_wait"], 4)
        self.assertEqual(report["checks"]["tcp_syn_recv"], 0)
        self.assertLessEqual(report["checks"]["link_pps"], 50.0)
        self.assertLessEqual(report["checks"]["cpu_busy_pct"], 20.0)
        self.assertLessEqual(report["checks"]["softirq_pct"], 5.0)
        self.assertLessEqual(report["checks"]["steal_pct"], 5.0)
        self.assertEqual(q_runner.sleeps[0], 20.0)
        joined_cmds = "\n".join(" ".join(c) for c in q_runner.cmds)
        self.assertIn("pkill -KILL -f", joined_cmds)
        self.assertIn("ethtool -K ens18 gro off tso off gso off", joined_cmds)
        self.assertIn('systemctl reset-failed "$u"', joined_cmds)
        self.assertIn('sudo -n systemctl restart "$u"', joined_cmds)
        self.assertIn("lapis-bench-iperf3-*@*.service", joined_cmds)
        self.assertIn("systemctl list-units --plain --all --no-legend", joined_cmds)
        # In inline topology, TIME_WAIT + SYN_RECV are sampled on node3 and node1 via SSH ONLY after local quiet (4 SSH calls for 2 polls, not 6)
        tw_ssh_cmds = [c for c in q_runner.cmds if "state time-wait" in " ".join(c)]
        self.assertEqual(len(tw_ssh_cmds), 4)
        self.assertTrue(any("lab@10.0.0.103" in " ".join(c) for c in tw_ssh_cmds))
        self.assertTrue(any("lab@10.0.0.101" in " ".join(c) for c in tw_ssh_cmds))

        # 3. Timeout when system never settles (e.g. high hypervisor steal / noisy neighbor) reports quiescence_ok=False
        busy_runner = _QuiescenceRunner(
            [
                _snap(100, 900, 10, 0, 1000, 1000, 0),
                _snap(102, 988, 10, 20, 1000, 1000, 0),   # 16.7% steal > 5%
                _snap(104, 1076, 10, 40, 1000, 1000, 0),  # 16.7% steal > 5%
            ],
            tw_samples=[0, 0],
        )
        q_timeout = runner_util.wait_for_quiescence(
            {"outside": "ens18", "topology": "host"}, busy_runner, timeout_s=2.0, poll_s=1.0,
        )
        self.assertFalse(q_timeout["quiescence_ok"])
        self.assertEqual(q_timeout["polls"], 2)
        self.assertGreater(q_timeout["checks"]["steal_pct"], 5.0)

        # 4. execute_live_run records cooldown provenance and sleeps step_drain_s in S1.3 multi-rate
        s13_runner = _MockLiveRunner()
        sleeps = []
        orig_sleep = s13_runner.sleep

        def _rec_sleep(sec):
            sleeps.append(sec)
            orig_sleep(sec)

        s13_runner.sleep = _rec_sleep
        run_s13 = self._run_spec("S1.3", engine="lapis-two-tier-rule", variant="msr_confirmation")
        ev_s13 = live_exec.execute_live_run(
            self.protocol, run_s13, work_dir=self.root / "s13_drain" / "work", cfg=self.cfg,
            runner=s13_runner, monotonic=s13_runner.clock,
        )
        self.assertIn("cooldown", ev_s13)
        self.assertEqual(ev_s13["cooldown"]["cooldown_s"], 10.0)
        self.assertTrue(ev_s13["cooldown"]["quiescence_ok"])
        self.assertIn(10.0, sleeps)
        self.assertIn(2.0, sleeps)
        # analyze_run preserves cooldown provenance in run_manifest.json
        analyzed_s13 = orchestrator.analyze_run(self.protocol, run_s13, ev_s13, cfg=self.cfg)
        self.assertEqual(analyzed_s13.get("cooldown"), ev_s13["cooldown"])
        # AUD-S13-MSR-PPS: multi-step msr_confirmation divides total offered packets by total step
        # duration (not last_step_s alone, which inflated active_sustain_pps by len(rates)x).
        hw_prof = self.cfg.get("hardware_profile") or "virtio_single_queue"
        hw_spec = self.protocol.get("hardware_profiles", {}).get(hw_prof, {})
        hw_rates = hw_spec.get("msr_rates_pps") or hw_spec.get("search_rates_pps") or (25000,)
        s13_total_s = len(hw_rates) * max(1, run_s13["schedule"]["sustain_s"] // len(hw_rates))
        atk_off = ev_s13["measurements"]["security"]["attack"][1]
        self.assertAlmostEqual(ev_s13["observations"]["active_sustain_pps"], round(atk_off / s13_total_s, 1), places=1)
        # execute_live_run also cleans up any orphaned benchmark comparators safely (no self-match on xdpfw)
        s13_joined = "\n".join(" ".join(c) for c in s13_runner.calls)
        self.assertIn("[s]uricata.*suricata\\.yaml", s13_joined)
        self.assertIn("[s]nort.*snort_lapis", s13_joined)
        self.assertIn("pkill -TERM -x xdpfw", s13_joined)
        self.assertNotIn("pkill -TERM -f xdpfw", s13_joined)

        # 6. Quiescence probe degrades gracefully on SSH TimeoutExpired without aborting run
        class _TimeoutRunner(runner_util.Runner):
            def run(self, argv, timeout=120):
                if "ssh" in argv[0]:
                    raise subprocess.TimeoutExpired(argv, timeout)
                joined = " ".join(map(str, argv))
                if "---NIC---" in joined:
                    return subprocess.CompletedProcess(argv, 0, _snap(100, 900, 1, 0, 1000, 1000, 0), "")
                return subprocess.CompletedProcess(argv, 0, "", "")

            def sleep(self, seconds):
                pass

        q_ssh_to = runner_util.wait_for_quiescence(
            {"outside": "ens18", "node1": "lab@10.0.0.101", "node3": "lab@10.0.0.103", "topology": "inline"},
            _TimeoutRunner(), timeout_s=2.0, poll_s=1.0,
        )
        self.assertTrue(q_ssh_to["quiescence_ok"])
        self.assertIsNone(q_ssh_to["checks"]["tcp_time_wait"])

        # 5. S1.2 sleeps step_drain_s AFTER traffic finishes and BEFORE reading n3_a (RFC 2544 Section 23(d))
        s12_runner = _MockLiveRunner()
        s12_events = []
        orig_run = s12_runner.run
        orig_s12_sleep = s12_runner.sleep

        def _track_run(argv, timeout=120):
            joined = " ".join(map(str, argv))
            if "frame-sweep" in joined:
                s12_events.append("tx")
            elif "rx_packets" in joined and "ssh" in argv[0]:
                s12_events.append("n3_rx")
            return orig_run(argv, timeout=timeout)

        def _track_sleep(sec):
            if sec == 2.0:
                s12_events.append("drain_2s")
            orig_s12_sleep(sec)

        s12_runner.run = _track_run
        s12_runner.sleep = _track_sleep
        run_s12 = self._run_spec("S1.2", engine="lapis-two-tier-rule")
        live_exec.execute_live_run(
            self.protocol, run_s12, work_dir=self.root / "s12_rfc2544" / "work", cfg=self.cfg,
            runner=s12_runner, monotonic=s12_runner.clock,
        )
        tx_idx = s12_events.index("tx")
        self.assertEqual(s12_events[tx_idx:tx_idx + 3], ["tx", "drain_2s", "n3_rx"])

    def test_live_bootstrap_known_hosts_and_sudo_pty_sigkill_regressions(self):
        # 1. Initial inline-3vm preflight failure auto-bootstraps via setup_testbed_v2.sh --mode inline-3vm
        class _BootstrapRunner(_MockLiveRunner):
            def __init__(self):
                super().__init__()
                self.inline_ready = False

            def run(self, argv, timeout=120):
                cmd = [str(x) for x in argv]
                if any("setup_testbed_v2.sh" in tok for tok in cmd) and "--mode" in cmd:
                    mode = cmd[cmd.index("--mode") + 1]
                    if mode == "check":
                        if not self.inline_ready:
                            self.calls.append(cmd)
                            return subprocess.CompletedProcess(
                                cmd, 1, "", "FAIL: node2 missing CGNAT policy rules at pref 5000\n",
                            )
                    elif mode == "inline-3vm":
                        self.inline_ready = True
                return super().run(argv, timeout=timeout)

        boot_runner = _BootstrapRunner()
        run_s1 = self._run_spec("S1.1", engine="lapis-two-tier-rule")
        out_boot = self.root / "boot_out"
        with redirect_stdout(io.StringIO()):
            rc = live_exec.run_live_campaign(
                self.protocol, [run_s1], out_dir=out_boot, resume=False,
                runner=boot_runner, monotonic=boot_runner.clock,
            )
        self.assertEqual(rc, 0)
        setup_modes = [
            c[c.index("--mode") + 1]
            for c in boot_runner.calls
            if any("setup_testbed_v2.sh" in tok for tok in c) and "--mode" in c
        ]
        self.assertEqual(setup_modes[:3], ["check", "inline-3vm", "check"])
        # known_hosts scan happens AFTER inline-3vm bootstrap
        boot_idx = next(
            i for i, c in enumerate(boot_runner.calls)
            if any("setup_testbed_v2.sh" in tok for tok in c) and "inline-3vm" in c
        )
        kh_idx = next(i for i, c in enumerate(boot_runner.calls) if "ssh-keyscan" in " ".join(c))
        self.assertGreater(kh_idx, boot_idx)

        # 2. Topology switch to host-2vm and restore to inline-3vm both refresh node1 known_hosts
        host_runner = _MockLiveRunner()
        run_s9 = self._run_spec("S9.2", engine="lapis-two-tier-rule")
        live_exec.execute_live_run(
            self.protocol, run_s9, work_dir=self.root / "s9_kh" / "work", cfg=self.cfg,
            runner=host_runner, monotonic=host_runner.clock,
        )
        kh_calls = [c for c in host_runner.calls if c and c[0] == "ssh" and "ssh-keyscan" in " ".join(c)]
        self.assertEqual(len(kh_calls), 2)
        oob_keyscan_calls = [c for c in host_runner.calls if c and c[0] == "ssh-keyscan"]
        self.assertEqual(len(oob_keyscan_calls), 5)

        # 3. Multi-level sudo -> sudo (pty) -> lapis_run tree is fully killed by _kill_lapis_process_hard
        pty_runner = _MockLiveRunner()
        proc = pty_runner.popen(["sudo", "-n", "/opt/lab/lapis/build/lapis_run"])
        killed = live_exec._kill_lapis_process_hard(
            pty_runner, proc, ctl_socket="/run/lapis/lapisd.sock",
        )
        # Grandchild (pid + 20000) and child (pid + 10000) are both killed, grandchild first
        self.assertEqual(killed, [proc.pid + 20000, proc.pid + 10000])
        self.assertIn(proc.pid + 20000, pty_runner._child_dead)
        self.assertIn(proc.pid + 10000, pty_runner._child_dead)

        # 4. S10 fails loud if the relaunched lapis_run exits early (e.g. EADDRINUSE)
        class _DeadAdoptRunner(_MockLiveRunner):
            def __init__(self):
                super().__init__()
                self._lapis_launches = 0

            def popen(self, argv, *, stdout_path=None, stderr_path=None):
                proc = super().popen(argv, stdout_path=stdout_path, stderr_path=stderr_path)
                if any("lapis_run" in str(tok) for tok in argv):
                    self._lapis_launches += 1
                    if self._lapis_launches == 2:
                        if stderr_path is not None:
                            Path(stderr_path).write_text(
                                "control socket /run/lapis/lapisd.sock: Address already in use\n",
                                encoding="utf-8",
                            )
                        proc.returncode = 1
                return proc

        dead_runner = _DeadAdoptRunner()
        run_s10 = self._run_spec("S10", engine="lapis-two-tier-rule")
        with self.assertRaisesRegex(RuntimeError, "Address already in use"):
            live_exec.execute_live_run(
                self.protocol, run_s10, work_dir=self.root / "s10_dead" / "work", cfg=self.cfg,
                runner=dead_runner, monotonic=dead_runner.clock,
            )

    def test_full_coverage_audit_regressions(self):
        # 1. _parse_json_stdout handles both multi-line pretty-printed iperf3 -J and mixed stdout + single-line JSON
        pretty = json.dumps({"end": {"sum_sent": {"bytes": 1234}, "sum_received": {"bytes": 1234}}}, indent=2)
        self.assertEqual(live_exec._parse_json_stdout(pretty, "iperf3")["end"]["sum_received"]["bytes"], 1234)
        mixed = "Running checks\n{\"acl_path\":\"xdp.frags\",\"non_linear_frames\":4}\n54 checks passed\n"
        self.assertEqual(live_exec._parse_json_stdout(mixed, "kern_test")["non_linear_frames"], 4)

        # 2. S4.4 non-LAPIS comparator (nftables) validates honestly via gro_delivery_parity without fabricating xdp.frags
        runner = _MockLiveRunner()
        run_s44_nft = self._run_spec("S4.4", engine="nftables")
        ev_nft = live_exec.execute_live_run(
            self.protocol, run_s44_nft, work_dir=self.root / "s44_nft" / "work", cfg=self.cfg,
            runner=runner, monotonic=runner.clock,
        )
        an_nft = orchestrator.analyze_run(self.protocol, run_s44_nft, ev_nft)
        self.assertEqual(an_nft["status"], "valid", an_nft)
        self.assertNotIn("acl_path", ev_nft["observations"])
        self.assertTrue(an_nft["metrics"]["gro_delivery_parity"]["delivered_both_passes"])

        # 3. N02: stateless non-LAPIS comparators (state=None) must NOT get mitigation ttr_s; report service_ttr_s
        st = m.security_timing([
            {"time_s": 5, "state": None, "adr_pct": None, "bsr_pct": 100.0},
            {"time_s": 12, "state": None, "adr_pct": None, "bsr_pct": 60.0},
            {"time_s": 21, "state": None, "adr_pct": None, "bsr_pct": 95.0},
            {"time_s": 23, "state": None, "adr_pct": None, "bsr_pct": 99.0},
        ], attack_onset_s=10, attack_stop_s=20)
        self.assertIsNone(st["ttd_s"])
        self.assertIsNone(st["ttm_s"])
        self.assertIsNone(st["ttr_s"])
        self.assertEqual(st["service_ttr_s"], 3)

        # 4. Degenerate single-class labels return None for macro_average_recall and macro_f1 (never fake 1.0)
        self.assertIsNone(m.macro_average_recall([0, 0, 0], [0, 0, 0]))
        cls_single = m.classification([0, 0, 0], [0, 0, 0], [0.1, 0.2, 0.3])
        self.assertIsNone(cls_single["macro_average_recall"])
        self.assertIsNone(cls_single["macro_f1"])

        # 5. dig rc=9 and ssh rc=255 timed out are marked timed_out=True with censored_latency_ms; non-IP dig output fails
        def _fake_run(cmd, **kwargs):
            if cmd[0] == "dig":
                if "bad" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, b";; connection timed out; no servers could be reached\n", b"")
                raise subprocess.CalledProcessError(9, cmd, b"", b"")
            if cmd[0] == "ssh":
                raise subprocess.CalledProcessError(255, cmd, b"", b"ssh: connect to host 198.18.20.10 port 22: Connection timed out\n")
            raise AssertionError(cmd)

        with patch.object(traffic.subprocess, "run", side_effect=_fake_run):
            dns_to = traffic._measure_probe("dns", "ipv4", 1, ["dig", "@198.18.20.10", "example.test"])
            dns_bad = traffic._measure_probe("dns", "ipv4", 1, ["dig", "bad"])
            ssh_to = traffic._measure_probe("ssh", "ipv4", 1, ["ssh", "lab@198.18.20.10"])
        self.assertTrue(dns_to["timed_out"])
        self.assertEqual(dns_to["censored_latency_ms"], dns_to["deadline_ms"])
        self.assertEqual(dns_bad["completed"], 0)
        self.assertTrue(ssh_to["timed_out"])
        self.assertEqual(ssh_to["censored_latency_ms"], ssh_to["deadline_ms"])

        # 6. _run_lapis_txgen uses lab_env.get_env (no NameError) and forwards --dport 9999
        seen_cmd = []

        def _fake_txgen(cmd, **kwargs):
            seen_cmd.extend(cmd)
            return subprocess.CompletedProcess(cmd, 0, '{"tx_packets": 1000, "achieved_pps": 1000}\n', "")

        with patch.object(traffic.subprocess, "run", side_effect=_fake_txgen):
            out = traffic._run_lapis_txgen(
                Path("/tmp/lapis_txgen"), iface="ens18", dst_mac="02:00:00:00:00:01",
                dst_ip="198.18.20.10", profile="udp", pps=100000, duration_s=1.0,
                backend="afpacket", seed=1, dport=9999,
            )
        self.assertEqual(out["tx_packets"], 1000)
        self.assertIn("--dport", seen_cmd)
        self.assertEqual(seen_cmd[seen_cmd.index("--dport") + 1], "9999")

        # 7. baselines.py IPv6 IDS rules, xdpfw ip_pps SYN rule, require_native, and xdp-filter oracle pools
        suri = baselines.write_baseline_configs(
            "suricata", self.root / "suri_cfg", "ens18", "ens20", "198.18.20.10", protected_ip6="2001:2:0:20::10",
        )
        rules_txt = suri["rules"].read_text(encoding="utf-8")
        self.assertNotIn("ttl:>0;", rules_txt)
        self.assertIn("dsize:<65535;", rules_txt)
        self.assertIn("ip_proto:44; dsize:<65535;", rules_txt)
        self.assertIn("flags:R+;", rules_txt)
        self.assertIn("flags:SF+;", rules_txt)
        self.assertIn("flags:SR+;", rules_txt)
        self.assertIn("flags:FPU+;", rules_txt)
        suri_yaml = suri["yaml"].read_text(encoding="utf-8")
        self.assertIn("runmode: workers", suri_yaml)
        self.assertIn("midstream: false", suri_yaml)
        xdpfw_cfg = baselines.write_baseline_configs(
            "xdpfw", self.root / "xdpfw_cfg", "ens18", "ens20", "198.18.20.10", protected_ip6="2001:2:0:20::10",
        )["config"].read_text(encoding="utf-8")
        self.assertIn("ip_pps = 300L, tcp_syn = true, tcp_ack = false", xdpfw_cfg)
        self.assertNotIn("flow_pps = 50L", xdpfw_cfg)
        ebpf_auto = baselines.write_baseline_configs(
            "ebpf-firewall", self.root / "ebpf_auto", "ens18", "ens20", "198.18.20.10", require_native=False,
        )["config"].read_text(encoding="utf-8")
        ebpf_drv = baselines.write_baseline_configs(
            "ebpf-firewall", self.root / "ebpf_drv", "ens18", "ens20", "198.18.20.10", require_native=True,
        )["config"].read_text(encoding="utf-8")
        self.assertIn("attach_mode = native", ebpf_auto)
        self.assertIn("attach_mode = drv", ebpf_drv)
        self.assertIn("2001:2:0:a000::1", live_exec._xdp_filter_attacker_ips(self._run_spec("S5.1", engine="xdp-filter"), self.cfg))
        self.assertIn("100.64.24.100", live_exec._xdp_filter_attacker_ips(self._run_spec("S7.1", engine="xdp-filter"), self.cfg))
        s25_ips = live_exec._xdp_filter_attacker_ips(self._run_spec("S2.5", engine="xdp-filter"), self.cfg)
        self.assertIn("198.18.200.2", s25_ips)
        self.assertIn("198.18.200.62", s25_ips)  # full 16-IP REFLECTOR_V4_POOL coverage
        self.assertEqual(live_exec._xdp_filter_attacker_ips(self._run_spec("S9.2", engine="xdp-filter", variant="H1"), self.cfg), ())
        self.assertEqual(live_exec._xdp_filter_attacker_ips(self._run_spec("S6.2", engine="xdp-filter", variant="100"), self.cfg), ())
        s31_ips = live_exec._xdp_filter_attacker_ips(self._run_spec("S3.1", engine="xdp-filter"), self.cfg)
        self.assertIn("198.18.200.2", s31_ips)
        self.assertIn("198.19.1.1", s31_ips)
        self.assertIn("198.19.254.1", s31_ips)
        self.assertIn("2001:2:0:a000::1", s31_ips)
        self.assertGreaterEqual(len(s31_ips), 4096)
        s13_ips = live_exec._xdp_filter_attacker_ips(self._run_spec("S1.3", engine="xdp-filter", variant="wire_max"), self.cfg)
        self.assertEqual(len(s13_ips), 4096)
        self.assertIn("198.19.254.16", s13_ips)
        s31_v4 = self._run_spec("S3.1", engine="xdp-filter")
        s31_v4["family_status"] = {"ipv4": "supported", "ipv6": "unsupported"}
        self.assertNotIn("2001:2:0:a000::1", live_exec._xdp_filter_attacker_ips(s31_v4, self.cfg))

        # 8. build_packet_reconciliation reads xdpfw_stats.dropped and host topology rx_dropped overload loss
        n1_b = {"tx_packets": 0, "tx_bytes": 0, "tx_dropped": 0, "qdisc_dropped": 0}
        n1_a = {"tx_packets": 1000, "tx_bytes": 64000, "tx_dropped": 0, "qdisc_dropped": 0}
        n2_b = {"outside": {"rx_packets": 0, "rx_bytes": 0, "rx_dropped": 0}, "inside": {"tx_packets": 0, "tx_bytes": 0}, "nic_stats": {}}
        n2_a = {"outside": {"rx_packets": 1000, "rx_bytes": 64000, "rx_dropped": 50}, "inside": {"tx_packets": 200, "tx_bytes": 12800}, "nic_stats": {}}
        n3_b = {"nic": {"rx_packets": 0, "rx_bytes": 0}}
        n3_a = {"nic": {"rx_packets": 200, "rx_bytes": 12800}}
        pkt_inline, _ = live_exec.build_packet_reconciliation(
            n1_b, n1_a, n2_b, n2_a, n3_b, n3_a, seconds=1.0, topology="inline",
            is_lapis=False, baseline_diag={"engine": "xdpfw", "xdpfw_stats": {"dropped": 800}},
        )
        self.assertEqual(pkt_inline["dut_dropped"], 800)
        pkt_host_unobs, _ = live_exec.build_packet_reconciliation(
            n1_b, n1_a, n2_b, n2_a, n3_b, n3_a, seconds=1.0, topology="host",
            is_lapis=False, baseline_diag={"engine": "none"},
        )
        self.assertIsNone(pkt_host_unobs["forwarded"])
        self.assertIsNone(pkt_host_unobs["dut_overload_loss"])
        self.assertEqual(pkt_host_unobs["counter_provenance"]["forwarded_source"], "unobservable")
        n2_b_snmp = {**n2_b, "ip_snmp": {"InDelivers": 100, "ReasmFails": 0}}
        n2_a_snmp = {**n2_a, "ip_snmp": {"InDelivers": 1050, "ReasmFails": 0}}
        pkt_host, _ = live_exec.build_packet_reconciliation(
            n1_b, n1_a, n2_b_snmp, n2_a_snmp, n3_b, n3_a, seconds=1.0, topology="host",
            is_lapis=False, baseline_diag={"engine": "none"},
        )
        self.assertEqual(pkt_host["dut_overload_loss"], 50)
        self.assertEqual(pkt_host["forwarded"], 950)
        self.assertEqual(pkt_host["counter_provenance"]["forwarded_source"], "node2.snmp.IpInDelivers")

    def test_extract_daemon_window_records_uses_macro_cusum(self):
        lines = [
            json.dumps({"ev": "window", "t": 1.0, "epoch": 1, "cls": 3, "mode": 0, "macro_r_score": 15, "macro_cusum": 0}),
            json.dumps({"ev": "window", "t": 2.0, "epoch": 2, "cls": 3, "mode": 1, "macro_r_score": 226, "macro_cusum": 440}),
            json.dumps({"ev": "window", "t": 3.0, "epoch": 3, "cls": 3, "mode": 2, "macro_r_score": 0, "macro_cusum": 2000}),
        ]
        recs = live_exec._extract_daemon_window_records(lines)
        by_ep = {r["epoch"]: r for r in recs}
        self.assertAlmostEqual(by_ep[1]["score"], 0.015)
        self.assertAlmostEqual(by_ep[2]["score"], 0.226)
        self.assertAlmostEqual(by_ep[3]["score"], 1.0)
        self.assertGreater(by_ep[3]["score"], by_ep[1]["score"])


class P1AuditRegressionTests(unittest.TestCase):
    def setUp(self):
        self.protocol = manifest.load_protocol()
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.cfg = live_exec.load_testbed_config(None)
        self.cfg["lapis_obj"] = str(self.root / "lapis.bpf.o")
        self.cfg["lapis_run_bin"] = str(self.root / "lapis_run")
        self.cfg["lapisctl_bin"] = str(self.root / "lapisctl")

    def tearDown(self):
        self.tmp.cleanup()

    def _run_spec(self, scenario, engine="lapis-two-tier-rule", variant="default",
                  profile="smoke", allow_supervised=False):
        spec = self.protocol["scenarios"][scenario]
        caps = manifest.capability_contract(self.protocol)
        tracks, supervised = manifest.engine_contract(self.protocol)
        flags = caps.get(engine, dict.fromkeys(("inline", "host", "ipv4", "ipv6"), True))
        family_status = {
            fam: "supported" if flags[fam] and flags.get(spec["topology"], True) else "unsupported"
            for fam in spec["families"]
        }
        if spec["topology"] == "offline" and engine in caps:
            family_status = dict.fromkeys(family_status, "unsupported")
        return {
            "run_id": f"{scenario}-{engine}-{variant}",
            "profile": profile,
            "scenario": scenario,
            "group": scenario.split(".")[0],
            "variant": variant,
            "engine": engine,
            "track": tracks.get(engine, "comparator"),
            "topology": spec["topology"],
            "family_status": family_status,
            "status": "ready",
            "repeat": 1,
            "seed": 2026,
            "schedule": dict(self.protocol["schedules"]["smoke"]),
            "allow_supervised_engines": allow_supervised,
            "requires_supervised_engines": engine in supervised,
        }

    def test_a02_pooled_drops_not_reported_as_cohort_adr(self):
        rates = m.security_rates(
            pure_benign=(99, 100), cgnat_benign=(0, 0),
            attack=(9500, 10000), collateral=(0, 0),
            attack_attribution="pooled_diagnostic",
        )
        self.assertIsNone(rates["adr_pct"])
        self.assertEqual(rates["attack_attribution"], "pooled_diagnostic")
        self.assertAlmostEqual(rates["pooled_drop_upper_bound_pct"], 95.0)
        # MATH-AUD-07: pooled_drop_upper_bound_pct defensively caps at 100% if pooled drops > attack_offered.
        capped = m.security_rates(
            pure_benign=(90, 100), cgnat_benign=(0, 0),
            attack=(15000, 10000), collateral=(0, 0),
            attack_attribution="pooled_diagnostic",
            challenged_tx=500,
        )
        self.assertAlmostEqual(capped["pooled_drop_upper_bound_pct"], 100.0)
        self.assertAlmostEqual(capped["pooled_mitigation_upper_bound_pct"], 100.0)
        # MATH-AUD-07: latency_summary exposes restricted_coverage_pct when non-timeout failures occur.
        lat = m.latency_summary([1.0, 2.0, 3.0], censored_ms=[1000.0], attempted=10, completed=3, timeouts=1)
        self.assertEqual(lat["n_failed_non_timeout"], 6)
        self.assertAlmostEqual(lat["restricted_coverage_pct"], 40.0)

    def test_a03_snapshot_reset_missing_and_100_vs_1090_rejected(self):
        with self.assertRaises(ValueError):
            m.packet_reconciliation(
                offered=100, rx=1090, forwarded=1050, dut_dropped=40, nic_delta=0, seconds=1.0,
            )
        n1_b = {"tx_packets": 500, "tx_bytes": 50000, "tx_dropped": 0, "qdisc_dropped": 0,
                "_meta": {"ok": True, "errors": [], "source_id": "node1:ens21"}}
        n1_a = {"tx_packets": 100, "tx_bytes": 10000, "tx_dropped": 0, "qdisc_dropped": 0,
                "_meta": {"ok": True, "errors": [], "source_id": "node1:ens21"}}
        n2_b = {"outside": {"rx_packets": 100, "rx_bytes": 10000, "rx_dropped": 0},
                "inside": {"tx_packets": 100, "tx_bytes": 10000},
                "verdict": {"outside": {"rx": 100, "drop": 0, "tx": 0}},
                "_meta": {"ok": True, "errors": [], "source_id": "node2:ens18:ens20"}}
        n2_a = {"outside": {"rx_packets": 200, "rx_bytes": 20000, "rx_dropped": 0},
                "inside": {"tx_packets": 200, "tx_bytes": 20000},
                "verdict": {"outside": {"rx": 200, "drop": 0, "tx": 0}},
                "_meta": {"ok": True, "errors": [], "source_id": "node2:ens18:ens20"}}
        n3_b = {"nic": {"rx_packets": 100, "rx_bytes": 10000, "rx_dropped": 0},
                "_meta": {"ok": True, "errors": [], "source_id": "node3:ens18"}}
        n3_a = {"nic": {"rx_packets": 200, "rx_bytes": 20000, "rx_dropped": 0},
                "_meta": {"ok": True, "errors": [], "source_id": "node3:ens18"}}
        pkt_args, _ = live_exec.build_packet_reconciliation(
            n1_b, n1_a, n2_b, n2_a, n3_b, n3_a, seconds=1.0, topology="inline", is_lapis=True,
        )
        self.assertIn("snapshot_errors", pkt_args)
        self.assertTrue(any("counter_reset:node1.tx_packets" in e for e in pkt_args["snapshot_errors"]))
        with self.assertRaises(ValueError):
            m.packet_reconciliation(**pkt_args)
        n2_missing_v = {**n2_b, "verdict": {}}
        n1_ok_a = {**n1_b, "tx_packets": 600, "tx_bytes": 60000}
        pkt_mv, _ = live_exec.build_packet_reconciliation(
            n1_b, n1_ok_a, n2_missing_v, n2_a, n3_b, n3_a, seconds=1.0, topology="inline", is_lapis=True,
        )
        self.assertTrue(any("missing_boundary:node2.verdict" in e for e in pkt_mv.get("snapshot_errors", [])))
        pkt_zero, _ = live_exec.build_packet_reconciliation(
            n1_b, n1_ok_a, n2_b, n2_a, n3_b, n3_a, seconds=1.0, topology="inline", is_lapis=True,
        )
        self.assertNotIn("snapshot_errors", pkt_zero)
        rec_zero = m.packet_reconciliation(**pkt_zero)
        self.assertEqual(rec_zero["dut_dropped_explicit"], 0)

    def test_a04_resume_and_paired_comparison_provenance_isolation(self):
        run = scenarios.build_plan(self.protocol, "smoke")[0]
        digest = orchestrator.protocol_digest(self.protocol)
        mf_path = self.root / "run_manifest.json"
        manifest.write_json(mf_path, {
            "status": "valid", "run": run, "protocol_sha256": digest,
            "hardware_profile": "virtio_single_queue",
            "git_head": "a" * 40, "analyzer_version": manifest.ANALYZER_VERSION,
            "acquisition_fingerprint": "f" * 64, "metrics": {"security": {}},
        })
        self.assertIsNotNone(orchestrator.resume_result(
            mf_path, run, digest, hardware_profile="virtio_single_queue",
            expected_git_head="a" * 40, expected_analyzer_version=manifest.ANALYZER_VERSION,
        ))
        self.assertIsNone(orchestrator.resume_result(mf_path, run, digest, hardware_profile="bare_metal_multi_queue"))
        self.assertIsNone(orchestrator.resume_result(mf_path, run, digest, expected_git_head="b" * 40))
        self.assertIsNone(orchestrator.resume_result(mf_path, run, digest, expected_analyzer_version="other"))
        mixed_rows = [
            {"status": "valid", "engine": "none", "seed": s, "variant": "v", "scenario": "S3.1",
             "profile": "core", "hardware_profile": "virtio_single_queue", "metric": 10 + s}
            for s in range(1, 11)
        ] + [
            {"status": "valid", "engine": "nftables", "seed": s, "variant": "v", "scenario": "S3.1",
             "profile": "core", "hardware_profile": "bare_metal_multi_queue", "metric": 20 + s}
            for s in range(1, 11)
        ]
        self.assertEqual(
            m.paired_comparisons(mixed_rows, ref_engine="none", metric="metric", protocol=self.protocol),
            [],
        )

    def test_a09_macro_and_micro_drift_guards_identifiable(self):
        samples = [
            {"window_gen_id": 1, "initialized": 1, "normalizer_count": 3, "mu": 100},
            {"window_gen_id": 1, "initialized": 1, "normalizer_count": 5, "mu": 150},
            {"window_gen_id": 1, "initialized": 1, "normalizer_count": 6, "mu": 158},
            {"window_gen_id": 1, "initialized": 1, "normalizer_count": 8, "mu": 174},
            {"window_gen_id": 1, "initialized": 1, "normalizer_count": 9, "mu": 158},
        ]
        res_ok = m.macro_drift(samples=samples)
        self.assertEqual(res_ok["step_cap_violations"], 0)
        self.assertEqual(res_ok["eligible_adjacent_pairs"], 2)
        self.assertEqual(res_ok["skipped_update_gaps"], 1)
        samples_bad = samples + [{"window_gen_id": 1, "initialized": 1, "normalizer_count": 10, "mu": 170}]
        res_bad = m.macro_drift(samples=samples_bad)
        self.assertEqual(res_bad["step_cap_violations"], 1)
        micro = m.micro_drift([
            {"anchor_locked": 0, "initialized": 1, "mu": 9000, "anchor_mu": 0, "mad": 5000, "anchor_mad": 100},
            {"anchor_locked": 1, "initialized": 1, "mu": 1000, "anchor_mu": 0, "mad": 150, "anchor_mad": 100},
        ], max_mad=6144)
        self.assertEqual(micro["anchor_mu_violations"], 0)
        self.assertEqual(micro["anchor_mad_violations"], 0)
        self.assertEqual(micro["locked_samples"], 1)
        self.assertEqual(micro["unlocked_samples"], 1)

    def test_n01_micro_classification_left_joins_roster_and_tracks_truncation(self):
        roster = {"198.18.10.10": 0, "198.19.1.1": 1, "198.19.1.2": 1}
        res = live_exec._build_micro_source_classification(
            [{"ip": "198.19.1.1", "action": "block", "loda_score": 900}],
            ["ipv4"], cohort_roster=roster, truncated=False,
        )
        cls = m.classification(res["labels"], res["predictions"], res["scores"])
        self.assertAlmostEqual(cls["recall"], 0.5)
        self.assertEqual(cls["fn"], 1)
        res_trunc = live_exec._build_micro_source_classification(
            [{"ip": "198.19.1.1", "action": "block", "loda_score": 900}],
            ["ipv4"], cohort_roster=roster, truncated=True,
        )
        self.assertTrue(res_trunc["truncated"])
        self.assertEqual(res_trunc["unknown_due_to_truncation"], 2)
        self.assertAlmostEqual(res_trunc["coverage"], 1 / 3)
        rows, is_trunc = live_exec.parse_ddos_sources_with_meta("OK\nip=198.19.1.1 action=block\n(truncated)\n")
        self.assertTrue(is_trunc)
        self.assertEqual(len(rows), 1)

    def test_n02_ttm_cannot_precede_detection_and_missing_lapis_state_cannot_recover(self):
        res = m.security_timing([
            {"time_s": 11, "state": "NORMAL", "state_fresh": True, "adr_pct": 99.0, "bsr_pct": 100.0},
            {"time_s": 15, "state": "ATTACK", "state_fresh": True, "adr_pct": 99.0, "bsr_pct": 100.0},
            {"time_s": 21, "state": None, "state_fresh": False, "adr_pct": None, "bsr_pct": 100.0},
            {"time_s": 25, "state": "NORMAL", "state_fresh": True, "adr_pct": 0.0, "bsr_pct": 100.0},
        ], attack_onset_s=10, attack_stop_s=20, stateful=True)
        self.assertEqual(res["ttd_s"], 5)
        self.assertEqual(res["ttm_s"], 5)
        self.assertEqual(res["ttr_s"], 5)

    def test_n03_window_parser_preserves_window_gen_id_and_excludes_invalid(self):
        lines = [
            json.dumps({"ev": "window", "window_gen_id": 100, "epoch": 1, "cls": 0, "valid": 1,
                        "mode": 0, "t": 10.0, "start_ns": 100, "end_ns": 200, "override_triggered": 0}),
            json.dumps({"ev": "window", "window_gen_id": 200, "epoch": 1, "cls": 0, "valid": 0,
                        "mode": 2, "t": 11.0, "start_ns": 200, "end_ns": 300, "override_triggered": 1}),
            json.dumps({"ev": "window", "window_gen_id": 200, "epoch": 1, "cls": 0, "valid": 1,
                        "mode": 0, "t": 12.0, "start_ns": 300, "end_ns": 400, "override_triggered": 0}),
        ]
        recs = live_exec._extract_daemon_window_records(lines, target_cls=0)
        self.assertEqual(len(recs), 2)
        self.assertEqual({r["window_gen_id"] for r in recs}, {100, 200})
        self.assertTrue(all(r["state"] == "NORMAL" and r["valid"] == 1 for r in recs))
        self.assertEqual(recs[0]["start_ns"], 100)
        self.assertEqual(recs[0]["end_ns"], 200)

    def test_n04_s7_separates_client_loss_from_detector_predictions(self):
        runner = _MockLiveRunner(s7_warmup_polls=1)
        cfg = live_exec.load_testbed_config(None)
        cfg["lapis_obj"] = str(self.root / "lapis.bpf.o")
        cfg["lapis_run_bin"] = str(self.root / "lapis_run")
        cfg["lapisctl_bin"] = str(self.root / "lapisctl")
        run = {
            "run_id": "S7.1-n04test", "profile": "core", "scenario": "S7.1", "group": "S7",
            "variant": "default", "engine": "lapis-two-tier-loda", "track": "adaptive_inline_ml",
            "topology": "inline", "family_status": {"ipv4": "supported", "ipv6": "supported"},
            "status": "ready", "repeat": 1, "seed": 2026,
            "schedule": {"baseline_s": 2, "sustain_s": 5, "recovery_s": 2, "overhead_s": 0},
            "allow_supervised_engines": False, "requires_supervised_engines": False,
        }
        orig_run = runner.run

        def _no_flags(argv, timeout=120):
            if "inspect" in argv and "ddos" in argv and "sources" in argv:
                return runner._ok(argv, "OK\n(none)\n")
            return orig_run(argv, timeout=timeout)

        runner.run = _no_flags
        with patch.dict(os.environ, {"LAPIS_BENCHMARK_HISTORY_DIR": ""}):
            ev = live_exec.execute_live_run(
                self.protocol, run, work_dir=self.root / "s7_honest", cfg=cfg,
                runner=runner, monotonic=runner.clock,
            )
        an = orchestrator.analyze_run(self.protocol, run, ev)
        self.assertEqual(an["status"], "valid", an)
        self.assertIsNone(an["metrics"]["security"]["adr_pct"])
        self.assertEqual(an["metrics"]["security"]["attack_attribution"], "end_to_end_loss")
        self.assertIn("cohort_delivery", an["metrics"]["security"])
        self.assertIn("enforced_disposition", an["metrics"]["security"])
        self.assertEqual(an["metrics"]["classification"]["micro_source"]["tp"], 0)

    def test_n05_s8_2_refuses_silent_fallback_to_suite_1a(self):
        runner = _MockLiveRunner()
        orig_run = runner.run

        def _no_1b(argv, timeout=120):
            res = orig_run(argv, timeout=timeout)
            if "eval_layer1.py" in " ".join(str(a) for a in argv):
                out_d = Path(argv[argv.index("--out-dir") + 1])
                (out_d / "metrics.json").write_text(json.dumps({
                    "suite_1a_in_dist": {"v4A-LODA": {"tp": 95, "tn": 98, "fp": 2, "fn": 5}},
                }), encoding="utf-8")
            return res

        runner.run = _no_1b
        cfg = live_exec.load_testbed_config(None)
        run = {
            "run_id": "S8.2-n05test", "profile": "core", "scenario": "S8.2", "group": "S8",
            "variant": "default", "engine": "lapis-two-tier-loda", "track": "adaptive_inline_ml",
            "topology": "offline", "family_status": {"ipv4": "supported"},
            "status": "ready", "repeat": 1, "seed": 2026,
            "schedule": {"baseline_s": 0, "sustain_s": 1, "recovery_s": 0, "overhead_s": 0},
            "allow_supervised_engines": False, "requires_supervised_engines": False,
        }
        with self.assertRaisesRegex(RuntimeError, "missing suite_1b_unseen_attacks"):
            live_exec.execute_live_run(
                self.protocol, run, work_dir=self.root / "s8_2_no1b", cfg=cfg,
                runner=runner, monotonic=runner.clock,
            )

    def test_b03_cpu_observable_per_topology(self):
        stat_ok = "cpu 100 0 50 800 0 0 20 0 0 0\ncpu0 50 0 25 400 0 0 10 0 0 0\n"
        stat_after = "cpu 120 0 60 850 0 0 30 0 0 0\ncpu0 60 0 30 425 0 0 15 0 0 0\n"
        n2_b, n2_a = {"proc_stat": stat_ok}, {"proc_stat": stat_after}
        n3_empty = {"proc_stat": ""}
        n3_b, n3_a = {"proc_stat": stat_ok}, {"proc_stat": stat_after}

        # inline requires both node2 and node3 proc_stat
        inline_missing = live_exec.target_saturation(n2_b, n2_a, n3_empty, n3_empty, topology="inline")
        self.assertFalse(inline_missing["cpu_observable"])
        self.assertIn(
            "cpu_unobservable",
            m.validity(generator_tx_loss_pct=0, target_saturated_first=False, preflight_ok=True,
                       cpu_observable=inline_missing["cpu_observable"], topology="inline")["invalid_reasons"],
        )
        inline_ok = live_exec.target_saturation(n2_b, n2_a, n3_b, n3_a, topology="inline")
        self.assertTrue(inline_ok["cpu_observable"])

        # host requires node2 only (node3 proc_stat is empty by design)
        host_ok = live_exec.target_saturation(n2_b, n2_a, n3_empty, n3_empty, topology="host")
        self.assertTrue(host_ok["cpu_observable"])
        host_missing = live_exec.target_saturation({"proc_stat": ""}, {"proc_stat": ""}, n3_empty, n3_empty, topology="host")
        self.assertFalse(host_missing["cpu_observable"])

        # offline skips cpu_observable entirely
        offline_sat = live_exec.target_saturation({}, {}, {}, {}, topology="offline")
        self.assertIsNone(offline_sat["cpu_observable"])
        self.assertEqual(
            m.validity(generator_tx_loss_pct=0, target_saturated_first=False, preflight_ok=True,
                       cpu_observable=False, topology="offline")["status"],
            "valid",
        )

    def test_b01_xdp_mode_shared_iface_and_f16_expected_pairs(self):
        # B01: 2-interface LAPIS inline vs 1-interface XDP baseline compares shared outside interface
        self.assertTrue(m._xdp_mode_compatible({"ens18": "native", "ens20": "native"}, {"ens18": "native"}))
        self.assertFalse(m._xdp_mode_compatible({"ens18": "native", "ens20": "native"}, {"ens18": "generic"}))
        self.assertFalse(m._xdp_mode_compatible({"ens18": "native"}, {"ens20": "native"}))
        self.assertTrue(m._xdp_mode_compatible({"ens18": "native", "ens20": "native"}, None))

        protocol = manifest.load_protocol()
        rows = [
            {"status": "valid", "engine": "lapis-two-tier-rule", "seed": s, "variant": "v",
             "scenario": "S3.1", "profile": "core", "family": "dual_stack",
             "hardware_profile": "virtio_single_queue", "protocol_sha256": "p1",
             "git_head": "a" * 40, "xdp_attach_mode": {"ens18": "native", "ens20": "native"},
             "metrics": {"security": {"pooled_drop_upper_bound_pct": 99.0}}}
            for s in range(1, 11)
        ] + [
            {"status": "valid", "engine": "xdpfw", "seed": s, "variant": "v",
             "scenario": "S3.1", "profile": "core", "family": "dual_stack",
             "hardware_profile": "virtio_single_queue", "protocol_sha256": "p1",
             "git_head": "a" * 40, "xdp_attach_mode": {"ens18": "native"},
             "metrics": {"security": {"pooled_drop_upper_bound_pct": 80.0}}}
            for s in range(1, 11)
        ]
        with patch.object(eval_stats, "compare_engines", wraps=eval_stats.compare_engines) as spy:
            res = m.paired_comparisons(
                rows, ref_engine="lapis-two-tier-rule",
                metric="metrics.security.pooled_drop_upper_bound_pct",
                protocol=protocol, expected_pairs=10,
            )
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0]["cmp_engine"], "xdpfw")
        self.assertEqual(res[0]["expected_pairs"], 10)
        self.assertEqual(spy.call_args.kwargs["expected_pairs"], 10)
        # Requesting more pairs than available excludes the comparator rather than silently shrinking
        res_strict = m.paired_comparisons(
            rows, ref_engine="lapis-two-tier-rule",
            metric="metrics.security.pooled_drop_upper_bound_pct",
            protocol=protocol, expected_pairs=12,
        )
        self.assertEqual(res_strict, [])

    def test_b02_b17_symmetric_comparison_metrics_and_clock_skew_timing(self):
        # B02: COMPARISON_METRICS covers live pooled_diagnostic, end_to_end_loss, symmetric CGNAT collateral, and service_ttr_s
        for key in (
            "security.pooled_drop_upper_bound_pct",
            "security.attack_delivery_loss_pct",
            "security.cgnat_degraded_ips_pct",
            "security_timing.service_ttr_s",
        ):
            self.assertIn(key, orchestrator.COMPARISON_METRICS)

        protocol = manifest.load_protocol()
        rows = []
        for s in range(1, 11):
            lapis_sec = m.security_rates(
                pure_benign=(99, 100), cgnat_benign=(98, 100), attack=(95, 100),
                collateral=(1, 10), cgnat_degraded=(1, 10), attack_attribution="end_to_end_loss",
            )
            nft_sec = m.security_rates(
                pure_benign=(95, 100), cgnat_benign=(50, 100), attack=(70, 100),
                collateral=(5, 10), cgnat_degraded=(5, 10), attack_attribution="end_to_end_loss",
            )
            lapis_t = m.security_timing([
                {"time_s": 11, "state": "ATTACK", "adr_pct": 95, "bsr_pct": 99},
                {"time_s": 22, "state": "NORMAL", "adr_pct": 0, "bsr_pct": 99},
            ], attack_onset_s=10, attack_stop_s=20, stateful=True)
            nft_t = m.security_timing([
                {"time_s": 11, "state": None, "adr_pct": None, "bsr_pct": 70},
                {"time_s": 25, "state": None, "adr_pct": None, "bsr_pct": 99},
            ], attack_onset_s=10, attack_stop_s=20, stateful=False)
            self.assertEqual(lapis_t["service_ttr_s"], 2)
            self.assertEqual(nft_t["service_ttr_s"], 5)
            rows.append({"status": "valid", "engine": "lapis-two-tier-rule", "seed": s,
                         "variant": "default", "scenario": "S7.1", "profile": "core", "family": "ipv4",
                         "metrics": {"security": lapis_sec, "security_timing": lapis_t}})
            rows.append({"status": "valid", "engine": "nftables", "seed": s,
                         "variant": "default", "scenario": "S7.1", "profile": "core", "family": "ipv4",
                         "metrics": {"security": nft_sec, "security_timing": nft_t}})

        for metric_key in ("security.attack_delivery_loss_pct", "security.cgnat_degraded_ips_pct", "security_timing.service_ttr_s"):
            comp = m.paired_comparisons(rows, ref_engine="lapis-two-tier-rule",
                                        metric=f"metrics.{metric_key}", protocol=protocol, expected_pairs=10)
            self.assertEqual(len(comp), 1, metric_key)
            self.assertEqual(comp[0]["cmp_engine"], "nftables")

        # B17: wall-clock skew between node1 and node2 falls back cleanly to local monotonic time
        log_path = self.root / "b17_skew.jsonl"
        log_path.write_text("\n".join(json.dumps(r) for r in (
            {"ev": "window", "t": 100.0, "wall_ms": 1800060000000, "epoch": 1, "window_gen_id": 1,
             "cls": 2, "valid": 1, "mode": 0, "enforce": 1, "off_pkts": 100, "would_drop": 0},
            {"ev": "window", "t": 111.0, "wall_ms": 1800060011000, "epoch": 2, "window_gen_id": 1,
             "cls": 2, "valid": 1, "mode": 2, "enforce": 1, "off_pkts": 1000, "would_drop": 960},
            {"ev": "window", "t": 122.0, "wall_ms": 1800060022000, "epoch": 3, "window_gen_id": 1,
             "cls": 2, "valid": 1, "mode": 0, "enforce": 1, "off_pkts": 100, "would_drop": 0},
        )) + "\n", encoding="utf-8")
        handle = live_exec.EngineHandle(engine="lapis-two-tier-rule", topology="inline", is_lapis=True,
                                        work_dir=self.root, log_path=log_path)
        probe_data = {
            "start_wall_s": 1800000000.0,  # 60s clock skew vs node2 wall_ms
            "buckets": [
                {"time_s": 0.0, "bsr_pct": 100.0},
                {"time_s": 11.0, "bsr_pct": 99.0},
                {"time_s": 22.0, "bsr_pct": 99.0},
            ],
        }
        timing_in = live_exec._collect_security_timing(
            handle, attack_onset_s=10.0, attack_stop_s=20.0,
            probe_data=probe_data, run_start_mono=100.0,
        )
        timing_out = m.security_timing(**timing_in)
        self.assertEqual(timing_out["ttd_s"], 1.0)
        self.assertEqual(timing_out["ttm_s"], 1.0)
        self.assertEqual(timing_out["ttr_s"], 2.0)
        self.assertEqual(timing_out["service_ttr_s"], 2.0)

    def test_b05_s8_3_udp_macro_drift_window_gen_ramp_tpr_and_static_neighbors(self):
        runner = _MockLiveRunner()
        orig_run = runner.run
        udp_mu_seq = [100, 104, 108, 112]
        udp_idx = [0]

        def _b05_run(argv, timeout=120):
            joined = " ".join(str(a) for a in argv)
            if "bpftool" in joined and "tstate" in joined:
                raw = bytearray(96)
                live_exec.struct.pack_into("<Q", raw, live_exec._TSTATE_WINDOW_GEN_OFFSET, 42)
                return runner._ok(argv, json.dumps({"value": [f"0x{b:02x}" for b in raw]}))
            if "bpftool" in joined and "macro_state" in joined:
                # Decode map_idx = eng_idx*5 + cls_idx (key bytes at end of argv)
                kpos = argv.index("key")
                map_idx = int.from_bytes(bytes(int(x, 16) for x in argv[kpos + 1:kpos + 5]), "little")
                cls_idx = map_idx % 5
                state = bytearray(live_exec.bpf_metrics.MACRO_CLS_STATE_SIZE)
                if cls_idx == live_exec._CLS_INDEX["tcp"]:
                    step = min(udp_idx[0], len(udp_mu_seq) - 1)
                    live_exec.struct.pack_into("<Ii", state, 0, 5 + step, udp_mu_seq[step])
                    state[60] = 1  # initialized=1 in struct macro_norm (offset 60)
                    live_exec.struct.pack_into("<I", state, 588, 10 + udp_idx[0])
                    udp_idx[0] += 1
                else:
                    live_exec.struct.pack_into("<Ii", state, 0, 5, 500)
                    state[60] = 1
                return runner._ok(argv, json.dumps({"value": [f"0x{b:02x}" for b in state]}))
            return orig_run(argv, timeout=timeout)

        runner.run = _b05_run
        cfg = dict(self.cfg)
        cfg["node1_mac"] = "bc:24:11:81:19:8b"
        cfg["node2_inside_mac"] = "bc:24:11:0d:a6:a6"
        cfg["node3_mac"] = "bc:24:11:09:05:7e"
        run = self._run_spec("S8.3", engine="lapis-two-tier-loda")
        with patch.dict(os.environ, {"LAPIS_BENCHMARK_HISTORY_DIR": ""}):
            ev = live_exec.execute_live_run(
                self.protocol, run, work_dir=self.root / "s8_3_b05", cfg=cfg,
                runner=runner, monotonic=runner.clock,
            )
        an = orchestrator.analyze_run(self.protocol, run, ev)
        self.assertEqual(an["status"], "valid", an)
        samples = ev["measurements"]["macro_drift"]["samples"]
        self.assertTrue(all(s["cls"] == "tcp" for s in samples))
        self.assertTrue(all(s["window_gen_id"] == 42 for s in samples))
        self.assertEqual(samples[0]["mu"], 100)
        self.assertEqual(an["metrics"]["macro_drift"]["target_class"], "tcp")
        self.assertIn("ramp_tpr", an["metrics"]["macro_drift"])
        self.assertIn("post_ramp_tpr", an["metrics"]["macro_drift"])
        self.assertIn("active_classes_summary", an["metrics"]["macro_drift"])
        self.assertIn("tcp", an["metrics"]["macro_drift"]["active_classes_summary"])
        joined_calls = "\n".join(" ".join(c) for c in runner.calls)
        self.assertIn("neigh replace", joined_calls)
        self.assertIn("nud permanent", joined_calls)

        # Direct unit check for ramp_tpr vs post_ramp_tpr and window_gen_id gap detection
        drift_res = m.macro_drift(
            samples=[
                {"mu": 100, "window_gen_id": 42, "normalizer_count": 5, "initialized": 1},
                {"mu": 106, "window_gen_id": 42, "normalizer_count": 6, "initialized": 1},
                {"mu": 150, "window_gen_id": 43, "normalizer_count": 7, "initialized": 1},
            ],
            ramp_tpr=0.25, post_ramp_tpr=0.95, target_class="udp",
        )
        self.assertEqual(drift_res["eligible_adjacent_pairs"], 1)
        self.assertEqual(drift_res["skipped_update_gaps"], 1)
        self.assertEqual(drift_res["max_step_up"], 6)
        self.assertEqual(drift_res["ramp_tpr"], 0.25)
        self.assertEqual(drift_res["post_ramp_tpr"], 0.95)

    def test_b06_s7_symmetric_cgnat_collateral_macro_only_na_and_actual_attackers(self):
        # 1. S7 on non-LAPIS comparator (nftables): degraded CGNAT IPs (<50% delivery) must NOT be 0% collateral
        runner_nft = _MockLiveRunner()
        orig_get = runner_nft.get

        def _degraded_ablation_get(remote_host, remote_path, local_path):
            if "ablation_out.json" in str(local_path):
                Path(local_path).parent.mkdir(parents=True, exist_ok=True)
                cgnat_ips = {
                    f"100.64.24.{10 + i}": {"attempted": 10, "succeeded": 2 if i < 4 else 10}
                    for i in range(10)
                }
                bot_ips = {f"100.64.24.{100 + i}": {"tx_packets": 100, "blocked_packets": 80} for i in range(4)}
                Path(local_path).write_text(json.dumps({
                    "pure_benign": {"attempted": 100, "succeeded": 98},
                    "cgnat_benign": {"attempted": 100, "succeeded": 68, "total_ips": 10, "per_ip": cgnat_ips},
                    "bots": {"tx_packets": 400, "blocked_packets": 320, "per_ip": bot_ips},
                    "client_errors": 0,
                }), encoding="utf-8")
                return
            return orig_get(remote_host, remote_path, local_path)

        runner_nft.get = _degraded_ablation_get
        run_s7_nft = self._run_spec("S7.1", engine="nftables")
        with patch.dict(os.environ, {"LAPIS_BENCHMARK_HISTORY_DIR": ""}):
            ev_nft = live_exec.execute_live_run(
                self.protocol, run_s7_nft, work_dir=self.root / "s7_nft_b06", cfg=self.cfg,
                runner=runner_nft, monotonic=runner_nft.clock,
            )
        an_nft = orchestrator.analyze_run(self.protocol, run_s7_nft, ev_nft)
        self.assertEqual(an_nft["status"], "valid", an_nft)
        self.assertAlmostEqual(an_nft["metrics"]["security"]["cgnat_degraded_ips_pct"], 40.0)
        self.assertAlmostEqual(an_nft["metrics"]["security"]["collateral_false_block_pct"], 40.0)

        # 2. macro-only engine marks micro_source = N/A in S7 and S8.1
        runner_mo = _MockLiveRunner(s7_warmup_polls=1)
        run_s7_mo = self._run_spec("S7.1", engine="lapis-macro-only-rule")
        with patch.dict(os.environ, {"LAPIS_BENCHMARK_HISTORY_DIR": ""}):
            ev_mo = live_exec.execute_live_run(
                self.protocol, run_s7_mo, work_dir=self.root / "s7_mo_b06", cfg=self.cfg,
                runner=runner_mo, monotonic=runner_mo.clock,
            )
        an_mo = orchestrator.analyze_run(self.protocol, run_s7_mo, ev_mo)
        self.assertEqual(an_mo["status"], "valid", an_mo)
        self.assertEqual(an_mo["metrics"]["classification"]["micro_source"]["status"], "N/A")
        self.assertFalse(an_mo["metrics"]["classification"]["micro_source"]["applicable"])
        self.assertIsNone(an_mo["metrics"]["classification"]["micro_source"]["macro_average_recall"])

        # 3. S8.1 spoofed Tier-2A attack marks micro_source = N/A (Wang et al. 2022 zero-spoofed-LRU invariant)
        #    while preserving attacker_roster_size and auditing the full benign cohort (0 unattributed sources).
        actual_ips = [f"198.19.{i}.7" for i in range(1, 51)]  # 50 spoofed IPs outside 198.19.1.1..32
        runner_s81 = _MockLiveRunner()
        orig_s81_run = runner_s81.run

        def _s81_run(argv, timeout=120):
            joined = " ".join(str(a) for a in argv)
            if "multi_attack_gen.py" in joined:
                return runner_s81._ok(argv, json.dumps({
                    "raw_tx_packets": 50000, "raw_achieved_pps": 50000,
                    "ip_mode": "disjoint", "unique_pool_ips": 4096, "attacker_ips": actual_ips,
                }))
            if "inspect" in argv and "ddos" in argv and "sources" in argv:
                lines = ["OK", "ip=198.18.10.25 action=probation loda_score=510 cusum=90 ttl_rem_s=10", "next_cursor=none"]
                return runner_s81._ok(argv, "\n".join(lines) + "\n")
            return orig_s81_run(argv, timeout=timeout)

        runner_s81.run = _s81_run
        run_s81 = self._run_spec("S8.1", engine="lapis-two-tier-rf", allow_supervised=True)
        with patch.dict(os.environ, {"LAPIS_BENCHMARK_HISTORY_DIR": ""}):
            ev_s81 = live_exec.execute_live_run(
                self.protocol, run_s81, work_dir=self.root / "s8_1_b06", cfg=self.cfg,
                runner=runner_s81, monotonic=runner_s81.clock,
            )
        an_s81 = orchestrator.analyze_run(self.protocol, run_s81, ev_s81)
        self.assertEqual(an_s81["status"], "valid", an_s81)
        self.assertEqual(ev_s81["observations"]["attacker_roster_size"], 50)
        ms81 = an_s81["metrics"]["classification"]["micro_source"]
        self.assertEqual(ms81["status"], "N/A")
        self.assertFalse(ms81["applicable"])
        self.assertEqual(ms81["reason"], "unverified_spoofed_attack_tier2a_only")
        self.assertEqual(ms81["attacker_roster_size"], 50)
        self.assertEqual(ms81["benign_false_blocks"], 0)
        self.assertEqual(ms81["benign_false_probations"], 1)
        self.assertEqual(ms81["unattributed_sources"], [])

    def test_b07_fetch_all_ddos_sources_pagination(self):
        pages = {
            "cursor=0": "OK\nip=198.19.1.1 action=block loda_score=900\nip=198.19.1.2 action=probation loda_score=600\nnext_cursor=198.19.1.2\n",
            "cursor=198.19.1.2": "OK\nip=198.19.1.3 action=block loda_score=950\nip=198.19.1.4 action=block loda_score=910\nnext_cursor=198.19.1.4\n",
            "cursor=198.19.1.4": "OK\nip=198.19.1.5 action=block loda_score=880\nnext_cursor=none\n",
        }
        seen_cmds = []

        class _PagedRunner(live_exec.Runner):
            def run(self, argv, timeout=120):
                cmd = [str(a) for a in argv]
                seen_cmds.append(cmd)
                cur = next((t for t in cmd if t.startswith("cursor=")), "cursor=0")
                return subprocess.CompletedProcess(cmd, 0, pages[cur], "")

        rows, truncated = live_exec.fetch_all_ddos_sources(_PagedRunner(), self.cfg, limit=2)
        self.assertFalse(truncated)
        self.assertEqual([r["ip"] for r in rows], [f"198.19.1.{i}" for i in range(1, 6)])
        self.assertEqual(len(seen_cmds), 3)
        self.assertTrue(all("limit=2" in c for c in seen_cmds))

        # Cycle / stuck cursor must stop safely and flag truncated=True
        class _LoopRunner(live_exec.Runner):
            def run(self, argv, timeout=120):
                return subprocess.CompletedProcess(list(argv), 0, "OK\nip=198.19.1.1 action=block\nnext_cursor=198.19.1.1\n", "")

        rows_loop, trunc_loop = live_exec.fetch_all_ddos_sources(_LoopRunner(), self.cfg, limit=2)
        self.assertTrue(trunc_loop)
        self.assertEqual([r["ip"] for r in rows_loop], ["198.19.1.1"])

    def test_b10_generator_underdelivery_fail_closed_and_seed_contracts(self):
        flags = dict(target_saturated_first=False, preflight_ok=True)
        # 1. tx_packets == 0 with send_errors > 0 must invalidate even if gated=False
        zero_tx_err = [{"script": "burst_sender.py", "gated": False, "tx_packets": 0, "send_errors": 5}]
        self.assertEqual(
            m.validity(generator_tx_loss_pct=0, generator_reports=zero_tx_err, **flags)["invalid_reasons"],
            ["generator_underdelivery"],
        )
        # 2. Non-JSON stdout from seeded generator fails closed (report_missing=True)
        cfg_nj = {}
        live_exec._record_generator_report(cfg_nj, "multi_attack_gen.py", subprocess.CompletedProcess([], 0, "plain log only\n", ""))
        self.assertTrue(cfg_nj["_gen_reports"][0]["report_missing"])
        self.assertEqual(
            m.validity(generator_tx_loss_pct=0, generator_reports=cfg_nj["_gen_reports"], **flags)["invalid_reasons"],
            ["generator_underdelivery"],
        )
        # 3. Tightened burst contract (<=5% drift) and morphing contract (<=10% drift)
        cfg_ok = {}
        live_exec._record_generator_report(cfg_ok, "burst_sender.py", subprocess.CompletedProcess(
            [], 0, '{"tx_packets": 9600, "achieved_pps": 9600.0, "target_pps": 10000, "send_errors": 0}\n', ""))
        self.assertEqual(m.validity(generator_tx_loss_pct=0, generator_reports=cfg_ok["_gen_reports"], **flags)["status"], "valid")
        cfg_bad = {}
        live_exec._record_generator_report(cfg_bad, "burst_sender.py", subprocess.CompletedProcess(
            [], 0, '{"tx_packets": 9000, "achieved_pps": 9000.0, "target_pps": 10000, "send_errors": 0}\n', ""))
        self.assertEqual(
            m.validity(generator_tx_loss_pct=0, generator_reports=cfg_bad["_gen_reports"], **flags)["invalid_reasons"],
            ["generator_underdelivery"],
        )
        cfg_morph_ok = {}
        live_exec._record_generator_report(cfg_morph_ok, "multi_attack_gen.py", subprocess.CompletedProcess(
            [], 0, '{"raw_tx_packets": 9200, "raw_achieved_pps": 9200.0, "target_pps": 10000, "send_errors": 0}\n', ""))
        self.assertEqual(m.validity(generator_tx_loss_pct=0, generator_reports=cfg_morph_ok["_gen_reports"], **flags)["status"], "valid")
        cfg_morph_bad = {}
        live_exec._record_generator_report(cfg_morph_bad, "multi_attack_gen.py", subprocess.CompletedProcess(
            [], 0, '{"raw_tx_packets": 8500, "raw_achieved_pps": 8500.0, "target_pps": 10000, "send_errors": 0}\n', ""))
        self.assertEqual(
            m.validity(generator_tx_loss_pct=0, generator_reports=cfg_morph_bad["_gen_reports"], **flags)["invalid_reasons"],
            ["generator_underdelivery"],
        )
        # 4. --seed required on ablation_gen run, traffic.py generators, multi_attack_gen, and burst_sender
        with self.assertRaisesRegex(RuntimeError, "explicit --seed"):
            live_exec._run_node1_script(None, {"remote_node1_dir": "/x", "node1_ssh": "n1"},
                                        "ablation_gen.py", ["run", "--scenario", "s2_shared24_mixed"])
        with self.assertRaisesRegex(RuntimeError, "explicit --seed"):
            live_exec._run_node1_traffic(None, {"remote_repo": "/x", "node1_ssh": "n1"},
                                         ["--mode", "single-vector", "--vector", "arp"])
        # Direct CLI check: multi_attack_gen & burst_sender refuse --isolated-confirmed without --seed
        import sys as _sys
        n1_dir = str(Path(__file__).resolve().parents[3] / "experiments" / "testbed" / "node1")
        cmn_dir = str(Path(__file__).resolve().parents[3] / "experiments" / "testbed" / "common")
        for p in (cmn_dir, n1_dir):
            if p not in _sys.path:
                _sys.path.insert(0, p)
        import multi_attack_gen as mag  # noqa: E402
        with self.assertRaisesRegex(SystemExit, "explicit --seed"):
            mag.main(["--isolated-confirmed", "--seconds", "1"])

    def test_b14_ablation_gen_client_errors_isolated_from_bsr(self):
        import asyncio
        import errno
        import sys as _sys
        n1_dir = str(Path(__file__).resolve().parents[3] / "experiments" / "testbed" / "node1")
        cmn_dir = str(Path(__file__).resolve().parents[3] / "experiments" / "testbed" / "common")
        for p in (cmn_dir, n1_dir):
            if p not in _sys.path:
                _sys.path.insert(0, p)
        import ablation_gen as ag  # noqa: E402

        ag.CLIENT_ERRORS["count"] = 0
        # 1. _do_http_req returns (None, rtt) on EMFILE rather than False
        async def _emfile(*args, **kwargs):
            raise OSError(errno.EMFILE, "Too many open files")

        with patch.object(ag.asyncio, "open_connection", side_effect=_emfile):
            ok_http, _ = asyncio.run(ag._do_http_req("198.18.10.10", "198.18.20.10", 8080, "/1k.bin", 10, 0.2, None))
        self.assertIsNone(ok_http)
        self.assertEqual(ag.CLIENT_ERRORS["count"], 1)

        # 2. _do_icmp_sync returns (None, rtt) on EADDRNOTAVAIL rather than False
        with patch.object(ag.socket, "socket", side_effect=OSError(errno.EADDRNOTAVAIL, "Cannot assign requested address")):
            ok_icmp, _ = ag._do_icmp_sync("198.18.10.10", "198.18.20.10", 1, 1, 0.2)
        self.assertIsNone(ok_icmp)
        self.assertEqual(ag.CLIENT_ERRORS["count"], 2)

        # 3. OpTracker.record_client_error keeps BSR denominator clean
        tracker = ag.OpTracker()
        tracker.record("sustain", "pure_benign", "http", "198.18.10.10", True, 1.5)
        tracker.record_client_error("sustain", "pure_benign", "http", "198.18.10.10")
        summary = tracker.summarize()
        self.assertEqual(summary["by_phase"]["sustain"]["pure_benign"]["attempted"], 1)
        self.assertEqual(summary["by_phase"]["sustain"]["pure_benign"]["sr_pct"], 100.0)
        self.assertEqual(tracker.client_errors, 1)

        # 4. run_generator() resets CLIENT_ERRORS["count"] at start of each run
        ag.CLIENT_ERRORS["count"] = 77
        args = type("A", (), {
            "scenario": "s3_benign_stress", "seed": 42, "dst_ip": "198.18.20.10",
            "sustain_s": 0.01, "recovery_s": 0.01, "max_warmup_s": 0.01,
            "trigger_file": None, "deadline_ms": 100.0, "dual_stack": False, "dst_ip6": None,
        })()
        async def _noop_worker(*a, **kw):
            return None
        with patch.object(ag, "_benign_client_worker", side_effect=_noop_worker):
            res = asyncio.run(ag.run_generator(args))
        self.assertEqual(ag.CLIENT_ERRORS["count"], 0)
        self.assertEqual(res["client_errors"], 0)

    def test_b12_b13_parallel_snapshots_suricata_delta_unattr_gate_and_xdpfw(self):
        # 1. Suricata stats delta (after - before, never lifetime cumulative)
        sdir = self.root / "suri_delta"
        sdir.mkdir()
        (sdir / "stats.log").write_text(
            "Date: 1\ncapture.kernel_packets | Total | 500\nips.dropped | Total | 40\nips.blocked | Total | 40\n",
            encoding="utf-8",
        )
        before_s = baselines.read_suricata_stats(sdir)
        (sdir / "stats.log").write_text(
            "Date: 2\ncapture.kernel_packets | Total | 1500\nips.dropped | Total | 125\nips.blocked | Total | 125\n",
            encoding="utf-8",
        )
        diag = baselines.collect_baseline_diag("suricata", sdir, before_diag={"suricata_stats": before_s})
        self.assertEqual(diag["suricata_stats"]["ips.dropped"], 85)
        self.assertEqual(diag["suricata_stats"]["capture.kernel_packets"], 1000)

        # 2. xdpfw drop reading via BTF formatted.values and ethtool fallback
        class _XdpfwBtfRunner(live_exec.Runner):
            def run(self, argv, timeout=120):
                if "bpftool" in argv:
                    return subprocess.CompletedProcess(list(argv), 0, json.dumps([
                        {"formatted": {"key": 0, "values": [{"value": {"allowed": 10, "dropped": 345, "passed": 100}}]}}
                    ]), "")
                return subprocess.CompletedProcess(list(argv), 1, "", "")

        xw_btf = baselines._read_xdpfw_map_stats(_XdpfwBtfRunner(), outside_if="ens18")
        self.assertEqual(xw_btf["dropped"], 345)

        class _XdpfwEthRunner(live_exec.Runner):
            def run(self, argv, timeout=120):
                if "ethtool" in argv:
                    return subprocess.CompletedProcess(list(argv), 0, "rx_queue_0_xdp_drop: 200\nrx_queue_1_xdp_drop: 50\n", "")
                return subprocess.CompletedProcess(list(argv), 1, "", "")

        # P0 fix: _read_xdpfw_map_stats must NOT return un-delta'd lifetime ethtool counters;
        # returning None lets live_exec.py compute the proper run-scoped (n2_after - n2_before) delta.
        xw_eth = baselines._read_xdpfw_map_stats(_XdpfwEthRunner(), outside_if="ens18")
        self.assertIsNone(xw_eth)

        # 3. Single consistent RX source (no max() mixing across sysfs/ethtool/verdict)
        n1_b = {"tx_packets": 0, "tx_bytes": 0, "tx_dropped": 0, "qdisc_dropped": 0}
        n1_a = {"tx_packets": 1000, "tx_bytes": 64000, "tx_dropped": 0, "qdisc_dropped": 0}
        n2_b = {"outside": {"rx_packets": 0, "rx_bytes": 0, "rx_dropped": 0},
                "inside": {"tx_packets": 0, "tx_bytes": 0}, "nic_stats": {"rx_packets": 0}}
        n2_a = {"outside": {"rx_packets": 950, "rx_bytes": 60800, "rx_dropped": 0},
                "inside": {"tx_packets": 900, "tx_bytes": 57600}, "nic_stats": {"rx_packets": 990}}
        n3_b = {"nic": {"rx_packets": 0, "rx_bytes": 0}}
        n3_a = {"nic": {"rx_packets": 900, "rx_bytes": 57600}}
        pkt_nft, _ = live_exec.build_packet_reconciliation(
            n1_b, n1_a, n2_b, n2_a, n3_b, n3_a, seconds=1.0, topology="inline",
            is_lapis=False, baseline_diag={"engine": "nftables", "nft": {"drop_packets": 50}},
        )
        self.assertEqual(pkt_nft["counter_provenance"]["rx_source"], "node2.sysfs")
        self.assertEqual(pkt_nft["rx"], 950)

        # 4. pre_dut_unattributed_loss validity gate + dut_overload_loss_excl_l2 in COMPARISON_METRICS
        self.assertIn("packet.dut_overload_loss_excl_l2", orchestrator.COMPARISON_METRICS)
        v_unattr = m.validity(generator_tx_loss_pct=0, target_saturated_first=False, preflight_ok=True,
                              pre_dut_unattributed_pct=12.0)
        self.assertEqual(v_unattr["invalid_reasons"], ["pre_dut_unattributed_loss"])

        # 5. capture_boundary_snapshots runs all 3 nodes concurrently
        seen_threads = set()
        barrier = threading.Barrier(3, timeout=3.0)

        def _snap_fn(label):
            def _inner(*a, **kw):
                seen_threads.add(threading.get_ident())
                barrier.wait()
                return {"label": label}
            return _inner

        with patch.object(live_exec, "read_node1_tx_snapshot", side_effect=_snap_fn("n1")), \
             patch.object(live_exec, "read_node2_snapshot", side_effect=_snap_fn("n2")), \
             patch.object(live_exec, "read_node3_snapshot", side_effect=_snap_fn("n3")):
            s1, s2, s3 = live_exec.capture_boundary_snapshots(live_exec.Runner(), self.cfg, is_lapis=False, topology="inline")
        self.assertEqual((s1["label"], s2["label"], s3["label"]), ("n1", "n2", "n3"))
        self.assertEqual(len(seen_threads), 3)

    def test_macro_remediation_contracts_end_to_end(self):
        # 1. New validity gates: probe_client_misconfigured, parasitic_arp_leak, ml_not_ready
        base_flags = dict(generator_tx_loss_pct=0, target_saturated_first=False, preflight_ok=True)
        self.assertEqual(
            m.validity(probe_client_config_errors=3, **base_flags)["invalid_reasons"],
            ["probe_client_misconfigured"],
        )
        self.assertEqual(
            m.validity(parasitic_arp_leak=True, **base_flags)["invalid_reasons"],
            ["parasitic_arp_leak"],
        )
        self.assertEqual(
            m.validity(ml_not_ready=True, **base_flags)["invalid_reasons"],
            ["ml_not_ready"],
        )

        # 2. security_rates accounts for challenged_tx (SYN cookies / nftables-tuned synproxy)
        sec = m.security_rates(pure_benign=(100, 100), cgnat_benign=(0, 0),
                               attack=(100, 1000), collateral=(0, 0),
                               attack_attribution="pooled_diagnostic", challenged_tx=850)
        self.assertEqual(sec["dut_challenged_tx"], 850)
        self.assertAlmostEqual(sec["pooled_drop_upper_bound_pct"], 10.0)
        self.assertAlmostEqual(sec["pooled_mitigation_upper_bound_pct"], 95.0)

        # 3. Probe commands use --fq-rate + clean FIN sizing (-n 128K -l 16K) and separate benign_ssh_key
        cmds4 = probe_commands("ipv4", ssh_user="fxz", ssh_key="/opt/lab/.ssh/xdp_lab_ed25519")
        self.assertIn("--fq-rate", cmds4["iperf3"])
        self.assertIn("-n", cmds4["iperf3"])
        self.assertIn("128K", cmds4["iperf3"])
        self.assertIn("-l", cmds4["iperf3"])
        self.assertNotIn("-b", cmds4["iperf3"])
        self.assertIn("/opt/lab/.ssh/xdp_lab_ed25519", cmds4["ssh"])

        # 3b. C_TCP TTM credits XDP_TX SYN-cookie challenges from matching verdict epoch
        syn_lines = [
            json.dumps({"ev": "window", "t": 16.0, "epoch": 17, "cls": 2, "mode": 2, "enforce": 1,
                        "off_pkts": 5000, "would_drop": 2750, "valid": 1}),
            json.dumps({"ev": "verdict", "t": 16.0, "epoch": 17, "d_tx": 2000}),
        ]
        syn_recs = live_exec._extract_daemon_window_records(syn_lines, target_cls=2)
        self.assertEqual(len(syn_recs), 1)
        self.assertAlmostEqual(syn_recs[0]["adr_pct"], 95.0)

        # 3c. nftables-tuned split-synproxy counts SYN & ACK separately so dut_tx = max(0, challenge - ack)
        nft_tuned = baselines.render_nftables_tuned_ruleset("ens18", "ens20", "198.18.20.10")
        self.assertIn("meta l4proto tcp ct state established,related accept", nft_tuned)
        self.assertIn("tcp flags & (fin|syn|rst|ack) == syn ct state untracked counter synproxy", nft_tuned)
        self.assertIn("tcp flags & (fin|syn|rst|ack) == ack ct state invalid counter synproxy", nft_tuned)

        # 4. S2.4 targets closed port 9999 while S2.4b targets udp_echo port 9000
        with patch.dict(os.environ, {"LAPIS_BENCHMARK_HISTORY_DIR": ""}):
            for sc, expected_port in (("S2.4", "9999"), ("S2.4b", "9000")):
                runner = _MockLiveRunner()
                run = self._run_spec(sc, engine="lapis-two-tier-rule")
                ev = live_exec.execute_live_run(
                    self.protocol, run, work_dir=self.root / f"udp_{sc}", cfg=self.cfg,
                    runner=runner, monotonic=runner.clock,
                )
                self.assertEqual(orchestrator.analyze_run(self.protocol, run, ev)["status"], "valid")
                joined = "\n".join(" ".join(c) for c in runner.calls)
                self.assertIn(f"--dport {expected_port}", joined)
                self.assertIn("lapis_telemetry_summary", ev["observations"])
                self.assertIn("orchestrator_cpu_pct", ev["observations"])

        # 5. nftables-tuned synproxy packets flow into dut_tx -> pooled_mitigation_upper_bound_pct
        n1_b = {"tx_packets": 0, "tx_bytes": 0, "tx_dropped": 0, "qdisc_dropped": 0}
        n1_a = {"tx_packets": 1000, "tx_bytes": 64000, "tx_dropped": 0, "qdisc_dropped": 0}
        n2_b = {"outside": {"rx_packets": 0, "rx_bytes": 0, "rx_dropped": 0},
                "inside": {"tx_packets": 0, "tx_bytes": 0}, "nic_stats": {"rx_packets": 0}}
        n2_a = {"outside": {"rx_packets": 1000, "rx_bytes": 64000, "rx_dropped": 0},
                "inside": {"tx_packets": 50, "tx_bytes": 3200}, "nic_stats": {"rx_packets": 1000}}
        n3_b = {"nic": {"rx_packets": 0, "rx_bytes": 0}}
        n3_a = {"nic": {"rx_packets": 50, "rx_bytes": 3200}}
        pkt_tuned, _ = live_exec.build_packet_reconciliation(
            n1_b, n1_a, n2_b, n2_a, n3_b, n3_a, seconds=1.0, topology="inline",
            is_lapis=False,
            baseline_diag={"engine": "nftables-tuned", "nft": {"drop_packets": 100, "synproxy_packets": 850}},
        )
        self.assertEqual(pkt_tuned["dut_dropped"], 100)
        self.assertEqual(pkt_tuned["dut_tx"], 850)
        self.assertEqual(pkt_tuned["dut_overload_loss"], 0)

    def test_macro_smoke_audit_remediations(self):
        # P0-1: S4.4 TSO/GSO vs wire MTU packet reconciliation with layer_comparable=False
        s44_pkt = m.packet_reconciliation(
            offered=143_851, rx=6_080_288, forwarded=6_080_018, dut_dropped=0,
            nic_delta=0, seconds=94.45, target_rx=6_079_356,
            byte_deltas={"offered": 8_755_099_398, "rx": 9_205_480_868, "forwarded": 9_205_072_088},
            layer_comparable=False, nic_drop_attributed=0,
        )
        self.assertFalse(s44_pkt["layer_comparable"])
        self.assertIsNone(s44_pkt["pre_dut_difference"])
        self.assertIsNone(s44_pkt["pre_dut_unattributed_pct"])
        self.assertEqual(s44_pkt["dut_overload_loss"], 270)
        with self.assertRaises(ValueError):
            m.packet_reconciliation(
                offered=1000, rx=5000, forwarded=5000, dut_dropped=0, nic_delta=0, seconds=1.0,
                byte_deltas={"offered": 1_000_000, "rx": 0, "forwarded": 0}, layer_comparable=False,
            )

        # P1-6: L3/L4 nftables drops must not erase L2 ARP local termination credit
        nft_s31 = m.packet_reconciliation(
            offered=402_668, rx=402_668, forwarded=281_428, dut_dropped=82_766,
            nic_delta=0, seconds=157.4, l2_local_offered=33_185, l2_dropped_explicit=0,
        )
        self.assertEqual(nft_s31["dut_overload_loss"], 38_474)
        self.assertEqual(nft_s31["l2_local_terminated"], 33_185)
        self.assertEqual(nft_s31["dut_overload_loss_excl_l2"], 5_289)

        # P1-5: macro_phase_decomposition separates hysteresis tail from pre-attack & post-recovery FPR
        labels = [0] * 10 + [1] * 20 + [0] * 30
        preds = [0] * 10 + [1] * 20 + [1] * 15 + [0] * 12 + [1] * 3
        cls = m.classification_levels(
            macro_epoch={"labels": labels, "predictions": preds},
            micro_source={"status": "N/A", "applicable": False, "reason": "unverified_spoofed_attack_tier2a_only",
                          "benign_sources_evaluated": 58, "benign_false_blocks": 0, "unattributed_sources": []},
        )
        me = cls["macro_epoch"]
        self.assertAlmostEqual(me["fpr"], 18 / 40)
        self.assertEqual(me["pre_attack_fp"], 0)
        self.assertEqual(me["pre_attack_fpr"], 0.0)
        self.assertEqual(me["hysteresis_tail_epochs"], 15)
        self.assertEqual(me["post_recovery_fp"], 3)
        self.assertAlmostEqual(me["post_recovery_fpr"], 3 / 15)
        self.assertAlmostEqual(me["benign_fpr_excl_hysteresis"], 3 / 25)
        self.assertEqual(cls["micro_source"]["benign_sources_evaluated"], 58)
        self.assertEqual(cls["micro_source"]["benign_false_blocks"], 0)

        # P0-2: S1.3 wire_max uses bare_metal_multi_queue -> --pps 0 vs virtio_single_queue -> ceiling
        runner_bm = _MockLiveRunner()
        run_wm = self._run_spec("S1.3", engine="lapis-two-tier-rule", variant="wire_max")
        with patch.dict(os.environ, {"LAPIS_BENCHMARK_HISTORY_DIR": ""}):
            ev_bm = live_exec.execute_live_run(
                self.protocol, run_wm, work_dir=self.root / "s1_3_bm", cfg=self.cfg,
                runner=runner_bm, hardware_profile="bare_metal_multi_queue", monotonic=runner_bm.clock,
            )
        self.assertEqual(ev_bm["observations"]["wire_max_mode"], "unpaced_wire_max")
        self.assertIn("--pps 0", "\n".join(" ".join(c) for c in runner_bm.calls))

        # P2-7: S9.2 measures inspect tcp-observer both before and after probes and reports delta
        runner_s9 = _MockLiveRunner()
        tcp_obs_calls = {"n": 0}
        orig_s9_run = runner_s9.run

        def _s9_run(argv, timeout=120):
            if "inspect" in argv and "tcp-observer" in argv:
                tcp_obs_calls["n"] += 1
                cnt = 0 if tcp_obs_calls["n"] == 1 else 42
                return runner_s9._ok(argv, f"OK active=yes sk_established_cnt={cnt}\n")
            return orig_s9_run(argv, timeout=timeout)

        runner_s9.run = _s9_run
        run_s9 = self._run_spec("S9.2", engine="lapis-two-tier-rule", variant="H2_H3")
        with patch.dict(os.environ, {"LAPIS_BENCHMARK_HISTORY_DIR": ""}):
            ev_s9 = live_exec.execute_live_run(
                self.protocol, run_s9, work_dir=self.root / "s9_2_delta", cfg=self.cfg,
                runner=runner_s9, monotonic=runner_s9.clock,
            )
        self.assertEqual(tcp_obs_calls["n"], 2)
        self.assertEqual(ev_s9["observations"]["sk_established_cnt_before"], 0)
        self.assertEqual(ev_s9["observations"]["sk_established_cnt_after"], 42)
        self.assertEqual(ev_s9["observations"]["sk_established_cnt_delta"], 42)
        self.assertIn("sk_established_cnt=42", ev_s9["observations"]["sock_ops_status"])

        # /proc/net/snmp parser (both ReasmFails and ReasmReqds)
        snmp_txt = (
            "Ip: Forwarding DefaultTTL ReasmReqds ReasmOKs ReasmFails\n"
            "Ip: 1 64 5289 0 5289\n"
        )
        parsed_snmp = live_exec._parse_proc_snmp_ip(snmp_txt)
        self.assertEqual(parsed_snmp["ReasmFails"], 5289)
        self.assertEqual(parsed_snmp["ReasmReqds"], 5289)

        # Stuck detector (recovery_completed=False) must NOT receive hysteresis forgiveness:
        # all 40 post-attack FPs count as post_recovery_fp and hysteresis_tail_epochs == 0.
        stuck_labels = [0] * 10 + [1] * 20 + [0] * 40
        stuck_preds = [0] * 10 + [1] * 20 + [1] * 40
        stuck = m.macro_phase_decomposition(stuck_labels, stuck_preds)
        self.assertEqual(stuck["hysteresis_tail_epochs"], 0)
        self.assertEqual(stuck["hysteresis_tail_cap_epochs"], 20)
        self.assertFalse(stuck["recovery_completed"])
        self.assertEqual(stuck["post_recovery_fp"], 40)
        self.assertAlmostEqual(stuck["post_recovery_fpr"], 1.0)
        self.assertAlmostEqual(stuck["benign_fpr_excl_hysteresis"], 40 / 50)

        # Round-5 tightening + AUD-10: S3.2 ML warmup invokes tracked ml_warmup module (zero base64/exec)
        # and excludes primary probe IP 198.18.10.10 (disjoint warmup 198.18.10.21..36).
        runner_wu = _MockLiveRunner()
        wu_cfg = dict(self.cfg)
        wu_polls = {"n": 0}
        orig_wu_run = runner_wu.run

        def _wu_run(argv, timeout=120):
            if "inspect" in argv and "ddos" in argv and "status" in argv:
                wu_polls["n"] += 1
                if wu_polls["n"] == 1:
                    return runner_wu._ok(argv, "OK ml_ready=0 pop_ready_obs=0\n")
                return runner_wu._ok(argv, "OK ml_ready=1 pop_ready_obs=140\n")
            return orig_wu_run(argv, timeout=timeout)

        runner_wu.run = _wu_run
        wu_handle = live_exec.EngineHandle(
            engine="lapis-two-tier-loda", topology="3vm", is_lapis=True, work_dir=self.root / "wu_disjoint",
        )
        wu_res = live_exec._wait_lapis_ml_warmup(
            runner_wu, wu_cfg, wu_handle, "lapis-two-tier-loda",
            work_dir=self.root / "wu_disjoint",
        )
        self.assertTrue(wu_res["ml_ready"])
        self.assertEqual(wu_res["warmup_profile"], "multi_protocol_benign")
        wu_cmds = "\n".join(" ".join(c) for c in (list(runner_wu.calls) + list(runner_wu.popens)))
        self.assertIn("experiments.testbed.node1.ml_warmup", wu_cmds)
        self.assertNotIn("b64decode", wu_cmds)
        self.assertNotIn("198.18.10.10", wu_cmds)
        self.assertIn("198.18.10.21", wu_cmds)
        self.assertIn("198.18.10.36", wu_cmds)

        # Meta-audit validator hardenings:
        # 1) layer_comparable=False rejects severe byte conservation violations
        with self.assertRaises(ValueError):
            m.packet_reconciliation(
                offered=1000, rx=40000, forwarded=40000, dut_dropped=0, nic_delta=0, seconds=1.0,
                byte_deltas={"offered": 10_000_000, "rx": 5_000_000, "forwarded": 5_000_000},
                layer_comparable=False,
            )
        # 2) S9.2 H2_H3 rejects sk_established_cnt_delta == 0
        s9_bad_ev = copy.deepcopy(ev_s9)
        s9_bad_ev["observations"]["sk_established_cnt_delta"] = 0
        with self.assertRaises(ValueError):
            scenarios.evaluate_measurements(self.protocol, run_s9, s9_bad_ev)

    def test_pilot_ext_forensic_hardenings(self):
        import signal as _sig

        # 1. xdpfw guard raises a clear error when /etc/xdpfw/xdp_prog.o is missing
        missing_obj = self.root / "missing_etc_xdpfw" / "xdp_prog.o"
        with patch.object(baselines, "XDPFW_BPF_OBJ_PATH", missing_obj), \
             patch.object(baselines, "detect_tools", return_value={"xdpfw": {"installed": True, "path": "/usr/bin/xdpfw"}}):
            with self.assertRaises(RuntimeError) as ctx:
                with baselines.activate_baseline(
                    "xdpfw", self.root / "xdpfw_missing", "ens18", "ens20", _MockLiveRunner(), dry_run=False,
                ):
                    pass
        self.assertIn("xdp_prog.o", str(ctx.exception))
        self.assertIn("third_party/xdp_firewall install", str(ctx.exception))

        # 2. _measure_probe separates SSH network timeout from client_config_error even with Identity file warning
        timeout_exc = subprocess.CalledProcessError(
            255, ["ssh"],
            stderr=(
                b"Warning: Identity file /opt/lab/.ssh/missing_key not accessible: No such file or directory.\n"
                b"ssh: connect to host 198.18.20.10 port 2222: Connection timed out\n"
            ),
        )
        with patch.object(traffic.subprocess, "run", side_effect=timeout_exc):
            res_to = traffic._measure_probe("ssh", "ipv4", 1, ["ssh", "198.18.20.10"])
        self.assertEqual(res_to["completed"], 0)
        self.assertTrue(res_to["timed_out"])
        self.assertNotIn("client_config_error", res_to)
        self.assertIn("Connection timed out", res_to["error_detail"])

        auth_exc = subprocess.CalledProcessError(
            255, ["ssh"], stderr=b"Permission denied (publickey).\n",
        )
        with patch.object(traffic.subprocess, "run", side_effect=auth_exc):
            res_auth = traffic._measure_probe("ssh", "ipv4", 1, ["ssh", "198.18.20.10"])
        self.assertEqual(res_auth["completed"], 0)
        self.assertFalse(res_auth["timed_out"])
        self.assertTrue(res_auth["client_config_error"])

        # 3a. verify_benign_probes_preflight fails closed when LAPIS_BENIGN_SSH_KEY is missing on node1
        key_runner = _MockLiveRunner()
        orig_ssh = key_runner.ssh

        def _missing_key_ssh(target, argv, timeout=120):
            joined = " ".join(argv)
            if "test -f" in joined and "test -r" in joined:
                return subprocess.CompletedProcess(argv, 1, "", "")
            return orig_ssh(target, argv, timeout=timeout)

        key_runner.ssh = _missing_key_ssh
        bad_key_cfg = {**self.cfg, "benign_ssh_key": Path("/opt/lab/.ssh/missing_key")}
        with self.assertRaises(RuntimeError) as pf_ctx:
            live_exec.verify_benign_probes_preflight(key_runner, bad_key_cfg, families=("ipv4",))
        self.assertIn("LAPIS_BENIGN_SSH_KEY", str(pf_ctx.exception))

        ok_runner = _MockLiveRunner()
        live_exec.verify_benign_probes_preflight(ok_runner, bad_key_cfg, families=("ipv4",))
        self.assertTrue(any("test -f" in " ".join(c) for c in ok_runner.calls))

        # 3b. run_contract_preflight verifies LAPIS_BENIGN_SSH_KEY when required
        pf_missing = orchestrator.run_contract_preflight(
            self.protocol, [], hardware_profile="virtio_single_queue",
            benign_ssh_key=self.root / "no_such_key", require_benign_ssh_key=True,
        )
        self.assertFalse(pf_missing["ok"])
        self.assertFalse(pf_missing["checks"]["benign_ssh_key"]["exists"])
        self.assertTrue(any("LAPIS_BENIGN_SSH_KEY" in e for e in pf_missing["errors"]))

        good_key = self.root / "id_ed25519"
        good_key.write_text("dummy-key\n")
        pf_ok = orchestrator.run_contract_preflight(
            self.protocol, [], hardware_profile="virtio_single_queue",
            benign_ssh_key=good_key, require_benign_ssh_key=True,
        )
        self.assertTrue(pf_ok["ok"])
        self.assertTrue(pf_ok["checks"]["benign_ssh_key"]["exists"])
        self.assertEqual(pf_ok["checks"]["benign_ssh_key"]["location"], "local")

        # 3c. run_contract_preflight checks remote node1_ssh when key is not local on Node 2
        pf_remote_ok = orchestrator.run_contract_preflight(
            self.protocol, [], hardware_profile="virtio_single_queue",
            benign_ssh_key=self.root / "remote_only_key", require_benign_ssh_key=True,
            check_remote_benign_key=True, runner=ok_runner,
        )
        self.assertTrue(pf_remote_ok["ok"])
        self.assertTrue(pf_remote_ok["checks"]["benign_ssh_key"]["exists"])
        self.assertTrue(pf_remote_ok["checks"]["benign_ssh_key"]["location"].startswith("remote:"))

        pf_remote_miss = orchestrator.run_contract_preflight(
            self.protocol, [], hardware_profile="virtio_single_queue",
            benign_ssh_key=self.root / "remote_missing_key", require_benign_ssh_key=True,
            check_remote_benign_key=True, runner=key_runner,
        )
        self.assertFalse(pf_remote_miss["ok"])
        self.assertFalse(pf_remote_miss["checks"]["benign_ssh_key"]["exists"])

        # 3d. legacy LAPIS_REQUIRE_NATIVE fallback, no os.environ pollution, and tuned baseline parity checks
        base_ifaces = (
            "LAPIS_NODE1_IFACE=enp2s0\nLAPIS_NODE2_OUTSIDE_IF=enp2s0\n"
            "LAPIS_NODE2_INSIDE_IF=enp3s0\nLAPIS_NODE3_IFACE=enp2s0\n"
        )
        legacy_cfg = self.root / "legacy_native.env"
        legacy_cfg.write_text(base_ifaces + "LAPIS_REQUIRE_NATIVE=1\n", encoding="utf-8")
        self.assertTrue(live_exec.load_testbed_config(legacy_cfg)["require_native"])
        self.assertNotIn("LAPIS_REQUIRE_NATIVE", os.environ)
        modern_cfg = self.root / "modern_native.env"
        modern_cfg.write_text(base_ifaces + "LAPIS_REQUIRE_NATIVE=1\nLAPIS_REQUIRE_NATIVE_XDP=0\n", encoding="utf-8")
        self.assertFalse(live_exec.load_testbed_config(modern_cfg)["require_native"])
        nft_tuned_txt = baselines.render_nftables_tuned_ruleset("enp2s0", "enp3s0", "198.18.20.10")
        self.assertIn("udp dport 53 add @flood_dns_qry { ip saddr limit rate over 60/second burst 100 packets }", nft_tuned_txt)
        suri_tuned_txt = baselines._render_ids_rules("198.18.20.10", "2001:2:0:20::10", tuned=True)
        self.assertIn("udp any 123 -> [198.18.20.10,2001:2:0:20::10] any", suri_tuned_txt)
        self.assertIn("count 40, seconds 1; sid:9100014", suri_tuned_txt)

        # 4. orchestrator live mode installs both SIGTERM and SIGHUP handlers raising SystemExit
        installed = {}

        def _capture_signal(signum, handler):
            installed[signum] = handler

        with patch("signal.signal", side_effect=_capture_signal), \
             patch.object(orchestrator.manifest, "_default_testbed_lock_dir", return_value=self.root), \
             patch.object(live_exec, "run_live_campaign", return_value=0):
            rc = orchestrator.main([
                "--profile", "smoke", "--scenarios", "S1.1", "--engines", "none",
                "--repeat-indices", "1", "--run", "--live",
                "--out-dir", str(self.root / "orch_sig_test"),
            ])
        self.assertEqual(rc, 0)
        self.assertIn(_sig.SIGTERM, installed)
        self.assertIn(_sig.SIGHUP, installed)
        with self.assertRaises(SystemExit) as hup_exc:
            installed[_sig.SIGHUP](_sig.SIGHUP, None)
        self.assertEqual(hup_exc.exception.code, 128 + int(_sig.SIGHUP))
        with self.assertRaises(SystemExit) as term_exc:
            installed[_sig.SIGTERM](_sig.SIGTERM, None)
        self.assertEqual(term_exc.exception.code, 128 + int(_sig.SIGTERM))

    def test_v6_audit_c1_through_c7_regressions(self):
        """Regression suite for Round-1 conference audit findings C1-C7 and Round-2 pacing/probes."""
        import runner_util as ru

        # C5: wire_max non-zero ceiling (virtio_fabric_ceiling=250000) is exempt from +-5% drift invalidation
        v_wm = m.validity(
            generator_tx_loss_pct=0.0, target_saturated_first=False, preflight_ok=True,
            generator_reports=[{
                "script": "burst_sender.py", "gated": True, "tx_packets": 11_000_000,
                "target_pps": 250000, "achieved_pps": 185000.0, "is_wire_max": True,
                "offered_pps_drift_pct": -26.0, "send_errors": 12000,
            }],
        )
        self.assertEqual(v_wm["status"], "valid")
        # Paced 50k run with -15% drift MUST still fail closed
        v_50k = m.validity(
            generator_tx_loss_pct=0.0, target_saturated_first=False, preflight_ok=True,
            generator_reports=[{
                "script": "burst_sender.py", "gated": True, "tx_packets": 2_550_000,
                "target_pps": 50000, "achieved_pps": 42500.0, "is_wire_max": False,
                "offered_pps_drift_pct": -15.0, "send_errors": 0,
            }],
        )
        self.assertEqual(v_50k["status"], "invalid")
        self.assertIn("generator_underdelivery", v_50k["invalid_reasons"])

        # C2: quiescence CPU busy threshold tightened to <= 10.0%
        self.assertLessEqual(ru.DEFAULT_QUIESCENCE_MAX_CPU_BUSY_PCT, 10.0)

        # C3: nftables-tuned enforce=True suspends lapis_node2_raw on entry and restores it on exit;
        # enforce=False (S1.2 observe) leaves lapis_node2_raw untouched.
        raw_table_txt = (
            'table inet lapis_node2_raw {\n'
            '    chain prerouting {\n'
            '        type filter hook prerouting priority raw; policy accept;\n'
            '        iifname "enp2s0" ip daddr 198.18.20.0/24 notrack\n'
            '    }\n'
            '}\n'
        )
        for enf, expect_suspend in ((True, True), (False, False)):
            calls = []

            class _FakeNftRunner:
                def run(self, cmd, timeout=15):
                    calls.append(list(cmd))
                    if cmd[:6] == ["sudo", "-n", "nft", "list", "table", "inet"] and cmd[-1] == "lapis_node2_raw":
                        return subprocess.CompletedProcess(cmd, 0, stdout=raw_table_txt, stderr="")
                    if cmd[:2] == ["sysctl", "-n"]:
                        return subprocess.CompletedProcess(cmd, 0, stdout="1\n", stderr="")
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with patch.object(baselines, "read_nftables_table_counters", return_value={"drop_packets": 0, "drop_bytes": 0, "by_comment": {}}):
                with baselines.activate_baseline(
                    "nftables-tuned", self.root / f"c3_enf_{enf}", "enp2s0", "enp3s0",
                    _FakeNftRunner(), dry_run=False, enforce=enf,
                ):
                    pass
            deleted_raw = any(c == ["sudo", "-n", "nft", "delete", "table", "inet", "lapis_node2_raw"] for c in calls)
            restored_raw = any("restore_node2_raw.nft" in " ".join(c) for c in calls)
            self.assertEqual(deleted_raw, expect_suspend)
            self.assertEqual(restored_raw, expect_suspend)

        # C4: S1.2 observe/non-dropping parity across tuned & XDP baselines
        nft_obs = baselines.render_nftables_tuned_ruleset("ens18", "ens20", "198.18.20.10", enforce=False)
        self.assertNotIn("counter drop ", nft_obs)
        self.assertNotIn("synproxy", nft_obs)
        ids_obs = baselines._render_ids_rules("198.18.20.10", None, tuned=True, enforce=False)
        self.assertNotIn("\ndrop ", "\n" + ids_obs)
        self.assertIn("alert udp any any ->", ids_obs)
        cfg_dir = self.root / "c4_obs"
        efw_files = baselines.write_baseline_configs("ebpf-firewall", cfg_dir / "efw", "ens18", "ens20", enforce=False)
        self.assertIn("udp_threshold = 2000000000", efw_files["config"].read_text())
        self.assertIn("black_ip_duration = 0", efw_files["config"].read_text())
        xdpfw_files = baselines.write_baseline_configs("xdpfw", cfg_dir / "xdpfw", "ens18", "ens20", enforce=False)
        self.assertIn("action = 1,", xdpfw_files["config"].read_text())

        # C6a: nftables-tuned synproxy_challenge - synproxy_ack yields zero negative conservation residual
        nft_parsed = baselines.parse_nftables_table_counters({
            "nftables": [
                {"rule": {"comment": "synproxy_challenge", "expr": [{"counter": {"packets": 749967, "bytes": 1}}, {"synproxy": {}}]}},
                {"rule": {"comment": "synproxy_ack", "expr": [{"counter": {"packets": 205, "bytes": 1}}, {"synproxy": {}}]}},
                {"rule": {"comment": "drop_udp_agg", "expr": [{"counter": {"packets": 706770, "bytes": 1}}, {"drop": None}]}},
            ]
        })
        self.assertEqual(nft_parsed["synproxy_challenge_packets"], 749967)
        self.assertEqual(nft_parsed["synproxy_ack_packets"], 205)
        n1_b = {"tx_packets": 0, "tx_bytes": 0, "tx_dropped": 0, "qdisc_dropped": 0}
        n1_a = {"tx_packets": 1503664, "tx_bytes": 90000000, "tx_dropped": 0, "qdisc_dropped": 0}
        n2_b = {"outside": {"rx_packets": 0, "rx_bytes": 0, "rx_dropped": 0},
                "inside": {"tx_packets": 0, "tx_bytes": 0}, "nic_stats": {"rx_packets": 0}}
        n2_a = {"outside": {"rx_packets": 1503664, "rx_bytes": 90000000, "rx_dropped": 0},
                "inside": {"tx_packets": 47132, "tx_bytes": 3000000}, "nic_stats": {"rx_packets": 1503664}}
        n3_b = {"nic": {"rx_packets": 0, "rx_bytes": 0}}
        n3_a = {"nic": {"rx_packets": 47132, "rx_bytes": 3000000}}
        pkt_sp, _ = live_exec.build_packet_reconciliation(
            n1_b, n1_a, n2_b, n2_a, n3_b, n3_a, seconds=60.0, is_lapis=False, topology="inline",
            baseline_diag={"engine": "nftables-tuned", "nft": nft_parsed},
        )
        rec_sp = m.packet_reconciliation(**pkt_sp)
        self.assertEqual(rec_sp["dut_tx"], 749762)
        self.assertEqual(rec_sp["dut_difference"], 0)
        self.assertEqual(rec_sp["offered_residual"], 0)

        # C6b: packet_reconciliation rejects severe forwarded + drop + dut_tx > rx double-counting
        with self.assertRaises(ValueError):
            m.packet_reconciliation(
                offered=57635, rx=57635, forwarded=57577, dut_dropped=0, dut_tx=2856,
                nic_delta=0, seconds=10.0, layer_comparable=True,
            )

        # C7: extended profile scopes S6.1 to LAPIS and S6.2 to LAPIS + nftables/nftables-tuned
        ext_s6 = scenarios.build_plan(self.protocol, "extended", groups=("S6",), allow_supervised_engines=True)
        s61_engs = {r["engine"] for r in ext_s6 if r["scenario"] == "S6.1"}
        s62_engs = {r["engine"] for r in ext_s6 if r["scenario"] == "S6.2"}
        self.assertTrue(all(e.startswith("lapis-") for e in s61_engs))
        self.assertEqual(s62_engs - {e for e in s62_engs if e.startswith("lapis-")}, {"nftables", "nftables-tuned"})

    def test_v6_blind_audit_remediations(self):
        """Regression tests for AUD-V6-01..06: SYNPROXY cookie_valid, lapis_node2_raw self-heal, ebpf-firewall observe, LAPIS L2 ARP attribution, R2 lead-offset."""
        # AUD-V6-01: /proc/net/stat/synproxy parser sums hex columns across CPUs
        sp_txt = (
            "entries\t\tsyn_received\tcookie_invalid\tcookie_valid\tcookie_retrans\tconn_reopened\n"
            "00000000\t00000b2a\t0000002d\t00000b25\t00000000\t00000000\n"
            "00000000\t00000010\t00000003\t0000000a\t00000000\t00000000\n"
        )
        sp_parsed = live_exec._parse_proc_synproxy(sp_txt)
        self.assertEqual(sp_parsed["syn_received"], 0xB2A + 0x10)
        self.assertEqual(sp_parsed["cookie_valid"], 0xB25 + 0x0A)
        self.assertEqual(sp_parsed["cookie_invalid"], 0x2D + 0x03)

        # AUD-V6-01/01b: S3.1 mixed SYN (50k) + spoofed pure ACK (50k) + invalid PSH|ACK (10k) + benign (200).
        # In Linux nft_synproxy, invalid-cookie ACKs increment synproxy_ack AND cookie_invalid and are dropped
        # internally (NF_DROP) without hitting drop_synproxy_invalid (which drops other invalid TCP flags).
        nft_s3 = baselines.parse_nftables_table_counters({
            "nftables": [
                {"rule": {"comment": "synproxy_challenge", "expr": [{"counter": {"packets": 50200, "bytes": 1}}, {"synproxy": {}}]}},
                {"rule": {"comment": "synproxy_ack", "expr": [{"counter": {"packets": 50200, "bytes": 1}}, {"synproxy": {}}]}},
                {"rule": {"comment": "drop_synproxy_invalid", "expr": [{"counter": {"packets": 10000, "bytes": 1}}, {"drop": None}]}},
            ]
        })
        n1_b = {"tx_packets": 0, "tx_bytes": 0, "tx_dropped": 0, "qdisc_dropped": 0}
        n1_a = {"tx_packets": 110400, "tx_bytes": 6600000, "tx_dropped": 0, "qdisc_dropped": 0}
        n2_b = {
            "outside": {"rx_packets": 0, "rx_bytes": 0, "rx_dropped": 0},
            "inside": {"tx_packets": 0, "tx_bytes": 0},
            "nic_stats": {"rx_packets": 0},
            "synproxy_stat": {"cookie_valid": 1000, "cookie_invalid": 10},
        }
        n2_a = {
            "outside": {"rx_packets": 110400, "rx_bytes": 6600000, "rx_dropped": 0},
            "inside": {"tx_packets": 400, "tx_bytes": 24000},
            "nic_stats": {"rx_packets": 110400},
            "synproxy_stat": {"cookie_valid": 1200, "cookie_invalid": 50010},
        }
        n3_b = {"nic": {"rx_packets": 0, "rx_bytes": 0}}
        n3_a = {"nic": {"rx_packets": 400, "rx_bytes": 24000}}
        pkt_s3, _ = live_exec.build_packet_reconciliation(
            n1_b, n1_a, n2_b, n2_a, n3_b, n3_a, seconds=60.0, is_lapis=False, topology="inline",
            baseline_diag={"engine": "nftables-tuned", "nft": nft_s3},
        )
        rec_s3 = m.packet_reconciliation(**pkt_s3)
        self.assertEqual(rec_s3["dut_tx"], 50000)
        self.assertEqual(rec_s3["dut_dropped_explicit"], 60000)
        self.assertEqual(rec_s3["dut_difference"], 0)
        self.assertEqual(rec_s3["dut_overload_loss"], 0)
        self.assertEqual(rec_s3["counter_provenance"]["synproxy_cookie_valid"], 200)
        self.assertEqual(rec_s3["counter_provenance"]["synproxy_cookie_invalid"], 50000)

        # AUD-09 & AUD-12: snort2 alert_fast mode 0640 (no world-writable 0666) and Suricata 8 global stats block
        sn2_dir = self.root / "sn2_perm"
        baselines.write_baseline_configs("snort", sn2_dir, "enp2s0", "enp3s0")
        self.assertEqual(os.stat(sn2_dir / "alert_fast.txt").st_mode & 0o777, 0o640)
        suri_yaml = baselines.render_suricata_yaml(self.root / "r.rules", self.root, "enp2s0", "enp3s0")
        self.assertIn("stats:\n  enabled: yes\n  interval: 5\n", suri_yaml)

        # AUD-CONF-01: nftables-tuned places drop_frag* in pre_defrag at priority -450 (before nf_defrag -400)
        nft_tuned_rules = baselines.render_nftables_tuned_ruleset("enp2s0", "enp3s0", "198.18.20.10", protected_ip6="2001:2:0:20::10")
        pre_defrag_sec = nft_tuned_rules.split("chain pre_defrag {")[1].split("chain prerouting {")[0]
        self.assertIn("priority -450", pre_defrag_sec)
        self.assertIn('comment "drop_frag"', pre_defrag_sec)
        self.assertIn('comment "drop_frag_v6"', pre_defrag_sec)
        nft_tuned_obs = baselines.render_nftables_tuned_ruleset("enp2s0", "enp3s0", "198.18.20.10", enforce=False)
        self.assertNotIn("counter drop ", nft_tuned_obs)

        # AUD-V6-02: ensure_node2_raw_notrack reinstalls missing table and is no-op when present
        raw_calls = []
        raw_present = [False]

        class _FakeRawRunner:
            def run(self, cmd, timeout=10, **_kw):
                raw_calls.append(cmd)
                if cmd[:6] == ["sudo", "-n", "nft", "list", "table", "inet"] and cmd[-1] == "lapis_node2_raw":
                    return subprocess.CompletedProcess(cmd, 0 if raw_present[0] else 1,
                                                       stdout="table inet lapis_node2_raw {}\n" if raw_present[0] else "",
                                                       stderr="")
                if cmd[:3] == ["sudo", "-n", "nft"] and cmd[3] == "-f":
                    txt = Path(cmd[4]).read_text(encoding="utf-8")
                    assert "table inet lapis_node2_raw" in txt and 'iifname "enp2s0"' in txt and 'iifname "enp3s0"' in txt
                    raw_present[0] = True
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        self.assertTrue(baselines.ensure_node2_raw_notrack(_FakeRawRunner(), "enp2s0", "enp3s0", topology="inline"))
        self.assertFalse(baselines.ensure_node2_raw_notrack(_FakeRawRunner(), "enp2s0", "enp3s0", topology="inline"))
        self.assertIn("chain output", baselines.render_node2_raw_notrack_ruleset("enp2s0", topology="host"))

        # AUD-V6-03/04: ebpf-firewall observe mode relaxes ack/rst/gre thresholds alongside syn/udp/icmp
        efw_obs = baselines.write_baseline_configs("ebpf-firewall", self.root / "efw_obs_v6", "enp2s0", "enp3s0", enforce=False)
        efw_txt = efw_obs["config"].read_text(encoding="utf-8")
        for key in (
            "black_ip_duration = 0",
            "ack_threshold = 2000000000",
            "ack_fixed_threshold = 2000000000",
            "rst_threshold = 2000000000",
            "gre_threshold = 2000000000",
        ):
            self.assertIn(key, efw_txt)

        # AUD-V6-04/06: LAPIS S3.1 ARP explicit drop attribution yields dut_overload_loss_excl_l2 == 0
        rec_lapis_arp = m.packet_reconciliation(
            offered=402855, rx=402855, forwarded=114244, dut_dropped=279262, dut_tx=9005,
            nic_delta=0, seconds=60.0, layer_comparable=True,
            l2_local_offered=33185, l2_dropped_explicit=32841,
        )
        self.assertEqual(rec_lapis_arp["l2_local_terminated"], 344)
        self.assertEqual(rec_lapis_arp["dut_overload_loss_excl_l2"], 0)

        # AUD-V6-05: R2 scheduled probes use non-zero lead offset and alternate family slot per tick
        scheduled = []
        clock = [100.0]

        def _mono():
            return clock[0]

        def _sleep(dt):
            clock[0] += max(0.0, float(dt))

        def _fake_measure(service, family, seed, command, *, scheduled_at=None, **_kw):
            scheduled.append((family, service, round(scheduled_at - 100.0, 4)))
            return {"service": service, "family": family, "attempted": 1, "completed": 1,
                    "ok_latency_ms": 1.5, "latency_ms": 1.5, "censored_latency_ms": None, "deadline_ms": 5000.0}

        with patch.object(traffic, "_measure_probe", side_effect=_fake_measure):
            traffic.run_probe_loop(
                ("ipv4", "ipv6"), 2.0, 2026, "lab", Path("key"),
                interval_s=1.0, monotonic=_mono, sleep=_sleep,
            )
        http_slots = [(fam, t) for fam, svc, t in scheduled if svc == "http"]
        self.assertEqual(len(http_slots), 4)
        # Tick 0: ipv4 at 0.015, ipv6 at 0.515; Tick 1: ipv6 at 1.015, ipv4 at 1.515
        self.assertIn(("ipv4", 0.015), http_slots)
        self.assertIn(("ipv6", 0.515), http_slots)
        self.assertIn(("ipv6", 1.015), http_slots)
        self.assertIn(("ipv4", 1.515), http_slots)

    def test_batch4_harness_and_generator_regression_guards(self):
        # 1. traffic._measure_probe must compare total elapsed against full budget_ms, not remaining deadline_s
        ticks = iter([103.0, 103.005])
        with patch.object(traffic, "_dns_probe_inproc", return_value=True):
            res = traffic._measure_probe(
                "dns", "ipv4", 123, None,
                src_ip="100.64.24.10", dst_ip="198.18.20.10",
                deadline_s=2.0, budget_ms=5000.0, scheduled_at=100.0,
                monotonic=lambda: next(ticks), use_inproc=True,
            )
        self.assertEqual(res["completed"], 1)
        self.assertEqual(res["deadline_ms"], 5000.0)
        self.assertAlmostEqual(res["latency_ms"], 3005.0, places=1)
        self.assertFalse(res.get("timed_out", False))

        # 2. _source_ip_ground_truth matches provisioned IPv6 CGNAT pool 2001:2:0:64::a..::29 (10..41)
        self.assertEqual(live_exec._source_ip_ground_truth("2001:2:0:64::a"), 0)
        self.assertEqual(live_exec._source_ip_ground_truth("2001:2:0:64::29"), 0)
        self.assertEqual(live_exec._source_ip_ground_truth("2001:2:0:64::9"), 1)
        self.assertEqual(live_exec._source_ip_ground_truth("2001:2:0:64::2a"), 1)

        # 3. _cleanup_orphan_lapis_run uses bracketed pattern so sudo wrapper cannot match itself
        seen_cmds = []

        class _FakeCleanupRunner:
            def run(self, argv, timeout=10):
                seen_cmds.append(argv)
                return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")

            def sleep(self, _s):
                pass

        live_exec._cleanup_orphan_lapis_run(_FakeCleanupRunner(), {"ctl_socket": "/run/lapis/lapisd.sock"})
        self.assertEqual(len(seen_cmds), 1)
        self.assertIn("[l]apis_run", seen_cmds[0][-1])

        # 4. S4: runner_util.recover_between_passes matches both lapis_txgen and lapis-txgen + IPv6 bot aliases
        recover_cmds = []

        class _FakeRecoverRunner:
            def run(self, argv, timeout=10):
                return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")

            def ssh(self, host, argv, timeout=30):
                recover_cmds.append(argv)
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            def sleep(self, _s):
                pass

        from experiments.testbed.common import runner_util
        runner_util.recover_between_passes(
            {"node1": "node1", "node1_if": "ens18", "cooldown_s": 0.0, "reset_services": False},
            _FakeRecoverRunner(),
            cooldown_s=0.0,
        )
        joined = " ".join(" ".join(c) for c in recover_cmds)
        self.assertIn("[l]apis[_-]txgen", joined)
        self.assertIn("2001:2:0:64::", joined)

        # 5. S4: _abort_remote_probe_loop terminates active proc and kills remote node1 probe without raising
        abort_ssh = []

        class _FakeProc:
            pid = 99999

            def __init__(self):
                self.terminated = False

            def poll(self):
                return 0 if self.terminated else None

            def terminate(self):
                self.terminated = True

            def wait(self, timeout=10):
                return 0

        class _FakeAbortRunner:
            def run(self, argv, timeout=10):
                return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")

            def ssh(self, host, argv, timeout=10):
                abort_ssh.append((host, argv))
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        fp = _FakeProc()
        ph = live_exec._RemoteProbeHandle(
            proc=fp, remote_out="/tmp/lapis_probe_test_1.json",
            local_out=self.root / "probe.json", stdout_path=self.root / "probe.log", duration_s=60.0,
        )
        live_exec._abort_remote_probe_loop(_FakeAbortRunner(), {"node1_ssh": "node1"}, ph)
        self.assertTrue(fp.terminated)
        self.assertEqual(len(abort_ssh), 1)
        self.assertIn("pkill", abort_ssh[0][1])

        # 6. verify_arrivals extracts IPv6 SYN sport cleanly (and binds ethertype without NameError)
        import socket as _sock
        import struct
        from experiments.testbed.node2 import verify_arrivals as va
        src_v6 = "2001:2:0:64::1"
        dst_v6 = "2001:2:0:20::10"
        ipv6_hdr = struct.pack("!IHBB16s16s", 0x60000000, 20, 6, 64,
                               _sock.inet_pton(_sock.AF_INET6, src_v6),
                               _sock.inet_pton(_sock.AF_INET6, dst_v6))
        tcp_syn = struct.pack("!HHIIBBHHH", 54321, 80, 1, 0, 0x50, 0x02, 65535, 0, 0)
        eth_v6 = b"\x00" * 12 + struct.pack("!H", 0x86DD) + ipv6_hdr + tcp_syn
        with patch.dict(os.environ, {"LAPIS_VIP_V6": dst_v6}):
            parsed = va.fields(eth_v6, "syn", allow_frag=False)
            self.assertEqual(parsed, (src_v6, 80, 0x02))
            sched = [{
                "second": 0, "ip": src_v6, "port": 80, "flags": 0x02,
                "size": len(eth_v6), "packets": 1, "sport": 54321,
                "offset_us": 0, "span_us": 1_000_000,
            }]
            va_res = va.verify([(1_000_000_000, len(eth_v6), eth_v6)], "syn", sched, 1_000_000_000, 0)
        self.assertEqual(va_res["status"], "PASS")
        self.assertEqual(va_res["in_time"], 1)
        self.assertEqual(va_res["off_schedule"], 0)

    def test_virtio_multi_queue_profile_nfq_4_and_txgen_4_threads(self):
        hw_profiles = self.protocol["hardware_profiles"]
        self.assertIn("virtio_single_queue", hw_profiles)
        self.assertIn("virtio_multi_queue", hw_profiles)
        vmq = hw_profiles["virtio_multi_queue"]
        self.assertEqual(vmq["nic"], "virtio_net")
        self.assertEqual(vmq["vcpus"], [4, 4, 4])
        self.assertEqual(vmq["combined_queues"], 4)
        self.assertEqual(vmq["xdp_tx_spare_queues"], 4)
        self.assertEqual(vmq["nfq_queues"], 4)
        self.assertEqual(vmq["tx_threads"], 4)
        self.assertTrue(vmq["require_native_xdp"])
        self.assertGreaterEqual(vmq["attack_pps"], 10000)

        # baselines.resolve_nfq_queue_count + 4-queue NFQ rendering for Suricata & Snort3
        self.assertEqual(baselines.resolve_nfq_queue_count("enp2s0", 4), 4)
        with self.assertRaises(ValueError):
            baselines.resolve_nfq_queue_count("enp2s0", 0)
        nfq_rules = baselines.render_nfq_queue_ruleset(
            "enp2s0", queue_num=0, hook="forward", protected_ip="198.18.20.10",
            queue_count=4, protected_ip6="2001:2:0:20::10", inside_if="enp3s0",
        )
        self.assertIn("counter queue to symhash mod 4 comment", nfq_rules)
        snort_lua = baselines.render_snort3_lua(
            Path("/tmp/r.rules"), Path("/tmp"), "enp2s0", "enp3s0",
            ips_mode="nfq", queue_num=0, queue_count=4,
        )
        self.assertIn("'0', '1', '2', '3'", snort_lua)

        # live_exec.activate_engine passes queue_count=4 for Suricata/Snort3 under virtio_multi_queue
        cfg_mq = {**self.cfg, "hardware_profile": "virtio_multi_queue"}
        cfg_sq = {**self.cfg, "hardware_profile": "virtio_single_queue"}
        self.assertEqual(live_exec._hw_tx_threads(self.protocol, cfg_mq), 4)
        self.assertEqual(live_exec._hw_tx_threads(self.protocol, cfg_sq), 0)

        seen_qcounts = {}

        from contextlib import contextmanager

        @contextmanager
        def _fake_activate(engine, *args, **kwargs):
            seen_qcounts[engine] = kwargs.get("queue_count")
            yield {}

        runner = live_exec.DryRunner()
        for eng in ("suricata", "suricata-tuned", "snort3", "snort3-tuned"):
            run = {
                "scenario": "S2.3", "variant": "default", "engine": eng,
                "topology": "inline", "family_status": {"ipv4": "supported", "ipv6": "supported"},
            }
            with patch.object(baselines, "activate_baseline", side_effect=_fake_activate):
                with live_exec.activate_engine(self.protocol, run, work_dir=self.root / eng,
                                               cfg=cfg_mq, runner=runner):
                    pass
        self.assertEqual(seen_qcounts, {
            "suricata": 4, "suricata-tuned": 4, "snort3": 4, "snort3-tuned": 4,
        })

        # traffic._run_lapis_txgen forwards --threads 4
        captured_cmds = []

        def _fake_run(cmd, **kwargs):
            captured_cmds.append(cmd)
            return subprocess.CompletedProcess(
                cmd, 0, stdout=json.dumps({"tx_packets": 40000, "threads": 4}), stderr="",
            )

        with patch.object(traffic.subprocess, "run", side_effect=_fake_run):
            out = traffic._run_lapis_txgen(
                Path("/usr/local/bin/lapis-txgen"),
                iface="enp2s0", dst_mac="bc:24:11:62:80:25", dst_ip="198.18.20.10",
                profile="udp", pps=100000, duration_s=2.0, backend="auto", seed=42,
                threads=4,
            )
        self.assertEqual(out["threads"], 4)
        self.assertIn("--threads", captured_cmds[0])
        self.assertEqual(captured_cmds[0][captured_cmds[0].index("--threads") + 1], "4")

        # orchestrator.run_contract_preflight accepts virtio_multi_queue and reports queue metadata
        pf = orchestrator.run_contract_preflight(
            self.protocol, [], hardware_profile="virtio_multi_queue",
            config_path=manifest.ROOT / "experiments/testbed/config.env.example",
        )
        self.assertTrue(pf["ok"], pf["errors"])
        self.assertEqual(pf["checks"]["hardware_profile"]["combined_queues"], 4)
        self.assertEqual(pf["checks"]["hardware_profile"]["xdp_tx_spare_queues"], 4)
        self.assertEqual(pf["checks"]["hardware_profile"]["nfq_queues"], 4)
        self.assertEqual(pf["checks"]["hardware_profile"]["tx_threads"], 4)
        self.assertTrue(pf["checks"]["txgen"]["recommended_for_profile"])

    def test_aud_mq_04_05_qdisc_mq_parse_gso_loss_and_cgnat_cleanup(self):
        # AUD-MQ-04a: _parse_tc_qdisc_drops must NOT double-count root mq + child fq stanzas
        mq_out = (
            "qdisc mq 1: root \n"
            " Sent 1000 bytes 100 pkt (dropped 12, overlimits 0 requeues 5)\n"
            "qdisc fq 8001: parent 1:1 limit 10000p flow_limit 2048p\n"
            " Sent 500 bytes 50 pkt (dropped 7, overlimits 0 requeues 2)\n"
            "qdisc fq 8002: parent 1:2 limit 10000p flow_limit 2048p\n"
            " Sent 500 bytes 50 pkt (dropped 5, overlimits 0 requeues 3)\n"
        )
        self.assertEqual(live_exec._parse_tc_qdisc_drops(mq_out), 12)
        single_out = "qdisc fq 8001: root limit 10000p flow_limit 2048p\n Sent 500 bytes 50 pkt (dropped 9, overlimits 0 requeues 0)\n"
        self.assertEqual(live_exec._parse_tc_qdisc_drops(single_out), 9)

        # AUD-MQ-04b: GSO closed-loop S4.4 uses wire_rx denominator; open-loop stays strict
        open_pct = m.generator_loss_pct(tx_dropped=0, qdisc_dropped=349, tx_attempted=204465)
        self.assertGreater(open_pct, 0.1)
        gso_pct = m.generator_loss_pct(
            tx_dropped=0, qdisc_dropped=349, tx_attempted=204465,
            wire_rx=8922278, layer_comparable=False,
        )
        self.assertLess(gso_pct, 0.01)

        # AUD-MQ-05: CGNAT prefix in conntrack cleanup and ControlPersist >= 600
        from experiments.testbed.common import runner_util
        cmds = runner_util._conntrack_cleanup({})
        joined = [" ".join(c) for c in cmds]
        self.assertTrue(any("100.64.24.0/24" in c for c in joined))
        self.assertIn("ControlPersist=600", runner_util.Runner.SSH_OPTS)

    def test_wire_audit_regressions_wire01_to_wire14(self):
        import struct
        from experiments.testbed.node1 import burst_sender, paced_gen
        from experiments.testbed.node2 import verify_arrivals as va

        smac, dmac = "02:24:11:00:00:01", "bc:24:11:62:80:25"
        # WIRE-03 & WIRE-04 & WIRE-12: burst_sender IPv6 support, --dport 9999 on SYN, UDP 9000..9002 rotation
        v6_syn_pool = burst_sender._build_pool("syn", smac, dmac, pool_size=8, ip_mode="disjoint", seed=1, dst_ip="2001:2:0:20::10", dport=9999)
        self.assertEqual(len(v6_syn_pool), 8)
        for frm in v6_syn_pool:
            self.assertEqual(struct.unpack_from("!H", frm, 12)[0], 0x86DD)
            self.assertEqual(frm[20], 6)
            self.assertEqual(struct.unpack_from("!H", frm, 56)[0], 9999)
        v4_udp_pool = burst_sender._build_pool("udp", smac, dmac, pool_size=9, ip_mode="disjoint", seed=2, dst_ip="198.18.20.10")
        self.assertEqual({struct.unpack_from("!H", f, 36)[0] for f in v4_udp_pool}, {9000, 9001, 9002})
        v4_mix_pool = burst_sender._build_pool("mix", smac, dmac, pool_size=8, ip_mode="disjoint", seed=3, dst_ip="198.18.20.10", dport=9999)
        tcp_dps = {struct.unpack_from("!H", f, 36)[0] for f in v4_mix_pool if f[23] == 6}
        udp_dps = {struct.unpack_from("!H", f, 36)[0] for f in v4_mix_pool if f[23] == 17}
        self.assertEqual(tcp_dps, {8080})
        self.assertEqual(udp_dps, {9999})

        # WIRE-05, WIRE-10 & COMP-AUD-07: S4.1 valid frag <=1452B spread across 32 benign IPs (64 frames),
        # S4.2 torture true overlap, S4.3 seed-unique IDs
        v4_valid = traffic.build_fragment_frames("valid", "ipv4", smac, dmac, seed=11)
        self.assertEqual(len(v4_valid), 64)
        self.assertEqual(struct.unpack_from("!H", v4_valid[0], 38)[0], 1408)
        v6_valid = traffic.build_fragment_frames("valid", "ipv6", smac, dmac, seed=11)
        self.assertEqual(len(v6_valid), 64)
        self.assertEqual(struct.unpack_from("!H", v6_valid[0], 66)[0], 1408)
        v4_tort = traffic.build_fragment_frames("torture", "ipv4", smac, dmac, seed=12)
        self.assertEqual(struct.unpack_from("!H", v4_tort[0], 16)[0], 36)  # 16B TCP payload -> overlaps frag#2 off=1 (byte 8)
        f_a = traffic.build_fragment_frames("flood", "ipv4", smac, dmac, seed=1)
        f_b = traffic.build_fragment_frames("flood", "ipv4", smac, dmac, seed=2)
        self.assertNotEqual(struct.unpack_from("!H", f_a[0], 18)[0], struct.unpack_from("!H", f_b[0], 18)[0])

        # WIRE-06: FRAME_SWEEP_V6_POOL strictly outside benign 2001:2:0:10::/64
        self.assertTrue(all(not ip.startswith("2001:2:0:10:") for ip in traffic.FRAME_SWEEP_V6_POOL))
        self.assertTrue(all(ip.startswith("2001:2:0:a00") for ip in traffic.FRAME_SWEEP_V6_POOL))

        # WIRE-10: valid NTP Mode-7 MON_GETLIST_1 header & DNS >512B with EDNS0 OPT RR
        ntp_f = traffic.build_ntp_amp_frame(smac, dmac, 1)
        nitems, itemsize = struct.unpack_from("!HH", ntp_f, 46)
        self.assertEqual((nitems, itemsize), (6, 72))
        self.assertEqual(len(ntp_f) - 42, 8 + nitems * itemsize)
        dns_f = traffic.build_dns_amp_frame(smac, dmac, 1)
        self.assertGreater(len(dns_f) - 42, 512)
        arcount = struct.unpack_from("!H", dns_f, 42 + 10)[0]
        self.assertEqual(arcount, 1)

        # WIRE-09: paced_gen CGNAT_UDP_BOT_IPS disjoint from benign CGNAT .10..25
        self.assertFalse(set(paced_gen.CGNAT_UDP_BOT_IPS) & {f"100.64.24.{i}" for i in range(10, 26)})

        # WIRE-12: verify_arrivals fails when off_schedule > 0 and uses ICMPv6 type 128
        res_va = va.verify(
            [], "icmp6",
            [{"second": 0, "ip": "2001:2:0:a000::1", "unreachable": False, "size": 78, "packets": 1, "offset_us": 0, "span_us": 1000}],
            0, 0,
        )
        self.assertEqual(res_va["mismatches"][0]["port_opcode_or_type"], 128)

    def test_s13_virtio_host_tap_saturation_attribution_and_fail_closed(self):
        """S1.3 virtio_net host-TAP RX-ring saturation stays valid with explicit attribution; non-saturation/bare-metal fail closed."""
        protocol = manifest.load_protocol()
        cfg = live_exec.load_testbed_config()
        ethtool_ok = {port: "tso: off\ngso: off\ngro: off\n" for port in orchestrator.expected_ports(cfg, "inline")}
        head = "a" * 40

        def _make_run(scenario="S1.3", variant="wire_max", engine="nftables-tuned"):
            return {
                "run_id": f"{scenario}-test",
                "profile": "core",
                "scenario": scenario,
                "group": scenario.split(".")[0],
                "variant": variant,
                "engine": engine,
                "track": "comparator",
                "topology": "inline",
                "family_status": {"ipv4": "supported"},
                "family": "ipv4",
                "status": "ready",
                "repeat": 1,
                "seed": 42,
                "schedule": {"baseline_s": 5, "sustain_s": 300, "recovery_s": 5, "overhead_s": 5},
                "allow_supervised_engines": True,
            }

        def _make_archived(run, *, hardware_profile="virtio_multi_queue", offered=150_000_000, rx=75_000_000,
                           forwarded=200_000, dut_dropped=37_400_000, dut_tx=37_400_000,
                           dut_overload_loss=0, dut_max_core_pct=99.0, bsr_pct=42.0, seconds=300.0):
            meas = {
                "packet": {
                    "offered": offered, "rx": rx, "forwarded": forwarded,
                    "dut_dropped": dut_dropped, "dut_tx": dut_tx, "target_rx": forwarded,
                    "dut_overload_loss": dut_overload_loss,
                    "nic_delta": max(0, offered - rx),
                    "nic_drop_attributed": 0,
                    "seconds": seconds,
                    "layer_comparable": True,
                },
                "security": {
                    "pure_benign": [int(bsr_pct * 10), 1000], "cgnat_benign": [0, 0],
                    "attack": [dut_dropped, offered], "collateral": [0, 0],
                    "attack_attribution": "pooled_diagnostic", "challenged_tx": dut_tx,
                },
            }
            if run["scenario"] == "S1.3":
                meas["breaking_point"] = {"samples": [{"pps": int(offered / seconds), "bsr_pct": bsr_pct, "control_stable": True}]}
            elif run["scenario"] == "S2.3":
                meas["security_timing"] = {
                    "samples": [
                        {"time_s": 0.0, "bsr_pct": 100.0, "adr_pct": 0.0},
                        {"time_s": 2.0, "bsr_pct": 99.0, "adr_pct": 95.0},
                        {"time_s": 12.0, "bsr_pct": 100.0, "adr_pct": 0.0},
                    ],
                    "attack_onset_s": 1.0,
                    "attack_stop_s": 10.0,
                }
            return {
                "run_id": run["run_id"], "seed": run["seed"], "engine": run["engine"],
                "git_head": head, "hardware_profile": hardware_profile,
                "preflight": {"ok": True}, "ethtool_k": ethtool_ok,
                "calibration": {
                    "target_saturated_first": False, "unexpected_crash": False,
                    "cpu_observable": True, "dut_max_core_pct": dut_max_core_pct,
                    "generator": {"tx_dropped": 0, "qdisc_dropped": 0, "tx_attempted": offered, "layer_comparable": True},
                },
                "measurements": meas,
            }

        # 1. nftables-tuned S1.3 wire_max (99% DUT CPU, 42% BSR, 50% host-TAP drop) -> VALID + attributed
        r_nft = _make_run("S1.3", "wire_max", "nftables-tuned")
        res_nft = orchestrator.analyze_run(protocol, r_nft, _make_archived(r_nft), cfg=cfg)
        self.assertEqual(res_nft["status"], "valid")
        self.assertEqual(res_nft["invalid_reasons"], [])
        pkt_nft = res_nft["metrics"]["packet"]
        self.assertEqual(pkt_nft["pre_dut_unattributed"], 75_000_000)
        self.assertEqual(pkt_nft["pre_dut_loss_attribution"], "virtio_host_tap_saturation")
        self.assertEqual(pkt_nft["dut_overload_loss_excl_l2"], 0)
        self.assertEqual(pkt_nft["effective_overload_loss_excl_l2"], 75_000_000)
        self.assertIn("dut_cpu_saturated", pkt_nft["pre_dut_loss_saturation_evidence"]["signals"])

        # 2. none S1.3 wire_max (34.7% DUT CPU, in-DUT overload 850k, 97.3% BSR, 6.6% host-TAP drop) -> VALID + attributed
        r_none = _make_run("S1.3", "wire_max", "none")
        res_none = orchestrator.analyze_run(
            protocol, r_none,
            _make_archived(r_none, offered=140_000_000, rx=130_000_000, forwarded=129_150_000,
                           dut_dropped=0, dut_tx=0, dut_overload_loss=850_000,
                           dut_max_core_pct=34.7, bsr_pct=97.3),
            cfg=cfg,
        )
        self.assertEqual(res_none["status"], "valid")
        self.assertEqual(res_none["metrics"]["packet"]["pre_dut_loss_attribution"], "virtio_host_tap_saturation")
        self.assertEqual(res_none["metrics"]["packet"]["effective_overload_loss_excl_l2"], 10_850_000)

        # 3. Fail-closed: broken wire / wrong MAC (only 500 pps probes reach node2) -> INVALID
        r_broken = _make_run("S1.3", "wire_max", "nftables-tuned")
        res_broken = orchestrator.analyze_run(
            protocol, r_broken,
            _make_archived(r_broken, offered=150_000_000, rx=150_000, forwarded=150_000,
                           dut_dropped=0, dut_tx=0, dut_max_core_pct=2.0, bsr_pct=50.0),
            cfg=cfg,
        )
        self.assertEqual(res_broken["status"], "invalid")
        self.assertEqual(res_broken["invalid_reasons"], ["pre_dut_unattributed_loss"])

        # 4. Fail-closed: idle DUT with 100% BSR and zero in-DUT overload (unexplained link glitch) -> INVALID
        r_idle = _make_run("S1.3", "wire_max", "lapis-two-tier-rule")
        res_idle = orchestrator.analyze_run(
            protocol, r_idle,
            _make_archived(r_idle, offered=150_000_000, rx=120_000_000, forwarded=100_000,
                           dut_dropped=119_900_000, dut_tx=0, dut_max_core_pct=8.0, bsr_pct=99.8),
            cfg=cfg,
        )
        self.assertEqual(res_idle["status"], "invalid")
        self.assertEqual(res_idle["invalid_reasons"], ["pre_dut_unattributed_loss"])

        # 5. Fail-closed: bare-metal profile (NIC has hardware rx_missed_errors) -> INVALID
        r_bm = _make_run("S1.3", "wire_max", "nftables-tuned")
        res_bm = orchestrator.analyze_run(
            protocol, r_bm,
            _make_archived(r_bm, hardware_profile="bare_metal_multi_queue"),
            cfg=cfg,
        )
        self.assertEqual(res_bm["status"], "invalid")
        self.assertEqual(res_bm["invalid_reasons"], ["pre_dut_unattributed_loss"])

        # 6. Fail-closed: non-S1.3 scenario (e.g. S2.3) -> INVALID even on virtio_net
        r_s23 = _make_run("S2.3", "default", "nftables-tuned")
        res_s23 = orchestrator.analyze_run(protocol, r_s23, _make_archived(r_s23), cfg=cfg)
        self.assertEqual(res_s23["status"], "invalid")
        self.assertEqual(res_s23["invalid_reasons"], ["pre_dut_unattributed_loss"])

        # 7. Fail-closed: non-finite, negative, or bool pre_dut_unattributed_pct
        v_nan = m.validity(generator_tx_loss_pct=0, target_saturated_first=False, preflight_ok=True,
                           pre_dut_unattributed_pct=float("nan"), pre_dut_loss_attributed=True)
        self.assertEqual(v_nan["invalid_reasons"], ["pre_dut_unattributed_loss"])
        v_neg = m.validity(generator_tx_loss_pct=0, target_saturated_first=False, preflight_ok=True,
                           pre_dut_unattributed_pct=-1.0, pre_dut_loss_attributed=True)
        self.assertEqual(v_neg["invalid_reasons"], ["pre_dut_unattributed_loss"])
        v_bool = m.validity(generator_tx_loss_pct=0, target_saturated_first=False, preflight_ok=True,
                            pre_dut_unattributed_pct=True, pre_dut_loss_attributed=True)
        self.assertEqual(v_bool["invalid_reasons"], ["pre_dut_unattributed_loss"])
        v_attr = m.validity(generator_tx_loss_pct=0, target_saturated_first=False, preflight_ok=True,
                            pre_dut_unattributed_pct=50.0, pre_dut_loss_attributed=True)
        self.assertEqual(v_attr["status"], "valid")

        # 8. Adversarial bypass regressions:
        # (a) 98% broken-wire (rx_pps=10k, cpu=2%, bsr=50%) -> FAIL CLOSED
        r_wire = _make_run("S1.3", "wire_max", "nftables-tuned")
        res_wire = orchestrator.analyze_run(
            protocol, r_wire,
            _make_archived(r_wire, offered=150_000_000, rx=3_000_000, forwarded=1_000_000,
                           dut_dropped=2_000_000, dut_tx=0, dut_max_core_pct=2.0, bsr_pct=50.0),
            cfg=cfg,
        )
        self.assertEqual(res_wire["status"], "invalid")
        self.assertEqual(res_wire["invalid_reasons"], ["pre_dut_unattributed_loss"])

        # (b) 1-pkt skew (ovl=1, idle CPU, 100% BSR, 50% unattr) -> FAIL CLOSED
        r_skew = _make_run("S1.3", "wire_max", "lapis-two-tier-loda")
        res_skew = orchestrator.analyze_run(
            protocol, r_skew,
            _make_archived(r_skew, offered=150_000_000, rx=75_000_000, forwarded=100_000,
                           dut_dropped=74_899_999, dut_tx=0, dut_overload_loss=1,
                           dut_max_core_pct=4.0, bsr_pct=100.0),
            cfg=cfg,
        )
        self.assertEqual(res_skew["status"], "invalid")
        self.assertEqual(res_skew["invalid_reasons"], ["pre_dut_unattributed_loss"])

        # (c) Low-rate S1.3 step variant (25000) -> FAIL CLOSED
        r_low = _make_run("S1.3", "25000", "nftables-tuned")
        res_low = orchestrator.analyze_run(protocol, r_low, _make_archived(r_low), cfg=cfg)
        self.assertEqual(res_low["status"], "invalid")
        self.assertEqual(res_low["invalid_reasons"], ["pre_dut_unattributed_loss"])

        # (d) Mislabeled non-virtio driver in nic_configuration -> FAIL CLOSED
        r_drv = _make_run("S1.3", "wire_max", "nftables-tuned")
        arch_drv = _make_archived(r_drv)
        arch_drv["nic_configuration"] = {"node2:enp2s0": {"driver": "driver: ixgbe\nversion: 5.1\n"}}
        res_drv = orchestrator.analyze_run(protocol, r_drv, arch_drv, cfg=cfg)
        self.assertEqual(res_drv["status"], "invalid")
        self.assertEqual(res_drv["invalid_reasons"], ["pre_dut_unattributed_loss"])

        # (e) msr_confirmation: healthy low step -> collapsed high step + non-idle CPU (>=50%) -> VALID;
        #     idle-DUT ML FP BSR drop (cpu=4%) -> FAIL CLOSED
        r_msr = _make_run("S1.3", "msr_confirmation", "nftables-tuned")
        arch_msr = _make_archived(r_msr, offered=62_000_000, rx=48_000_000, forwarded=200_000,
                                  dut_dropped=23_900_000, dut_tx=23_900_000, dut_max_core_pct=59.8)
        arch_msr["measurements"]["breaking_point"]["samples"] = [
            {"pps": 50_000, "bsr_pct": 100.0, "control_stable": True},
            {"pps": 200_000, "bsr_pct": 100.0, "control_stable": True},
            {"pps": 400_000, "bsr_pct": 65.7, "control_stable": True},
        ]
        res_msr = orchestrator.analyze_run(protocol, r_msr, arch_msr, cfg=cfg)
        self.assertEqual(res_msr["status"], "valid")
        self.assertIn("rate_monotonic_bsr_collapse",
                      res_msr["metrics"]["packet"]["pre_dut_loss_saturation_evidence"]["signals"])
        arch_msr_idle = _make_archived(r_msr, offered=62_000_000, rx=48_000_000, forwarded=200_000,
                                       dut_dropped=47_800_000, dut_tx=0, dut_max_core_pct=3.9)
        arch_msr_idle["measurements"]["breaking_point"]["samples"] = arch_msr["measurements"]["breaking_point"]["samples"]
        res_msr_idle = orchestrator.analyze_run(protocol, r_msr, arch_msr_idle, cfg=cfg)
        self.assertEqual(res_msr_idle["status"], "invalid")
        self.assertEqual(res_msr_idle["invalid_reasons"], ["pre_dut_unattributed_loss"])

        # (f) Continuity: effective_overload_loss_excl_l2 includes pre_dut_unattributed even <=5% (no 5% cliff)
        #     and S1.3 PRIMARY_CONFIRMATORY_METRIC uses packet.effective_overload_loss_excl_l2
        self.assertEqual(orchestrator.PRIMARY_CONFIRMATORY_METRIC["S1.3"], "packet.effective_overload_loss_excl_l2")
        r_sub5 = _make_run("S1.3", "msr_confirmation", "xdpfw")
        res_sub5 = orchestrator.analyze_run(
            protocol, r_sub5,
            _make_archived(r_sub5, offered=61_600_000, rx=59_800_000, forwarded=46_000_000,
                           dut_dropped=13_800_000, dut_tx=0, dut_overload_loss=0,
                           dut_max_core_pct=66.9, bsr_pct=96.7),
            cfg=cfg,
        )
        self.assertEqual(res_sub5["status"], "valid")
        self.assertEqual(res_sub5["metrics"]["packet"]["effective_overload_loss_excl_l2"], 1_800_000)

        # (g) Bool, NaN/Inf threshold, negative steal, and non-monotonic transient BSR dip rejection
        self.assertIsNone(m.virtio_breaking_point_saturation(
            {"layer_comparable": True, "pre_dut_unattributed_pct": 10.0, "pre_dut_unattributed": 1000,
             "packets": {"offered": 100_000_000, "rx": 90_000_000},
             "pps": {"offered": 500_000.0, "rx": 450_000.0},
             "dut_overload_loss_excl_l2": True},
            scenario="S1.3", variant="wire_max", hardware_spec={"nic": "virtio_net"},
            calibration={"dut_max_core_pct": 10.0},
            breaking_point_samples=[{"pps": 500_000, "bsr_pct": True}],
        ))
        self.assertEqual(
            m.validity(generator_tx_loss_pct=0, target_saturated_first=False, preflight_ok=True,
                       pre_dut_unattributed_pct=99.0, max_pre_dut_unattributed_pct=float("nan"))["invalid_reasons"],
            ["pre_dut_unattributed_loss"],
        )
        self.assertEqual(
            m.validity(generator_tx_loss_pct=0, target_saturated_first=False, preflight_ok=True,
                       max_steal_pct=-1.0)["invalid_reasons"],
            ["hypervisor_steal"],
        )
        # Transient mid-sweep BSR dip recovering at highest rate must NOT pass as rate-monotonic collapse
        arch_dip = _make_archived(r_msr, offered=62_000_000, rx=48_000_000, forwarded=200_000,
                                  dut_dropped=23_900_000, dut_tx=23_900_000, dut_max_core_pct=59.8)
        arch_dip["measurements"]["breaking_point"]["samples"] = [
            {"pps": 50_000, "bsr_pct": 100.0, "control_stable": True},
            {"pps": 100_000, "bsr_pct": 50.0, "control_stable": True},
            {"pps": 400_000, "bsr_pct": 100.0, "control_stable": True},
        ]
        res_dip = orchestrator.analyze_run(protocol, r_msr, arch_dip, cfg=cfg)
        self.assertEqual(res_dip["status"], "invalid")
        self.assertEqual(res_dip["invalid_reasons"], ["pre_dut_unattributed_loss"])




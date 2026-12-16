import copy
import io
import json
import os
import stat
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from experiments.benchmarks import baselines, engine_names, eval_stats
from experiments.benchmarks.campaign_v2 import (
    live_exec,
    manifest,
    metrics_v2 as m,
    orchestrator,
    scenarios_v2,
    traffic_v2,
)
from experiments.benchmarks.campaign_v2.traffic_v2 import VIP, probe_commands


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.protocol = manifest.load_protocol()

    def test_catalog(self):
        p = self.protocol
        self.assertEqual(len(p["engines"]), 19)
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
        smoke = scenarios_v2.build_plan(self.protocol, "smoke")
        self.assertEqual(len(smoke), 18)
        self.assertEqual({r["group"] for r in smoke}, set(manifest.GROUPS[:-1]))
        self.assertEqual(scenarios_v2.plan_budget(self.protocol, "smoke", smoke, 1)["scheduled_seconds"], 3030)
        wire, = (r for r in smoke if r["variant"] == "wire_max")
        self.assertEqual((wire["schedule"]["sustain_s"], wire["target_pps"]), (120, 0))
        self.assertEqual(sum(r["status"] == "opt_in_required" for r in smoke), 2)
        opted = scenarios_v2.build_plan(self.protocol, "smoke", allow_supervised_engines=True)
        self.assertTrue(all(r["status"] == "ready" for r in opted))
        shift, = (r for r in opted if r["scenario"] == "S8.1")
        self.assertEqual(shift["model_evaluation"], "zero_shot_synthetic_baseline")
        self.assertEqual({r["track"] for r in opted if r["engine"].startswith("lapis-")},
                         {"adaptive_inline_ml", "supervised_reference_ml"})
        core = scenarios_v2.build_plan(self.protocol, "core")
        self.assertEqual({r["track"] for r in core if r["engine"].startswith("lapis-")},
                         {"deterministic", "adaptive_inline_ml", "supervised_reference_ml"})

    def test_core_budget_and_wire_max(self):
        plan = scenarios_v2.build_plan(self.protocol, "core")
        self.assertEqual(scenarios_v2.plan_budget(self.protocol, "core", plan, 10)
                         ["reference_budget_hours"], 155.5)
        wire = [r for r in plan if r["variant"] == "wire_max"]
        self.assertEqual(len(wire), 110)
        self.assertTrue(all(r["schedule"]["sustain_s"] == 300 for r in wire))
        with self.assertRaisesRegex(ValueError, "at least 10 pairs"):
            scenarios_v2.build_plan(self.protocol, "core", repeats=9)

    def test_interleaving_and_unsupported(self):
        plan = scenarios_v2.build_plan(self.protocol, "core", groups=("S5",))
        other_seed = scenarios_v2.build_plan(self.protocol, "core", groups=("S5",), seed=9)
        comparator = [r for r in plan if r["engine"] == "ebpf-firewall"]
        self.assertEqual(comparator, [])
        self.assertTrue(all(r["family_status"] == {"ipv6": "supported"} for r in plan))
        first, second = plan[:7], plan[7:14]
        self.assertEqual(len({r["seed"] for r in first}), 1)
        self.assertEqual({r["repeat"] for r in first + second}, {1, 2})
        self.assertEqual({r["engine"] for r in first}, {r["engine"] for r in second})
        self.assertNotEqual([r["engine"] for r in plan], [r["engine"] for r in other_seed])
        self.assertEqual(len({r["run_id"] for r in plan}), len(plan))

    def test_extended_finalist_retrain_and_soak(self):
        extended = scenarios_v2.build_plan(
            self.protocol, "extended", groups=("S1", "S8"), allow_supervised_engines=True,
            finalist_engines=("lapis-two-tier-rule",), in_domain_retrain=True,
        )
        final = [r for r in extended if r["variant"] == "wire_max_finalist"]
        self.assertEqual(len(final), 10)
        self.assertTrue(all(r["schedule"]["sustain_s"] == 600 for r in final))
        retrain = [r for r in extended if r["scenario"] == "S8.1b"]
        self.assertEqual(len(retrain), 3)
        self.assertTrue(all(r["topology"] == "offline" for r in retrain))
        full = scenarios_v2.build_plan(self.protocol, "extended")
        seconds = scenarios_v2.plan_budget(self.protocol, "extended", full, 10)["scheduled_seconds"]
        self.assertEqual(round(seconds / 3600, 1), 380.6)
        for seconds in (1800, 14400, 86400):
            soak = scenarios_v2.build_plan(self.protocol, "soak", soak_seconds=seconds)
            self.assertEqual(len(soak), 2)
            self.assertTrue(all(r["schedule"]["sustain_s"] == seconds for r in soak))


class MetricsTests(unittest.TestCase):
    def test_packet_and_calibration(self):
        result = m.packet_reconciliation(offered=1000, rx=985, forwarded=900,
                                         dut_dropped=85, nic_delta=15, seconds=2)
        self.assertEqual(result["offered_residual"], 0)
        self.assertEqual(result["dut_difference"], 0)
        self.assertEqual(result["pps"]["offered"], 500)
        self.assertEqual(m.generator_loss_pct(tx_dropped=1, qdisc_dropped=2, tx_attempted=3000), 0.1)
        flags = dict(target_saturated_first=False, preflight_ok=True)
        self.assertEqual(m.validity(generator_tx_loss_pct=0.1, **flags)["status"], "valid")
        self.assertEqual(m.validity(generator_tx_loss_pct=0.1001, **flags)["invalid_reasons"],
                         ["generator_tx_loss"])
        invalid = m.validity(generator_tx_loss_pct=0, target_saturated_first=True, preflight_ok=False,
                             lock_acquired=False, unexpected_crash=True)
        self.assertEqual(len(invalid["invalid_reasons"]), 4)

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
                         {"mean_cb_ns": 15, "max_cb_ns": 20, "samples": 2})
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
        self.assertEqual(result, {"ttd_s": 1, "ttm_s": 2, "ttr_s": 3})

    def test_resources(self):
        before = m.parse_proc_stat("cpu 10 0 10 70 0 0 10 0 1 0\ncpu0 10 0 10 70 0 0 10 0 1 0")
        after = m.parse_proc_stat("cpu 20 0 30 120 0 0 20 10 2 0\ncpu0 20 0 30 120 0 0 20 10 2 0")
        expected = dict(total=50, user=10, sys=20, softirq=10, steal=10)
        self.assertEqual(m.cpu_utilization(before, after), {"cpu": expected, "cpu0": expected})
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
            self.assertEqual(row["p_raw"], 0.001953)
            self.assertEqual(row["p_holm"], 0.003906)
            self.assertEqual(row["cliffs_delta"], -1)
            self.assertTrue(row["significant_alpha"])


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
        run = next(r for r in scenarios_v2.build_plan(p, "smoke") if r["scenario"] == "S1.1")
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
        run = next(r for r in scenarios_v2.build_plan(protocol, "smoke") if r["scenario"] == "S4.4")
        evidence = {
            "measurements": {
                "packet": dict(offered=100, rx=100, forwarded=75, dut_dropped=25, nic_delta=0, seconds=1),
                "security": dict(pure_benign=(100, 100), cgnat_benign=(0, 0),
                                 attack=(25, 25), collateral=(0, 1)),
            },
            "observations": dict(acl_path="xdp.frags", gro=True, non_linear_frames=50,
                                 comparable_acl_frames=100, acl_verdict_mismatches=1),
        }
        result = scenarios_v2.evaluate_measurements(protocol, run, evidence)
        self.assertFalse(result["acl_parity"]["identical_verdicts"])
        evidence["observations"]["non_linear_frames"] = 0
        with self.assertRaisesRegex(ValueError, "non-linear ACL evidence"):
            scenarios_v2.evaluate_measurements(protocol, run, evidence)

    def test_http_probe_preserves_body_validation_and_tracks_timeout(self):
        def simulate(argv, **kwargs):
            url = argv[-1]
            if url.startswith("http://"):
                return subprocess.CompletedProcess(argv, 0, b"A" * 1024 + b"\nLAPIS_TIMING 0.012 0.019\n", b"")
            if url.startswith("https://"):
                raise subprocess.CalledProcessError(28, argv, stderr=b"operation timed out")
            return subprocess.CompletedProcess(argv, 0, b"", b"")

        with patch.object(traffic_v2.subprocess, "run", side_effect=simulate):
            with patch.object(traffic_v2, "udp_echo", return_value=True):
                rows = {row["service"]: row for row in traffic_v2.probe_once("ipv4", 1, "lab", Path("key"))}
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
        self.assertIn(f"UserKnownHostsFile={traffic_v2.DEFAULT_KNOWN_HOSTS}", cmds["ssh"])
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
            Path(log_path).write_text(
                '{"ev":"window","t":1.0,"mode":0,"enforce":1,"off_pkts":100,"would_drop":0,"macro_r_score":100,"ewma_base":100,"cb_ns":10000}\n'
                '{"ev":"window","t":2.0,"mode":0,"enforce":1,"off_pkts":120,"would_drop":0,"macro_r_score":150,"ewma_base":104,"cb_ns":11000}\n'
                '{"ev":"window","t":35.0,"mode":2,"enforce":1,"off_pkts":50000,"would_drop":49500,"macro_r_score":900,"ewma_base":108,"cb_ns":12000}\n'
                '{"ev":"window","t":45.0,"mode":2,"enforce":1,"off_pkts":50000,"would_drop":49800,"macro_r_score":950,"ewma_base":110,"cb_ns":13000}\n'
                '{"ev":"window","t":95.0,"mode":0,"enforce":1,"off_pkts":100,"would_drop":0,"macro_r_score":120,"ewma_base":108,"cb_ns":10500}\n',
                encoding="utf-8",
            )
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
        self._clock = 0.0
        self._next_pid = 5000
        self._active_rules = 0
        self._acl_hits = 0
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
            "per_service": {svc: {"attempted": 2, "completed": 2, "bsr_pct": 100.0} for svc in traffic_v2.SERVICES},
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
            child = parent + 10000
            if child in self._child_dead:
                return self._ok(cmd, "", rc=1)
            return self._ok(cmd, f"{child}\n")
        if "pkill" in cmd and "-P" in cmd:
            parent = int(cmd[-1])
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
            self._tick += 1
            base = 10000 * self._tick
            drops = self.tx_drop_delta if self._tick >= 2 else 0
            return self._ok(cmd, f"{base}\n{base * 128}\n{drops}\n")
        if "/sys/class/net/" in joined and "rx_packets" in joined:
            self._tick += 1
            if self.zero_fwd and "ssh" in cmd[0]:
                return self._ok(cmd, "0\n0\n0\n")
            base = 8000 * self._tick
            return self._ok(cmd, f"{base}\n{base * 128}\n0\n")
        if "/sys/class/net/" in joined and "inside" not in joined and "tx_bytes" in joined:
            return self._ok(cmd, f"{6000 * (self._tick + 1)}\n{6000 * 128 * (self._tick + 1)}\n")
        if "/proc/stat" in joined:
            t = self._tick * 10
            return self._ok(cmd, f"cpu {100 + t} 0 {50 + t} {800 + t * 5} 0 0 {20 + t} 0 0 0\n"
                                 f"cpu0 {50 + t} 0 {25 + t} {400 + t * 2} 0 0 {10 + t} 0 0 0\n")
        if "bpftool" in cmd and "verdict_stats" in joined:
            self._tick += 1
            rx = 10000 * self._tick
            drop = 2000 * self._tick
            dump = [
                {"formatted": {"key": 1, "values": [{"value": drop}]}},
                {"formatted": {"key": 2, "values": [{"value": rx - drop}]}},
                {"formatted": {"key": 12, "values": [{"value": getattr(self, "acl_redirects", 0)}]}},
            ]
            return self._ok(cmd, json.dumps(dump))
        if "bpftool" in cmd and "why_cnt" in joined:
            return self._ok(cmd, json.dumps({"formatted": {"values": [{"value": [0] * 10}]}}))
        if "bpftool" in cmd and "verified_host" in joined:
            return self._ok(cmd, json.dumps([{"key": [100, 64, 24, 10]}, {"key": [100, 64, 24, 100]}]))
        if "bpftool" in cmd and "v5_macro_state" in joined:
            state = bytearray(live_exec.bpf_metrics.V4_CLS_STATE_SIZE)
            live_exec.struct.pack_into("<Ii", state, 0, 5, 100)
            return self._ok(cmd, json.dumps({"value": [f"0x{byte:02x}" for byte in state]}))
        if "bpftool" in cmd and "v5_pop_state" in joined:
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
            actions = [1, 2, 3, 4, 5, 3] if self._active_rules == 6 else [2] * min(2, self._active_rules)
            rows = [f"OK slot=0 rules={self._active_rules} total={self._active_rules} offset=0 limit=256 counter_epoch=1"]
            for i, action in enumerate(actions):
                rows.append(f"rule={i} acl_id=1 seq={(i + 1) * 10} dir=ingress stage=pre if=2 "
                            f"act={action} pkts={hits} bytes={hits * 128} rl_drops=0 last_ns=100")
            return self._ok(cmd, "\n".join(rows) + "\n")
        if "tx" in cmd and "rollback" in cmd and "s6-2-trial" in joined:
            self._active_rules -= 1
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
            return self._ok(cmd, json.dumps(self._probe_payload()))
        if "iperf3 -4 -B" in joined or "iperf3 -6 -B" in joined:
            return self._ok(cmd, json.dumps({"end": {"sum_sent": {"bytes": 300_000},
                                                      "sum_received": {"bytes": 300_000}}}))
        if "--mode acl-service-probe" in joined:
            outcomes = {str(seq): "delivered" for seq in range(10, 61, 10)}
            if self._active_rules == 6:
                outcomes.update({"30": "timeout", "40": "refused", "50": "timeout", "60": "timeout"})
                self.acl_redirects = self._acl_hits
            return self._ok(cmd, json.dumps(outcomes))
        if "multi_attack_gen.py" in joined:
            return self._ok(cmd, json.dumps({"raw_tx_packets": 50000, "raw_achieved_pps": 50000}))
        if (
            "burst_sender.py" in joined or "frag-suite" in joined or "ipv6-suite" in joined
            or "single-vector" in joined or "acl-hit-probe" in joined
        ):
            return self._ok(cmd, json.dumps({"tx_packets": 50000, "achieved_pps": 50000}))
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
                stdout_text = json.dumps(self._probe_payload()) + "\n"
        elif "tcpdump" in joined and not self.zero_non_linear:
            stdout_text = "\n".join(
                f"12:00:00.{i:06d} IP 198.19.1.1.42000 > 198.18.20.10.9000: UDP, length 2900"
                for i in range(64)
            ) + "\n"
        elif "burst_sender.py" in joined or "single-vector" in joined:
            stdout_text = json.dumps({"tx_packets": 50000, "achieved_pps": 50000}) + "\n"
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
                if scenario in {"S2.5", "S3.1"}:
                    self.assertIn("reflector.py setup", joined)
                    self.assertIn("reflector.py remove", joined)
                if scenario == "S3.1":
                    popens_joined = "\n".join(" ".join(c) for c in runner.popens)
                    self.assertIn("--vector ntp_amp", popens_joined)
                if scenario == "S3.2":
                    self.assertIn("--morph-min-s 5 --morph-max-s 10", joined)
                if scenario == "S1.3" and variant == "wire_max":
                    self.assertIn("--pps 0", joined)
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
        self.assertEqual(analyzed["status"], "invalid", analyzed)
        off, on = (ev["observations"][f"gro_{state}_pass"] for state in ("off", "on"))
        self.assertEqual(set(off["families"]), {"ipv4", "ipv6"})
        self.assertEqual(set(on["families"]), {"ipv4", "ipv6"})
        self.assertEqual(sum(sample["seconds"] for phase in (off, on) for sample in phase["families"].values()),
                         run["schedule"]["sustain_s"])
        self.assertNotIn("acl_verdict_mismatches", ev["observations"])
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
                # Ensure trigger file touch happens AFTER ml_ready polling
                status_idx = max(i for i, c in enumerate(runner.calls) if "ddos" in c and "status" in c)
                touch_idx = next(i for i, c in enumerate(runner.calls) if "touch" in " ".join(c))
                self.assertGreater(touch_idx, status_idx)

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

    def test_traffic_v2_probe_loop_and_packet_builders(self):
        now = [0.0]

        def fake_mono():
            return now[0]

        def fake_sleep(sec):
            now[0] += sec

        def fake_probe(family, seed, ssh_user, ssh_key):
            return [
                {"service": svc, "family": family, "attempted": 1, "completed": 1, "latency_ms": 1.5}
                for svc in traffic_v2.SERVICES
            ]

        summary = traffic_v2.run_probe_loop(
            ("ipv4", "ipv6"), 2.0, 2026, "lab", Path("key"),
            interval_s=1.0, probe_fn=fake_probe, monotonic=fake_mono, sleep=fake_sleep,
        )
        self.assertEqual(summary["attempted"], 24)
        self.assertEqual(summary["completed"], 24)
        self.assertEqual(len(summary["buckets"]), 2)

        smac, dmac = "bc:24:11:81:19:8b", "bc:24:11:62:80:25"
        self.assertEqual(len(traffic_v2.build_frame_sweep_packet("ipv6", 64, smac, dmac, 1)), 60)
        self.assertEqual(len(traffic_v2.build_frame_sweep_packet("ipv6", 84, smac, dmac, 1)), 80)
        self.assertEqual(len(traffic_v2.build_frame_sweep_packet("ipv4", 64, smac, dmac, 1)), 60)
        self.assertGreater(len(traffic_v2.build_ntp_amp_frame(smac, dmac, 1)), 400)
        self.assertEqual(len(traffic_v2.build_fragment_frames("torture", "ipv4", smac, dmac)), 4)
        self.assertEqual(len(traffic_v2.build_fragment_frames("torture", "ipv6", smac, dmac)), 3)
        self.assertEqual(len(traffic_v2.build_ipv6_torture_frames(smac, dmac)), 8)
        self.assertEqual(len(traffic_v2.build_ipv6_torture_frames(smac, dmac, include_bad_checksum=True)), 9)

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
        # 1. traffic_v2: frame sweep, NTP amp, S4.1/S4.2/S4.3 fragments, S5.2 torture, VLAN hit-path
        for fam, sizes in (("ipv4", (64, 128, 512, 1518, "IMIX")), ("ipv6", (64, 84, 128, 512, 1518, "IMIX"))):
            for sz in sizes:
                _verify_l2_frame(traffic_v2.build_frame_sweep_packet(fam, sz, smac, dmac, 3))
        _verify_l2_frame(traffic_v2.build_ntp_amp_frame(smac, dmac, 5))
        for fam in ("ipv4", "ipv6"):
            for sub in ("valid", "torture", "flood"):
                for f in traffic_v2.build_fragment_frames(sub, fam, smac, dmac, seed=7):
                    _verify_l2_frame(f)
            _verify_l2_frame(traffic_v2.build_vlan_udp_packet(fam, smac, dmac, 227, 1))
        for idx, f in enumerate(traffic_v2.build_ipv6_torture_frames(smac, dmac, seed=3)):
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
        txgen_bin = traffic_v2.resolve_txgen_binary()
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
        # 1. S2.5 must NEVER pass --dns-direct and MUST require real reflectors (--require-dns)
        runner_s25 = _MockLiveRunner()
        run_s25 = self._run_spec("S2.5", engine="lapis-two-tier-rule")
        ev_s25 = live_exec.execute_live_run(
            self.protocol, run_s25, work_dir=self.root / "s2_5_check", cfg=self.cfg,
            runner=runner_s25, monotonic=runner_s25.clock,
        )
        self.assertEqual(orchestrator.analyze_run(self.protocol, run_s25, ev_s25)["status"], "valid")
        joined_s25 = "\n".join(" ".join(c) for c in runner_s25.calls)
        self.assertNotIn("--dns-direct", joined_s25)
        self.assertIn("--require-dns", joined_s25)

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
        self.assertIn("experiments/benchmarks/campaign_v2", res["synced_paths"])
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

        # 1. traffic_v2.build_dns_amp_frame builds valid RFC 1035 DNS response (sport=53, QR=1)
        smac, dmac = "02:24:11:00:00:01", "bc:24:11:62:80:25"
        dns_frame = traffic_v2.build_dns_amp_frame(smac, dmac, 7)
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
        with patch.object(traffic_v2, "udp_echo", return_value=True):
            row = traffic_v2._measure_probe(
                "udp_echo", "ipv4", 1, None, scheduled_at=10.000, monotonic=lambda: next(ticks),
            )
        self.assertAlmostEqual(row["schedule_lag_ms"], 50.0, places=2)
        self.assertAlmostEqual(row["ok_latency_ms"], 60.0, places=2)

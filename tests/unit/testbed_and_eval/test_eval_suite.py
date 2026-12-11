#!/usr/bin/env python3
"""Offline tests for eval_suite: baseline config generators, sweep cleanup, and enforce summarizer."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "node2"))
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "common"))

from experiments.benchmarks import baselines, breaking_point, compare_baselines, multi_attack_bench, summarize_enforce, sweep_runner  # noqa: E402
import labutil  # noqa: E402
import lapis_campaign  # noqa: E402
import lapis_controller as lc  # noqa: E402


class RecordingRunner(lc.Runner):
    def __init__(self, fail_cmd=None):
        self.calls = []
        self.fail_cmd = fail_cmd

    def run(self, argv, timeout=120):
        cmd = " ".join(map(str, argv))
        self.calls.append(cmd)
        if self.fail_cmd and self.fail_cmd in cmd:
            return subprocess.CompletedProcess(argv, 1, "", "injected error")
        return subprocess.CompletedProcess(argv, 0, "", "")

    def popen(self, argv, stderr_path=None, cwd=None):
        self.calls.append(" ".join(map(str, argv)))
        p = mock.Mock()
        p.poll.return_value = None
        p.wait.return_value = 0
        return p


class EvalSuiteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def test_baseline_renderers_produce_valid_isolated_configs(self):
        nft = baselines.render_nftables_ruleset("ens18", "ens20", "192.168.20.3")
        self.assertIn("table inet lapis_bench", nft)
        self.assertIn("iifname != \"ens18\" accept", nft)

        rules = baselines.render_ids_rules("192.168.20.3")
        self.assertIn("LAPIS_BENCH TCP SYN flood", rules)
        self.assertIn("sid:9100004", rules)

        sur_nfq = baselines.render_suricata_yaml("/tmp/r.rules", "/tmp", "ens18", "ens20", ips_mode="nfq")
        self.assertIn("nfq:", sur_nfq)
        sur_af = baselines.render_suricata_yaml("/tmp/r.rules", "/tmp", "ens18", "ens20", ips_mode="afpacket")
        self.assertIn("copy-mode: ips", sur_af)

        sn2_nfq = baselines.render_snort2_conf("/tmp/r.rules", "/tmp", "ens18", "ens20", ips_mode="nfq")
        self.assertIn("config policy_mode: inline", sn2_nfq)
        self.assertIn("config daq: nfq", sn2_nfq)
        sn2_af = baselines.render_snort2_conf("/tmp/r.rules", "/tmp", "ens18", "ens20", ips_mode="afpacket")
        self.assertIn("config daq: afpacket", sn2_af)

        sn_nfq = baselines.render_snort3_lua("/tmp/r.rules", "/tmp", "ens18", "ens20", ips_mode="nfq")
        self.assertIn("name = 'nfq'", sn_nfq)
        sn_af = baselines.render_snort3_lua("/tmp/r.rules", "/tmp", "ens18", "ens20", ips_mode="afpacket")
        self.assertIn("ens18:ens20", sn_af)

    def test_activate_baseline_nftables_always_cleans_up_on_error(self):
        r = RecordingRunner()
        with self.assertRaises(RuntimeError):
            with baselines.activate_baseline("nftables", self.tmp / "nft", "ens18", "ens20", r):
                raise RuntimeError("boom inside test")
        self.assertTrue(any("nft -f" in c for c in r.calls))
        self.assertTrue(any("nft delete table inet lapis_bench" in c for c in r.calls))

    def test_netem_commands_and_guaranteed_cleanup(self):
        apply_cmd, del_cmd = sweep_runner.build_netem_commands("ens18", 98, 24)
        self.assertEqual(apply_cmd[-4:], ["98ms", "24ms", "distribution", "normal"])
        self.assertEqual(del_cmd, ["sudo", "-n", "tc", "qdisc", "del", "dev", "ens18", "root"])

        r = RecordingRunner()
        with self.assertRaises(RuntimeError):
            with sweep_runner.apply_netem("ens18", 20, 8, r):
                raise RuntimeError("abort mid-run")
        self.assertTrue(any("tc qdisc replace dev ens18 root netem" in c for c in r.calls))
        self.assertTrue(any("tc qdisc del dev ens18 root" in c for c in r.calls))

    def test_compare_baselines_dry_run_and_tools_check(self):
        plan = self.tmp / "plan.json"
        jobs = lapis_campaign.build_lapis_jobs(seed=7, enforce=True, include_extended=False)[:1]
        plan.write_text(json.dumps({"abi": 10, "jobs": jobs}))
        lines = []
        dry = lc.DryRunner(out=lines.append)
        rc = compare_baselines.main(
            ["--plan", str(plan), "--engines", "lapis-rf", "nftables",
             "--runs-dir", str(self.tmp / "cmp"), "--dry-run"],
            runner=dry,
        )
        self.assertEqual(rc, 0)
        self.assertTrue(any("--model rf" in x for x in lines))
        self.assertTrue(any("nft -f" in x for x in lines))
        self.assertTrue(any("nft delete table inet lapis_bench" in x for x in lines))

    def test_sweep_runner_dry_run_window_and_netem(self):
        plan = self.tmp / "plan.json"
        jobs = lapis_campaign.build_lapis_jobs(seed=7, enforce=True, include_extended=False)[:1]
        plan.write_text(json.dumps({"abi": 10, "jobs": jobs}))
        jid = jobs[0]["id"]
        lines = []
        dry = lc.DryRunner(out=lines.append)
        rc = sweep_runner.main(
            ["--plan", str(plan), "--job-id", jid, "--runs-dir", str(self.tmp / "sw"),
             "--dry-run", "window", "--windows-ms", "500", "2000", "--models", "r", "mlp"],
            runner=dry,
        )
        self.assertEqual(rc, 0)
        self.assertTrue(any("--window-ms 500" in x and "--model r" in x for x in lines))
        self.assertTrue(any("--window-ms 2000" in x and "--model mlp" in x for x in lines))

        lines2 = []
        rc2 = sweep_runner.main(
            ["--plan", str(plan), "--job-id", jid, "--runs-dir", str(self.tmp / "swn"),
             "--dry-run", "netem", "--profiles", "baseline", "cross_continent"],
            runner=lc.DryRunner(out=lines2.append),
        )
        self.assertEqual(rc2, 0)
        self.assertTrue(any("netem delay 98ms 24ms distribution normal" in x for x in lines2))
        self.assertTrue(any("tc qdisc del dev ens18 root" in x for x in lines2))

    def test_summarize_enforce_aggregates_ttm_benign_and_cpu(self):
        run_dir = self.tmp / "runs" / "udp-lapis-rf"
        run_dir.mkdir(parents=True)
        (run_dir / "lapis-client.json").write_text(json.dumps({"tx_t0_ns": 1_000_000_000}))
        (run_dir / "compare.json").write_text(json.dumps({
            "offered": 10000, "post_xdp_ingress": 1000, "forwarded": 950,
            "xdp_removed_ratio": 0.9, "forwarded_ratio": 0.095,
        }))
        kernel = {"abi": 10, "enforce": 1, "valid": 1}
        events = [
            {"ev": "start", "abi": 10, "enforce": 1, "xdp": ["native", "native"],
             "counter_scope": "attachment_all_ingress"},
            dict(kernel, ev="window", epoch=0, cls=4, start_ns=500_000_000,
                 end_ns=900_000_000, off_unver=200, cb_ns=20000),
            dict(kernel, ev="block", cls=4, end_ns=950_000_000),
            dict(kernel, ev="window", epoch=1, cls=3, start_ns=1_200_000_000,
                 end_ns=1_700_000_000, off_unver=200, cb_ns=25000),
            dict(kernel, ev="mode", cls=3, mode=2, end_ns=2_000_000_000),
            dict(kernel, ev="block", cls=3, end_ns=2_005_000_000),
            {"ev": "verdict", "epoch": 0, "rx": 10000, "pass": 1000, "drop": 9000,
             "tx": 0, "aborted": 0, "redirect": 0, "challenge_tx": 0, "challenge_ok": 0},
            {"ev": "health", "state": "OK", "event_drops": 0, "state_update_failures": 0},
            {"ev": "stop", "active_tail_excluded": True, "runtime_error": 0, "verdict_read_errors": 0},
        ]
        (run_dir / "lapis-events.jsonl").write_text("\n".join(json.dumps(e) for e in events) + "\n")
        (run_dir / "calibrate-benign.json").write_text(json.dumps({
            "protocols": {"http": {"during": {"success_rate": 1.0, "p95_success_ms": 12.0}}}
        }))
        (run_dir / "lapis-benign.json").write_text(json.dumps({
            "protocols": {"http": {"during": {"success_rate": 0.99, "p95_success_ms": 14.5}}}
        }))
        (run_dir / "result.json").write_text(json.dumps({
            "run_id": "udp-lapis-rf", "engine": "lapis-rf", "target_phase": "lapis",
            "arm": "udp", "profile": "udp", "enforce": True, "status": "PASS",
            "clock": {"offset_ns": 50_000_000},
            "passes": {
                "calibrate": {"impact": {"node2_cpu_util_pct": 18.0}},
                "lapis": {"impact": {"node2_cpu_util_pct": 11.5, "node2_softirq_pct": 2.1}},
            },
        }))
        summary = summarize_enforce.summarize_runs_tree(self.tmp / "runs")
        self.assertEqual(summary["count"], 1)
        row = summary["runs"][0]
        self.assertTrue(row["lapis_events"]["evidence_valid"])
        self.assertEqual(row["lapis_events"]["ttm_basis"], "target_class_activity_window")
        self.assertAlmostEqual(row["lapis_events"]["ttm_ms"], 800.0)
        self.assertAlmostEqual(row["benign_impact"]["min_target_success_rate"], 0.99)
        self.assertAlmostEqual(row["benign_impact"]["mean_p95_delta_ms"], 2.5)
        md = summarize_enforce.render_markdown_table(summary)
        self.assertIn("90.50%", md)
        self.assertIn("800.0", md)
        self.assertIn("TTM est.", md)

        log = run_dir / "lapis-events.jsonl"
        without_activity = [e for e in events if not (e["ev"] == "window" and e["cls"] == 3)]
        log.write_text("\n".join(json.dumps(e) for e in without_activity) + "\n")
        self.assertIsNone(summarize_enforce.summarize_run_dir(run_dir)["lapis_events"]["ttm_ms"])

        for event in events:
            if "enforce" in event:
                event["enforce"] = 0
        log.write_text("\n".join(json.dumps(e) for e in events) + "\n")
        observe = summarize_enforce.summarize_run_dir(run_dir)["lapis_events"]
        self.assertTrue(observe["evidence_valid"])
        self.assertIsNone(observe["ttm_ms"])

    def test_all_engines_include_dt_and_proposal(self):
        for eng in ("none", "observe",
                    "lapis-r", "lapis-dt", "lapis-rf", "lapis-mlp",
                    "lapis-prop-dt", "lapis-prop-rf", "lapis-prop-mlp",
                    "nftables", "suricata", "snort", "snort3"):
            self.assertIn(eng, compare_baselines.ALL_ENGINES)

    def test_snort2_dry_run_command(self):
        plan = self.tmp / "plan.json"
        jobs = lapis_campaign.build_lapis_jobs(seed=7, enforce=True, include_extended=False)[:1]
        plan.write_text(json.dumps({"abi": 10, "jobs": jobs}))
        lines = []
        dry = lc.DryRunner(out=lines.append)
        rc = compare_baselines.main(
            ["--plan", str(plan), "--engines", "snort",
             "--runs-dir", str(self.tmp / "cmp_sn2"), "--dry-run"],
            runner=dry,
        )
        self.assertEqual(rc, 0)
        self.assertTrue(any("--daq nfq" in x and "queue_len=4096" in x for x in lines))

    def test_ids_alert_log_summary(self):
        cfg_dir = self.tmp / "runs" / "udp-suricata" / "baseline-cfg"
        cfg_dir.mkdir(parents=True)
        (cfg_dir / "fast.log").write_text(
            "01/01-00:00:00.1 [**] [Drop] [1:900001:1] LAPIS SYN [**]\n"
            "01/01-00:00:00.2 [**] [1:900002:1] LAPIS UDP [**]\n"
        )
        info = summarize_enforce.analyze_ids_alerts(cfg_dir)
        self.assertEqual(info["alert_log"], "fast.log")
        self.assertEqual(info["alert_count"], 2)
        self.assertEqual(info["drop_alert_count"], 1)

    def test_ids_alert_log_drop_vs_would_drop(self):
        cfg_dir = self.tmp / "runs" / "udp-snort3" / "baseline-cfg"
        cfg_dir.mkdir(parents=True)
        (cfg_dir / "alert_fast.txt").write_text(
            "11/14-11:00:44.968135 [drop] [**] [1:9100002:1] \"LAPIS_BENCH UDP flood\" [**]\n"
            "11/14-11:00:44.968136 [would_drop] [**] [1:9100002:1] \"LAPIS_BENCH UDP flood\" [**]\n"
            "11/14-11:00:44.968137 [wDrop] [**] [1:9100002:1] LAPIS_BENCH UDP flood [**]\n"
        )
        info = summarize_enforce.analyze_ids_alerts(cfg_dir)
        self.assertEqual(info["alert_count"], 3)
        self.assertEqual(info["drop_alert_count"], 1)
        self.assertEqual(info["would_drop_alert_count"], 2)

    def test_zero_polling_host_metrics_and_delta(self):
        before = {
            "cpu": {"total": 1000, "active": 100, "softirq": 10, "steal": 5},
            "mem": {"mem_total_kb": 4000 * 1024, "mem_avail_kb": 3000 * 1024, "mem_used_kb": 1000 * 1024},
            "loadavg": {"load1": 0.12},
        }
        after = {
            "cpu": {"total": 2000, "active": 250, "softirq": 30, "steal": 15},
            "mem": {"mem_total_kb": 4000 * 1024, "mem_avail_kb": 2900 * 1024, "mem_used_kb": 1100 * 1024},
            "loadavg": {"load1": 0.45},
        }
        d = labutil.summarize_host_delta(before, after)
        self.assertAlmostEqual(d["cpu_util_pct"], 15.0)
        self.assertAlmostEqual(d["softirq_pct"], 2.0)
        self.assertAlmostEqual(d["steal_pct"], 1.0)
        self.assertAlmostEqual(d["mem_used_mb_after"], 1100.0)
        self.assertAlmostEqual(d["mem_used_pct_after"], 27.5)
        self.assertAlmostEqual(d["mem_avail_delta_mb"], -100.0)
        self.assertEqual(d["load1_after"], 0.45)

        cur_mem = labutil.read_proc_meminfo()
        cur_load = labutil.read_proc_loadavg()
        cur_proc = labutil.read_proc_tree_stats(os.getpid())
        self.assertGreater(cur_mem["mem_total_kb"], 0)
        self.assertIn("load1", cur_load)
        self.assertGreater(cur_proc["rss_kb"], 0)

    def test_cooldown_and_recovery_flags(self):
        args_cmp = compare_baselines.build_parser().parse_args(["--cooldown-s", "7.5"])
        self.assertAlmostEqual(args_cmp.cooldown_s, 7.5)
        args_swp = sweep_runner.build_parser().parse_args([
            "--plan", "p.json", "--job-id", "j1", "--runs-dir", "r",
            "--cooldown-s", "10.0", "pps", "--pps-list", "16000", "32000", "64000",
        ])
        self.assertAlmostEqual(args_swp.cooldown_s, 10.0)
        self.assertEqual(args_swp.pps_list, [16000, 32000, 64000])
        import node2_recorder
        rec = node2_recorder.recover_node("lo", "lo")
        self.assertIn("conntrack_flushed", rec)
        self.assertIn("neigh_flushed", rec)

    def test_prune_pcaps_and_resume_helpers(self):
        runs = self.tmp / "resumable"
        done_dir = runs / "job1-r1"
        (done_dir / "calibrate").mkdir(parents=True)
        (done_dir / "calibrate" / "ingress.pcap").write_bytes(b"pcap")
        (done_dir / "result.json").write_text(json.dumps({"run_id": "job1-r1", "status": "PASS"}))
        self.assertEqual(lc.prune_run_pcaps(done_dir), 1)
        self.assertFalse((done_dir / "calibrate" / "ingress.pcap").exists())
        self.assertTrue((done_dir / "result.json").exists())
        res = lc.load_resumable_result(runs, "job1-r1")
        self.assertEqual(res["status"], "PASS")
        partial_dir = runs / "job2-r1"
        (partial_dir / "calibrate").mkdir(parents=True)
        self.assertIsNone(lc.load_resumable_result(runs, "job2-r1"))
        self.assertFalse(partial_dir.exists())
        args_swp = sweep_runner.build_parser().parse_args([
            "--plan", "p.json", "--job-id", "j1", "--runs-dir", "r",
            "--prune-pcaps", "--resume", "pps",
        ])
        self.assertTrue(args_swp.prune_pcaps)
        self.assertTrue(args_swp.resume)

    def test_multi_attack_repeats_p99_and_node3_delta(self):
        bpath = self.tmp / "benign.json"
        bpath.write_text(json.dumps({
            "protocols": {
                "http": {"during": {"requested": 100, "outcomes": {"success": 100}, "p95_success_ms": 10.0, "p99_success_ms": 19.5}},
                "dns": {"during": {"requested": 200, "outcomes": {"success": 198, "timeout": 2}, "p95_success_ms": 4.2, "p99_success_ms": 9.1}},
            }
        }))
        ben = breaking_point._summarize_benign(bpath)
        self.assertEqual(ben["min_sr_pct"], 99.0)
        self.assertEqual(ben["max_p95_ms"], 10.0)
        self.assertEqual(ben["max_p99_ms"], 19.5)
        self.assertEqual(ben["per_proto"]["dns"]["p99_ms"], 9.1)

        n3_before = {
            "services": {"http": {"192.168.10.100": {"connections": 10, "served": 10}}, "dns": {"192.168.10.100": {"received": 50, "replied": 50}}},
            "kernel_udp_drops": {"53": 0, "9000": 2},
            "kernel_tcp_stats": {"PassiveOpens": 100, "SyncookiesSent": 0},
        }
        n3_after = {
            "services": {"http": {"192.168.10.100": {"connections": 110, "served": 110}}, "dns": {"192.168.10.100": {"received": 250, "replied": 248}}},
            "kernel_udp_drops": {"53": 1, "9000": 2},
            "kernel_tcp_stats": {"PassiveOpens": 205, "SyncookiesSent": 3},
        }
        delta = multi_attack_bench._summarize_node3_delta(n3_before, n3_after)
        self.assertEqual(delta["service_events_total"], 300)
        self.assertEqual(delta["kernel_udp_drops"]["53"], 1)
        self.assertEqual(delta["kernel_tcp_stats"]["PassiveOpens"], 105)

        args = multi_attack_bench.build_parser().parse_args(["--pps", "50000", "--repeats", "3", "--seed-base", "6001"])
        self.assertEqual((args.pps, args.repeats, args.seed_base), (50000, 3, 6001))
        rows = [
            {"run_id": "r1", "engine": "lapis-r", "target_pps": 50000, "raw_tx_pps": 50000.0, "n2_rx_pps_avg": 50000.0,
             "n2_fwd_pps_avg": 400.0, "n2_cpu_avg": 10.0, "benign": {"min_sr_pct": 99.5, "max_p99_ms": 15.0}},
            {"run_id": "r2", "engine": "lapis-r", "target_pps": 50000, "raw_tx_pps": 50100.0, "n2_rx_pps_avg": 50100.0,
             "n2_fwd_pps_avg": 420.0, "n2_cpu_avg": 11.0, "benign": {"min_sr_pct": 100.0, "max_p99_ms": 17.0}},
        ]
        agg = multi_attack_bench.aggregate_repeats(rows)
        self.assertEqual(len(agg), 1)
        self.assertEqual(agg[0]["repeats"], 2)
        self.assertEqual(agg[0]["benign_max_p99_ms"]["mean"], 16.0)
        md = multi_attack_bench.render_agg_markdown(agg)
        self.assertIn("lapis-r", md)
        self.assertIn("16.0", md)
        self.assertIn("median", agg[0]["benign_max_p99_ms"])
        self.assertIn("ci95", agg[0]["benign_max_p99_ms"])

        v4_args = multi_attack_bench.build_parser().parse_args([
            "--engines", "lapis-r-plus", "lapis-v4-dt", "lapis-v4-rf",
            "lapis-v4-mlp", "lapis-v4a-hst", "lapis-v4a-loda",
        ])
        self.assertEqual(len(v4_args.engines), 6)
        for eng, cli in multi_attack_bench.V4_ENGINE_CLI_MAP.items():
            cmd = multi_attack_bench._build_lapis_cmd(
                eng, "ens18", "ens20", "build/lapis.bpf.o", "build/lapis_run",
                self.tmp / "ev.jsonl", self.tmp / "ctl.sock", 60,
            )
            self.assertIn("--enforce", cmd)
            self.assertIn("--model", cmd)
            self.assertEqual(cmd[cmd.index("--model") + 1], "r")
            self.assertIn("--v4-engine", cmd)
            self.assertEqual(cmd[cmd.index("--v4-engine") + 1], cli)

    def test_p2_completion_and_wire_accounting(self):
        from benchmark_metrics import benign_completion, delta_wire

        second = 1_000_000_000
        rows = [
            {"scheduled_ns": 0, "outcome": "success", "latency_ns": 12_000_000},
            {"scheduled_ns": second, "outcome": "timeout"},
            {"scheduled_ns": 2 * second, "outcome": "timeout"},
            {"scheduled_ns": 3 * second, "outcome": "generator_miss"},
            {"scheduled_ns": 4 * second, "outcome": "timeout"},
        ]
        result = benign_completion(rows, 0, 5 * second)
        self.assertEqual(result["submitted"], 4)
        self.assertTrue(result["p99_right_censored"])
        self.assertIsNone(result["p99_ms"])
        self.assertEqual(result["p99_lower_bound_ms"], 3000)
        self.assertEqual(result["blackout_duration_ms"], 2000)
        self.assertEqual(result["blackout_observed_seconds"], 4)
        self.assertEqual(delta_wire(100, 62, 37), 1)
        self.assertEqual(delta_wire(100, 62, 39), -1)
        self.assertIsNone(delta_wire(None, 62, 38))

    def test_p2_scenario_gates_reject_missing_evidence(self):
        from experiments.benchmarks.host_2vm_security_scenarios import evaluate_security_scenario_gates

        lapis = {"kind": "lapis", "enforce": True}
        fixtures = [
            ("syn_evasion_tfo", {"legit_peer_sr_pct": 100, "attack_app_connections_admitted": 0,
                                 "mitigation_pct": 100, "challenge_tx_delta": 100},
             {"tfo_cookie_syn_data_acked": 1}),
            ("cgnat_post_auth_containment", {"alice_false_drop_pct": 0, "disjoint_udp_dns_sr_pct": 100,
                                             "bot_success_pct": 0, "bot_containment_drops": 300},
             {"cgnat_shared_24_sr_pct": 95}),
            ("ipv6_extension_nd_guard", {"benign_v6_sr_pct": 100, "drop_ipv6_ext": 100, "drop_v6_spoof": 50,
                                          "drop_v6_frag": 500, "atk_udp_tx": 1000},
             {"drop_v6_l4": 900}),
        ]
        for scenario, metrics, new_evidence in fixtures:
            with self.subTest(scenario=scenario):
                self.assertFalse(evaluate_security_scenario_gates(scenario, metrics, lapis)["passed"])
                self.assertTrue(evaluate_security_scenario_gates(scenario, metrics | new_evidence, lapis)["passed"])

    def test_xdpfw_config_empty_benign_and_zero_timestamp_ttm_fixes(self):
        files = baselines.write_baseline_configs("xdpfw", self.tmp / "xdpfw", "ens18", "ens20")
        cfg_txt = Path(files["config"]).read_text()
        self.assertIn("update_time = 10;", cfg_txt)
        self.assertIn('dst_ip = "192.168.20.3",', cfg_txt)
        self.assertIn("tcp_enabled = true", cfg_txt)

        nft = baselines.render_nftables_ruleset("ens18", "ens20", "192.168.20.3")
        self.assertIn("udp sport != 53 udp dport != 53", nft)

        b_empty = self.tmp / "b_empty.json"
        b_empty.write_text(json.dumps({"protocols": {"http": {"during": {"requested": 0, "outcomes": {}}}}}))
        empty_sum = breaking_point._summarize_benign(b_empty)
        self.assertIsNone(empty_sum["min_sr_pct"])

        log = self.tmp / "events.jsonl"
        log.write_text("\n".join([
            json.dumps({"ev": "start", "abi": 8, "enforce": True, "native": [1, 1]}),
            json.dumps({"ev": "window", "cls": 3, "valid": 1, "mode": 0, "start_ns": 10_000_000_000, "end_ns": 11_000_000_000, "off_unver": 200}),
            json.dumps({"ev": "window", "cls": 3, "valid": 0, "mode": 2, "start_ns": 11_000_000_000, "end_ns": 12_000_000_000, "off_unver": 500}),
            json.dumps({"ev": "block", "cls": 3, "end_ns": 0, "ts": 11_500_000_000}),
        ]) + "\n")
        ev = summarize_enforce.analyze_lapis_events(log, profile="udp")
        self.assertFalse(ev["evidence_valid"])
        self.assertIsNone(ev["ttm_ms"])

    def test_xdp_filter_static_ports_mode_skips_oracle_ip_leak(self):
        r = RecordingRunner()
        with baselines.activate_baseline(
            "xdp-filter", self.tmp / "xdpf", "ens18", "ens20", r,
            dry_run=True, xdp_filter_mode="static_ports",
        ):
            pass
        self.assertFalse(any("192.168.10." in c for c in r.calls))
        self.assertTrue(any("port -m dst 9010 -p tcp" in c for c in r.calls))

    def test_breaking_point_v4_engine_and_disjoint_burst_pool(self):
        import burst_sender
        pool = burst_sender._build_pool("mix", "02:11:22:33:44:55", "bc:24:11:62:80:25", pool_size=512, ip_mode="disjoint")
        self.assertEqual(len(pool), 512)
        srcs = {f"{p[26]}.{p[27]}.{p[28]}.{p[29]}" for p in pool}
        slash24s = {".".join(s.split(".")[:3]) for s in srcs}
        self.assertEqual(len(srcs), 512)
        self.assertEqual(len(slash24s), 254)
        self.assertIn("lapis-v4a-hst", breaking_point.V4_ENGINE_CLI_MAP)
        agg = breaking_point.aggregate_breaking_repeats([
            {"profile": "syn", "engine": "lapis-r-plus", "target_pps": 50000, "tx_achieved_pps": 50000,
             "n2_rx_pps_avg": 50000, "n2_fwd_pps_avg": 500, "attack_reduction_pct": 99.0,
             "n2_cpu_avg": 5.0, "n3_cpu_pct": 4.0, "n2_softnet_drop_tot": 0,
             "benign": {"min_sr_pct": 100.0, "max_p95_ms": 10.0}},
            {"profile": "syn", "engine": "lapis-r-plus", "target_pps": 50000, "tx_achieved_pps": 50000,
             "n2_rx_pps_avg": 50000, "n2_fwd_pps_avg": 520, "attack_reduction_pct": 98.96,
             "n2_cpu_avg": 5.2, "n3_cpu_pct": 4.1, "n2_softnet_drop_tot": 0,
             "benign": {"min_sr_pct": 99.8, "max_p95_ms": 11.0}},
        ])
        self.assertEqual(len(agg), 1)
        self.assertEqual(agg[0]["repeats"], 2)
        self.assertIn("median", agg[0]["n2_cpu_avg"])

    def test_phase1_w1_remediation_baselines_metrics_and_isolation(self):
        # W1-01: multi-queue NFQ fanout, no per-packet disk alert logging, explicit fail-closed default
        nfq_closed = baselines.render_nfq_queue_ruleset("ens18", queue_num=0, queue_count=2, fail_open=False)
        self.assertIn("queue num 0-1 fanout", nfq_closed)
        self.assertNotIn("bypass", nfq_closed)
        nfq_open = baselines.render_nfq_queue_ruleset("ens18", queue_num=0, queue_count=2, fail_open=True)
        self.assertIn("queue num 0-1 fanout,bypass", nfq_open)

        sur = baselines.render_suricata_yaml("/tmp/r.rules", "/tmp", "ens18", "ens20", ips_mode="nfq", queue_count=2)
        self.assertIn("enabled: no", sur)
        self.assertIn("fail-open: no", sur)

        sn3 = baselines.render_snort3_lua("/tmp/r.rules", "/tmp", "ens18", "ens20", ips_mode="nfq", queue_count=2)
        self.assertIn("inputs = { '0', '1' }", sn3)
        self.assertNotIn("alert_fast", sn3)
        self.assertNotIn("fail_open", sn3)

        r_sn3 = RecordingRunner()
        with baselines.activate_baseline("snort3", self.tmp / "sn3_dry", "ens18", "ens20", r_sn3, dry_run=True, queue_count=2):
            pass
        self.assertTrue(any("-z 2" in c and "-A none" in c for c in r_sn3.calls))
        self.assertFalse(any("alert_fast" in c for c in r_sn3.calls))

        r_sur = RecordingRunner()
        with baselines.activate_baseline("suricata", self.tmp / "sur_dry", "ens18", "ens20", r_sur, dry_run=True, queue_count=2):
            pass
        self.assertTrue(any("-q 0 -q 1" in c for c in r_sur.calls))

        # W1-02: xdpfw uses ip_pps (not flow_pps) and no_stats = true
        xdpfw_files = baselines.write_baseline_configs("xdpfw", self.tmp / "xdpfw_p1", "ens18", "ens20")
        xdpfw_cfg = Path(xdpfw_files["config"]).read_text()
        self.assertIn("no_stats = true;", xdpfw_cfg)
        self.assertIn("ip_pps = 100L,", xdpfw_cfg)
        self.assertNotIn("flow_pps", xdpfw_cfg)

        # W1-03 & W1-12: nftables raw prerouting + notrack; ebpf-firewall lowered ACK/RST thresholds
        nft = baselines.render_nftables_ruleset("ens18", "ens20", "192.168.20.3")
        self.assertIn("hook prerouting priority raw", nft)
        self.assertIn("notrack", nft)
        self.assertIn("drop_frag", nft)
        ebpf_files = baselines.write_baseline_configs("ebpf-firewall", self.tmp / "ebpf_p1", "ens18", "ens20")
        ebpf_cfg = Path(ebpf_files["config"]).read_text()
        self.assertIn("ack_threshold = 2000\n", ebpf_cfg)
        self.assertIn("rst_threshold = 200\n", ebpf_cfg)

        # W1-05: anti-survivorship censored P95/P99 & scheduled vs submitted SR + generator_miss
        b_cens = self.tmp / "benign_cens.json"
        b_cens.write_text(json.dumps({
            "protocols": {
                "http": {
                    "during": {
                        "requested": 100, "submitted": 90,
                        "outcomes": {"success": 81, "timeout": 9, "generator_miss": 10},
                        "p95_success_ms": 12.0, "p99_success_ms": 18.0, "deadline_ms": 3000,
                    }
                }
            }
        }))
        bs = breaking_point._summarize_benign(b_cens)
        self.assertEqual(bs["min_scheduled_sr_pct"], 81.0)
        self.assertEqual(bs["min_submitted_sr_pct"], 90.0)
        self.assertTrue(bs["any_p95_censored"])
        self.assertTrue(bs["any_p99_censored"])
        self.assertEqual(bs["max_censored_p95_ms"], 3000.0)
        self.assertEqual(bs["max_censored_p99_ms"], 3000.0)
        self.assertEqual(bs["max_p95_success_ms"], 12.0)
        self.assertEqual(bs["max_p99_success_ms"], 18.0)
        self.assertEqual(bs["generator_miss"], 10)
        self.assertEqual(bs["generator_miss_pct"], 10.0)

        # W1-07/08/14/15: burst_sender seed determinism, bp run_id includes ip_mode+seconds, unified lock & parser flags
        import burst_sender
        p_a1 = burst_sender._build_pool("mix", "02:11:22:33:44:55", "bc:24:11:62:80:25", pool_size=64, ip_mode="disjoint", seed=77)
        p_a2 = burst_sender._build_pool("mix", "02:11:22:33:44:55", "bc:24:11:62:80:25", pool_size=64, ip_mode="disjoint", seed=77)
        p_b = burst_sender._build_pool("mix", "02:11:22:33:44:55", "bc:24:11:62:80:25", pool_size=64, ip_mode="disjoint", seed=78)
        self.assertEqual(p_a1, p_a2)
        self.assertNotEqual(p_a1, p_b)
        self.assertEqual(breaking_point._bp_run_id("mix", "disjoint", 20, "pps50000", "none", 1, 1),
                         "bp-mix-disjoint-20s-pps50000-none")
        self.assertEqual(breaking_point.TESTBED_LOCK_PATH, "/tmp/lapis_testbed.lock")
        bp_args = breaking_point.build_parser().parse_args(["--warmup-s", "5", "--shuffle-engines", "--nfq-queues", "2"])
        self.assertEqual(bp_args.warmup_s, 5.0)
        self.assertTrue(bp_args.shuffle_engines)
        ma_args = multi_attack_bench.build_parser().parse_args(["--shuffle-engines", "--nfq-queues", "2", "--nfq-fail-open"])
        self.assertTrue(ma_args.shuffle_engines)
        self.assertTrue(ma_args.nfq_fail_open)

        # W1-09: node3_service atomic state file uses 0644
        sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "node3"))
        import node3_service
        st_path = self.tmp / "node3_state.json"
        node3_service._write_state_file(st_path, {"ok": True})
        self.assertEqual(st_path.stat().st_mode & 0o777, 0o644)

    def test_lapis_v5_engines_cli_jsonl_and_status_summary(self):
        v5_args = multi_attack_bench.build_parser().parse_args([
            "--engines", "lapis-macro-only-rule", "lapis-two-tier-rule", "lapis-shadow-rule",
        ])
        self.assertEqual(v5_args.engines, ["lapis-macro-only-rule", "lapis-two-tier-rule", "lapis-shadow-rule"])
        parser = multi_attack_bench.build_parser()
        with self.assertWarns(FutureWarning):
            legacy_args = parser.parse_args(["--engines", "lapis-v5-macro"])
        self.assertEqual(legacy_args.engines, ["lapis-macro-only-rule"])
        self.assertIn("lapis-macro-only-rule", parser.format_help())
        self.assertNotIn("lapis-v5-macro", parser.format_help())
        for eng, (mode, macro_eng) in (
            ("lapis-macro-only-rule", ("macro-only", "rule")),
            ("lapis-two-tier-rule", ("two-tier", "rule")),
            ("lapis-shadow-rule", ("shadow", "rule")),
        ):
            cmd = multi_attack_bench._build_lapis_cmd(
                eng, "ens18", "ens20", "build/lapis.bpf.o", "build/lapis_run",
                self.tmp / "ev.jsonl", self.tmp / "ctl.sock", 20,
            )
            self.assertIn("--enforce", cmd)
            self.assertIn("--v5-mode", cmd)
            self.assertEqual(cmd[cmd.index("--v5-mode") + 1], mode)
            self.assertIn("--macro-engine", cmd)
            self.assertEqual(cmd[cmd.index("--macro-engine") + 1], macro_eng)
            self.assertNotIn("--model", cmd)
            self.assertNotIn("--v4-engine", cmd)

        log = self.tmp / "v5-events.jsonl"
        log.write_text("\n".join([
            json.dumps({"ev": "window", "abi": 15, "cls": 2, "valid": 1, "mode": 2, "v5_mode": "two-tier",
                        "macro_engine": "r-plus", "ml_ready": 1, "override_triggered": 1,
                        "micro_probation_cnt": 3, "micro_blocked_cnt": 12, "macro_r_score": 820,
                        "macro_cusum": 1400, "off_pkts": 5000, "would_drop": 4800, "cb_ns": 12000}),
            json.dumps({"ev": "v5_src", "abi": 15, "src_ip": "198.18.1.9", "src_action": "block",
                        "prev_src_action": "probation", "loda_score": 710, "src_cusum": 1100, "src_pkts": 50}),
            json.dumps({"ev": "verdict", "rx": 10000, "pass": 200, "drop": 9800, "tx": 0,
                        "ml_block_drop": 4000, "ml_probation_drop": 120}),
        ]) + "\n")
        parsed = multi_attack_bench._parse_lapis_5class(log)
        self.assertEqual(parsed["ml_block_drop"], 4000)
        self.assertEqual(parsed["ml_probation_drop"], 120)
        self.assertEqual(parsed["v5"]["v5_src_block_events"], 1)
        st = breaking_point._summarize_v5_status(
            "lapis-v5-twotier",
            {"v5_mode": "two-tier", "macro_engine": "r-plus", "ml_ready": 0, "pop_ready_obs": 64,
             "pop_total_ref": 0, "micro_probation_cnt": 0, "micro_blocked_cnt": 0,
             "rebaseline_seq": 0, "override_triggered": 0},
            [{"t_s": 10, "status": {"v5_mode": "two-tier", "macro_engine": "r-plus", "ml_ready": 1,
                                    "pop_ready_obs": 256, "pop_total_ref": 128, "micro_probation_cnt": 4,
                                    "micro_blocked_cnt": 15, "rebaseline_seq": 0, "override_triggered": 1}}],
            [{"t_s": 10, "sources": [{"ip": "198.18.1.9", "action": "block", "loda_score": 710, "cusum": 1100}]}],
            parsed,
            benign_ips={"192.168.10.100", "192.168.10.101"},
        )
        self.assertEqual(st["ml_ready"], 1)
        self.assertEqual(st["override_triggered"], 1)
        self.assertEqual(st["micro_probation_max"], 4)
        self.assertEqual(st["micro_blocked_max"], 15)
        self.assertEqual(st["benign_false_blk"], 0)
        self.assertEqual(st["v5_src_block_events"], 1)

    def test_m3_per_proto_and_censored_vs_success_p99_aggregation(self):
        b1 = self.tmp / "b1.json"
        b1.write_text(json.dumps({
            "protocols": {
                "arp": {"during": {"requested": 50, "outcomes": {"success": 50}, "p95_success_ms": 1.0, "p99_success_ms": 2.0}},
                "dns": {"during": {"requested": 100, "outcomes": {"success": 100}, "p95_success_ms": 10.0, "p99_success_ms": 20.0}},
                "http": {"during": {"requested": 100, "outcomes": {"success": 100}, "p95_success_ms": 30.0, "p99_success_ms": 50.0}},
                "https": {"during": {"requested": 100, "outcomes": {"success": 100}, "p95_success_ms": 40.0, "p99_success_ms": 80.0}},
                "icmp": {"during": {"requested": 100, "outcomes": {"success": 100}, "p95_success_ms": 8.0, "p99_success_ms": 15.0}},
                "ssh": {"during": {"requested": 75, "outcomes": {"success": 75}, "p95_success_ms": 120.0, "p99_success_ms": 210.0}},
                "udp": {"during": {"requested": 100, "outcomes": {"success": 98, "timeout": 2}, "p95_success_ms": 90.0, "p99_success_ms": 172.0, "deadline_ms": 3000}},
            }
        }))
        b2 = self.tmp / "b2.json"
        b2.write_text(json.dumps({
            "protocols": {
                "arp": {"during": {"requested": 50, "outcomes": {"success": 50}, "p95_success_ms": 1.0, "p99_success_ms": 2.0}},
                "dns": {"during": {"requested": 100, "outcomes": {"success": 100}, "p95_success_ms": 12.0, "p99_success_ms": 22.0}},
                "http": {"during": {"requested": 100, "outcomes": {"success": 100}, "p95_success_ms": 32.0, "p99_success_ms": 54.0}},
                "https": {"during": {"requested": 100, "outcomes": {"success": 100}, "p95_success_ms": 42.0, "p99_success_ms": 84.0}},
                "icmp": {"during": {"requested": 100, "outcomes": {"success": 100}, "p95_success_ms": 9.0, "p99_success_ms": 17.0}},
                "ssh": {"during": {"requested": 75, "outcomes": {"success": 75}, "p95_success_ms": 110.0, "p99_success_ms": 190.0}},
                "udp": {"during": {"requested": 100, "outcomes": {"success": 100}, "p95_success_ms": 80.0, "p99_success_ms": 150.0, "deadline_ms": 3000}},
            }
        }))
        s1 = breaking_point._summarize_benign(b1)
        s2 = breaking_point._summarize_benign(b2)
        self.assertTrue(s1["any_p99_censored"])
        self.assertFalse(s2["any_p99_censored"])
        self.assertEqual(s1["max_censored_p99_ms"], 3000.0)
        self.assertEqual(s1["max_p99_success_ms"], 210.0)

        ma_rows = [
            {"run_id": "r1", "engine": "lapis-v5-twotier", "target_pps": 50000, "raw_tx_pps": 50000.0,
             "n2_rx_pps_avg": 50000.0, "n2_fwd_pps_avg": 200.0, "n2_cpu_avg": 20.0, "benign": s1},
            {"run_id": "r2", "engine": "lapis-v5-twotier", "target_pps": 50000, "raw_tx_pps": 50000.0,
             "n2_rx_pps_avg": 50000.0, "n2_fwd_pps_avg": 200.0, "n2_cpu_avg": 22.0, "benign": s2},
        ]
        ma_agg = multi_attack_bench.aggregate_repeats(ma_rows)
        self.assertEqual(len(ma_agg), 1)
        a0 = ma_agg[0]
        self.assertEqual(a0["benign_max_p99_ms"]["mean"], 1595.0)
        self.assertEqual(a0["benign_max_success_p99_ms"]["mean"], 200.0)
        self.assertEqual(a0["benign_any_p99_censored_runs"], 1)
        for proto in ("arp", "dns", "http", "https", "icmp", "ssh", "udp"):
            self.assertIn(proto, a0["per_proto"])
        self.assertEqual(a0["per_proto"]["udp"]["sr_pct"]["mean"], 99.0)
        self.assertEqual(a0["per_proto"]["udp"]["p99_success_ms"]["mean"], 161.0)
        self.assertEqual(a0["per_proto"]["udp"]["censored_p99_ms"]["mean"], 1575.0)
        self.assertEqual(a0["per_proto"]["udp"]["p99_censored_runs"], 1)
        self.assertEqual(a0["per_proto"]["ssh"]["p99_censored_runs"], 0)
        ma_md = multi_attack_bench.render_agg_markdown(ma_agg)
        self.assertIn("Success P99 ms", ma_md)
        self.assertIn("Censored P99 ms", ma_md)
        self.assertIn("Per-Protocol Benign Summary", ma_md)

        bp_rows = [
            {"profile": "mix", "engine": "lapis-v5-twotier", "target_pps": 50000, "tx_achieved_pps": 50000.0,
             "n2_rx_pps_avg": 50000.0, "n2_fwd_pps_avg": 200.0, "attack_reduction_pct": 99.6,
             "n2_cpu_avg": 20.0, "n3_cpu_pct": 5.0, "n2_softnet_drop_tot": 0, "benign": s1},
            {"profile": "mix", "engine": "lapis-v5-twotier", "target_pps": 50000, "tx_achieved_pps": 50000.0,
             "n2_rx_pps_avg": 50000.0, "n2_fwd_pps_avg": 200.0, "attack_reduction_pct": 99.6,
             "n2_cpu_avg": 22.0, "n3_cpu_pct": 5.0, "n2_softnet_drop_tot": 0, "benign": s2},
        ]
        bp_agg = breaking_point.aggregate_breaking_repeats(bp_rows)
        self.assertEqual(bp_agg[0]["benign_max_success_p99_ms"]["mean"], 200.0)
        self.assertEqual(bp_agg[0]["benign_any_p99_censored_runs"], 1)
        self.assertEqual(bp_agg[0]["per_proto"]["udp"]["p99_censored_runs"], 1)
        bp_md = breaking_point.render_agg_markdown(bp_agg)
        self.assertIn("Success P99 ms", bp_md)
        self.assertIn("Per-Protocol Benign Summary", bp_md)

    def _fake_cfg(self):
        return {
            "node1": "node1",
            "node3": "node3",
            "node1_iface": "ens18",
            "outside": "ens18",
            "inside": "ens20",
            "dst_mac": "02:11:22:33:44:55",
            "remote_dir": "/tmp/lapis_remote",
            "lapis_obj": "/tmp/lapis.bpf.o",
            "lapis_run": "/tmp/lapis_run",
            "node3_state": "/run/lapis-node3.json",
        }

    def test_m3_ml_ready_warmup_gate_extension_failure_and_resume(self):
        # 1. CLI flags
        ma_args = multi_attack_bench.build_parser().parse_args([
            "--warmup-s", "25", "--max-warmup-s", "75", "--no-require-ml-ready",
        ])
        self.assertEqual(ma_args.max_warmup_s, 75.0)
        self.assertIs(ma_args.require_ml_ready, False)
        bp_args = breaking_point.build_parser().parse_args([
            "--warmup-s", "25", "--max-warmup-s", "80", "--require-ml-ready",
        ])
        self.assertEqual(bp_args.max_warmup_s, 80.0)
        self.assertIs(bp_args.require_ml_ready, True)

        # 2. Extension slices succeed on second poll & verify lapis_run --seconds budget + immediate _stop_proc
        class FastRunner(RecordingRunner):
            def sleep(self, seconds):
                pass

        cfg = self._fake_cfg()
        statuses = iter([
            {"v5_mode": "two-tier", "macro_engine": "r-plus", "ml_ready": 0, "pop_ready_obs": 96},
            {"v5_mode": "two-tier", "macro_engine": "r-plus", "ml_ready": 1, "pop_ready_obs": 144},
        ])
        fake_atk = mock.Mock()
        fake_atk.poll.return_value = 0
        fake_atk.returncode = 0
        fake_atk.communicate.return_value = ("", "")
        fake_ben = mock.Mock()
        fake_ben.poll.return_value = 0
        fake_ben.returncode = 0
        fake_ben.communicate.return_value = ("", "")

        def fake_get(host, remote, local):
            p = Path(local)
            if p.name == "attack.json":
                p.write_text(json.dumps({"duration_s": 10.0, "raw_tx_packets": 1000, "raw_achieved_pps": 100.0}))
            elif p.name == "benign.json":
                p.write_text(json.dumps({
                    "protocols": {"http": {"during": {"requested": 10, "outcomes": {"success": 10}, "p95_success_ms": 5.0, "p99_success_ms": 9.0}}}
                }))
            return subprocess.CompletedProcess([], 0, "", "")

        r_ok = FastRunner()
        r_ok.get = fake_get
        runs_ok = self.tmp / "runs_ok"
        with mock.patch.object(multi_attack_bench, "_sample_v5_status", side_effect=lambda *a, **kw: next(statuses, {"ml_ready": 1, "pop_ready_obs": 144})), \
             mock.patch.object(multi_attack_bench, "_sample_v5_sources", return_value=[]), \
             mock.patch.object(breaking_point, "_node3_snapshot", return_value=None), \
             mock.patch.object(breaking_point, "capture_ethtool_snapshot", return_value={}), \
             mock.patch.object(lc, "recover_between_passes"), \
             mock.patch.object(breaking_point, "_stop_proc") as stop_mock, \
             mock.patch.object(multi_attack_bench.subprocess, "Popen", side_effect=[fake_ben, fake_atk]), \
             mock.patch.object(multi_attack_bench.time, "sleep"):
            # Pre-create lapis-events.jsonl so _activate_engine does not wait 10s
            (runs_ok / "multi5-pps50000-lapis-v5-twotier").mkdir(parents=True)
            (runs_ok / "multi5-pps50000-lapis-v5-twotier" / "lapis-events.jsonl").write_text("")
            summary = multi_attack_bench.run_one(
                cfg, "lapis-v5-twotier", 50000, 30, runs_ok,
                warmup_s=25.0, max_warmup_s=60.0, ip_mode="shared24", runner=r_ok,
            )
        self.assertTrue(summary["ml_ready_gate_ok"])
        self.assertEqual(summary["warmup_ml_ready"], 1)
        self.assertEqual(summary["warmup_pop_ready_obs"], 144)
        self.assertIn("warmup_actual_s", summary)
        self.assertTrue((runs_ok / "multi5-pps50000-lapis-v5-twotier" / "warmup-ext-job.json").exists())
        self.assertEqual(stop_mock.call_count, 1)
        benign_commands = [
            cmd for cmd in r_ok.calls
            if "node1_gen.py" in cmd and " benign " in f" {cmd} "
        ]
        self.assertTrue(benign_commands)
        self.assertTrue(all("--benign-cfg" in cmd for cmd in benign_commands))
        lapis_calls = [c for c in r_ok.calls if "/tmp/lapis_run" in c]
        self.assertTrue(lapis_calls and "--seconds 110" in lapis_calls[0], f"unexpected lapis_run cmd: {lapis_calls}")

        # 3. Fail-closed gate persists summary.json with ml_ready_gate_ok=False before raising RuntimeError (multi_attack_bench + breaking_point)
        r_fail = FastRunner()
        runs_fail = self.tmp / "runs_fail"
        with mock.patch.object(multi_attack_bench, "_sample_v5_status", return_value={"v5_mode": "two-tier", "macro_engine": "r-plus", "ml_ready": 0, "pop_ready_obs": 88}), \
             mock.patch.object(breaking_point, "capture_ethtool_snapshot", return_value={}), \
             mock.patch.object(lc, "recover_between_passes"), \
             mock.patch.object(breaking_point, "_stop_proc"), \
             mock.patch.object(multi_attack_bench.subprocess, "Popen") as popen_mock:
            with self.assertRaises(RuntimeError):
                multi_attack_bench.run_one(
                    cfg, "lapis-v5-twotier", 50000, 30, runs_fail,
                    warmup_s=10.0, max_warmup_s=20.0, ip_mode="shared24", runner=r_fail,
                )
            popen_mock.assert_not_called()
        fail_sum = json.loads((runs_fail / "multi5-pps50000-lapis-v5-twotier" / "summary.json").read_text())
        self.assertFalse(fail_sum["ml_ready_gate_ok"])
        self.assertEqual(fail_sum["warmup_ml_ready"], 0)
        self.assertEqual(fail_sum["warmup_pop_ready_obs"], 88)
        self.assertIn("warmup_actual_s", fail_sum)

        r_bp_fail = FastRunner()
        runs_bp_fail = self.tmp / "runs_bp_fail"
        with mock.patch.object(breaking_point, "_sample_v5_status", return_value={"v5_mode": "two-tier", "macro_engine": "r-plus", "ml_ready": 0, "pop_ready_obs": 77}), \
             mock.patch.object(breaking_point, "capture_ethtool_snapshot", return_value={}), \
             mock.patch.object(lc, "recover_between_passes"), \
             mock.patch.object(breaking_point, "_stop_proc"), \
             mock.patch.object(breaking_point.subprocess, "Popen") as bp_popen_mock:
            with self.assertRaises(RuntimeError):
                breaking_point.run_one(
                    cfg, "lapis-v5-twotier", "mix", 50000, 30, runs_bp_fail,
                    warmup_s=10.0, max_warmup_s=20.0, ip_mode="shared24", runner=r_bp_fail,
                )
            bp_popen_mock.assert_not_called()
        bp_fail_sum = json.loads((runs_bp_fail / "bp-mix-shared24-30s-pps50000-lapis-v5-twotier" / "summary.json").read_text())
        self.assertFalse(bp_fail_sum["ml_ready_gate_ok"])
        self.assertEqual(bp_fail_sum["warmup_ml_ready"], 0)
        self.assertEqual(bp_fail_sum["warmup_pop_ready_obs"], 77)

        # 4. DryRunner does not hang or fail when ctl_sock is absent
        dry_lines = []
        dry = lc.DryRunner(out=dry_lines.append)
        with breaking_point._activate_defense(
            "lapis-v5-twotier", self.tmp / "dry_bp", "ens18", "ens20", dry,
            "/tmp/lapis.bpf.o", "/tmp/lapis_run", 60, ip_mode="disjoint",
        ):
            pass
        self.assertTrue(any("SET allow 0 198.18.0.0 255.255.0.0" in x for x in dry_lines))

        # 5. --resume rejects rows where ml_ready_gate_ok is False
        ma_resume_dir = self.tmp / "ma_resume"
        ma_resume_dir.mkdir(parents=True)
        (ma_resume_dir / "multi5_summary.json").write_text(json.dumps([
            {"run_id": "multi5-pps50000-none", "engine": "none", "target_pps": 50000,
             "raw_tx_packets": 1000, "n2_cpu_avg": 15.0, "n2_cpu_peak": 18.0,
             "benign_valid": True, "ml_ready_gate_ok": True,
             "benign": {"min_sr_pct": 100.0, "min_scheduled_sr_pct": 100.0, "min_submitted_sr_pct": 100.0,
                        "max_censored_p99_ms": 10.0, "max_p99_ms": 10.0, "max_p99_success_ms": 10.0}},
            {"run_id": "multi5-pps50000-lapis-v5-twotier", "engine": "lapis-v5-twotier", "target_pps": 50000,
             "raw_tx_packets": 1000, "n2_cpu_avg": 10.0, "n2_cpu_peak": 12.0,
             "benign_valid": True, "ml_ready_gate_ok": False,
             "benign": {"min_sr_pct": 100.0, "min_scheduled_sr_pct": 100.0, "min_submitted_sr_pct": 100.0,
                        "max_censored_p99_ms": 10.0, "max_p99_ms": 10.0, "max_p99_success_ms": 10.0}},
        ]))
        called_ma = []
        def fake_ma_run_one(cfg_, eng_, *a, **kw):
            called_ma.append(eng_)
            return {
                "run_id": f"multi5-pps50000-{eng_}", "engine": eng_, "target_pps": 50000,
                "repeat": 1, "seed": 1, "raw_tx_packets": 1000, "offered_l3_tx_pps": 50000.0,
                "rx_gap_pct": 0.0, "l3_attack_reduction_pct": 99.0, "dns_queries_tx": 0,
                "n2_cpu_avg": 10.0, "n2_cpu_peak": 12.0, "n3_cpu_pct": 2.0, "benign_degraded": False,
                "ml_ready_gate_ok": True, "lapis": None,
                "benign": {"min_sr_pct": 100.0, "min_scheduled_sr_pct": 100.0, "min_submitted_sr_pct": 100.0,
                           "max_censored_p95_ms": 5.0, "max_censored_p99_ms": 10.0, "max_p99_ms": 10.0, "max_p99_success_ms": 10.0},
            }
        with mock.patch.object(os, "geteuid", return_value=1000), \
             mock.patch.object(breaking_point, "TESTBED_LOCK_PATH", str(self.tmp / "lapis_testbed.lock")), \
             mock.patch.object(multi_attack_bench.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")), \
             mock.patch.object(breaking_point, "check_monitoring_stopped"), \
             mock.patch.object(multi_attack_bench, "_sync_node1_generator"), \
             mock.patch.object(lc, "validate_cfg", return_value=cfg), \
             mock.patch.object(multi_attack_bench, "run_one", side_effect=fake_ma_run_one):
            multi_attack_bench.main([
                "--engines", "none", "lapis-v5-twotier", "--pps", "50000", "--seconds", "10",
                "--runs-dir", str(ma_resume_dir), "--resume", "--isolated-confirmed",
            ])
        self.assertEqual(called_ma, ["lapis-two-tier-rule"])

        bp_resume_dir = self.tmp / "bp_resume"
        bp_resume_dir.mkdir(parents=True)
        (bp_resume_dir / "breaking_summary.json").write_text(json.dumps([
            {"run_id": "bp-mix-disjoint-30s-pps50000-none", "profile": "mix", "engine": "none", "target_pps": 50000,
             "tx_achieved_pps": 50000.0, "n2_cpu_avg": 15.0, "n2_cpu_peak": 18.0, "n2_softnet_drop_tot": 0,
             "benign_valid": True, "ml_ready_gate_ok": True,
             "benign": {"min_sr_pct": 100.0}},
            {"run_id": "bp-mix-disjoint-30s-pps50000-lapis-v5-twotier", "profile": "mix", "engine": "lapis-v5-twotier",
             "target_pps": 50000, "tx_achieved_pps": 50000.0, "n2_cpu_avg": 10.0, "n2_cpu_peak": 12.0,
             "n2_softnet_drop_tot": 0, "benign_valid": True, "ml_ready_gate_ok": False,
             "benign": {"min_sr_pct": 100.0}},
        ]))
        called_bp = []
        def fake_bp_run_one(cfg_, eng_, *a, **kw):
            called_bp.append(eng_)
            return {
                "run_id": f"bp-mix-disjoint-30s-pps50000-{eng_}", "profile": "mix", "engine": eng_, "target_pps": 50000,
                "repeat": 1, "tx_achieved_pps": 50000.0, "offered_l3_tx_pps": 50000.0,
                "rx_gap_pct": 0.0, "l3_attack_reduction_pct": 99.0, "n2_rx_drop_virtio_incl_xdp": 0,
                "n2_softnet_drop_tot": 0, "n2_cpu_avg": 10.0, "n2_cpu_peak": 12.0, "n3_cpu_pct": 2.0,
                "benign_degraded": False, "ml_ready_gate_ok": True,
                "benign": {"min_sr_pct": 100.0, "min_scheduled_sr_pct": 100.0, "min_submitted_sr_pct": 100.0,
                           "max_censored_p95_ms": 5.0, "max_censored_p99_ms": 10.0, "max_p99_ms": 10.0, "max_p99_success_ms": 10.0},
            }
        with mock.patch.object(os, "geteuid", return_value=1000), \
             mock.patch.object(breaking_point, "TESTBED_LOCK_PATH", str(self.tmp / "lapis_testbed.lock")), \
             mock.patch.object(breaking_point.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")), \
             mock.patch.object(breaking_point, "check_monitoring_stopped"), \
             mock.patch.object(breaking_point, "_sync_node1_burst_sender"), \
             mock.patch.object(lc, "validate_cfg", return_value=cfg), \
             mock.patch.object(breaking_point, "run_one", side_effect=fake_bp_run_one):
            breaking_point.main([
                "--engines", "none", "lapis-v5-twotier", "--pps-list", "50000", "--profile", "mix",
                "--ip-mode", "disjoint", "--seconds", "30", "--runs-dir", str(bp_resume_dir),
                "--resume", "--isolated-confirmed",
            ])
        self.assertEqual(called_bp, ["lapis-two-tier-rule"])

    def test_m3_campaign_runner_flags_detach_forwarding_and_protected_dirs(self):
        # 1. run_v5_final_campaigns.sh --detach --results-dir eval_results_v5_1 forwarding & path derivation
        res = subprocess.run(
            [
                "bash", str(ROOT / "experiments" / "benchmarks" / "runners" / "run_final_campaigns.sh"),
                "--dry-run", "--detach", "--results-dir", "experiments/results/final_eval_r1",
                "--skip-4b", "--min-warmup-s", "30", "--max-warmup-s", "75",
                "--require-ml-ready", "--engines", "none", "lapis-v5-twotier",
            ],
            cwd=str(ROOT), capture_output=True, text=True, check=True,
        )
        out = res.stdout
        self.assertIn(f"OUT_ROOT={ROOT / 'experiments/results/final_eval_r1'}", out)
        self.assertIn(f"OUT_4A={ROOT / 'experiments/results/final_eval_r1' / 'campaign_4a_50k_disjoint'}", out)
        self.assertIn(f"LOG={ROOT / 'experiments/results/final_eval_r1' / 'final_orchestrator.log'}", out)
        self.assertIn(f"PID_FILE={ROOT / 'experiments/results/final_eval_r1' / 'final_orchestrator.pid'}", out)
        self.assertIn("DRY_REEXEC:", out)
        self.assertIn("--results-dir", out)
        self.assertIn("--skip-4b", out)
        self.assertIn("--warmup-s 30", out)
        self.assertIn("--max-warmup-s 75", out)
        self.assertIn("--require-ml-ready", out)
        self.assertIn("--engines none lapis-v5-twotier", out)
        self.assertNotIn(f"{ROOT / 'experiments/results/final_eval'}/", out)

        # 2. Protected directories eval_results_v{2,4,5} are rejected
        for prot in ("experiments/results/pcap_calibration_fixtures", "experiments/results/macro_eval", "experiments/results/final_eval", "experiments/results/final_eval/sub"):
            bad = subprocess.run(
                ["bash", str(ROOT / "experiments" / "benchmarks" / "runners" / "run_final_campaigns.sh"), "--dry-run", "--results-dir", prot],
                cwd=str(ROOT), capture_output=True, text=True,
            )
            self.assertNotEqual(bad.returncode, 0, f"expected rejection for {prot}")
            self.assertIn("protected", bad.stderr.lower())

        # 3. run_multi_attack_10m.sh & run_breaking_point.sh --min-warmup-s / --max-warmup-s / --no-require-ml-ready forwarding
        for script in ("run_multi_attack_10m.sh", "run_breaking_point.sh"):
            for extra in (["--detach"], []):
                r = subprocess.run(
                    [
                        "bash", str(ROOT / "experiments" / "benchmarks" / "runners" / script),
                        "--dry-run", *extra, "--out-dir", str(self.tmp / "out"),
                        "--min-warmup-s", "20", "--max-warmup-s", "65", "--no-require-ml-ready",
                    ],
                    cwd=str(ROOT), capture_output=True, text=True, check=True,
                )
                self.assertIn("--warmup-s 20", r.stdout)
                self.assertIn("--max-warmup-s 65", r.stdout)
                self.assertIn("--no-require-ml-ready", r.stdout)

    def test_live_ablation_short_ctl_sock_with_deep_out_dir(self):
        from argparse import Namespace
        from experiments.benchmarks import live_ablation

        deep_run_dir = self.tmp / ("deep_segment_" * 10) / "phase3_live_ablation" / "s1_lowrate_pulsing__lapis-v5-twotier__r1_s8001"
        self.assertGreater(len(str(deep_run_dir)), 120)

        class AblationRunner(RecordingRunner):
            def __init__(self):
                super().__init__()
                self.popen_cmds = []

            def run(self, argv, timeout=120):
                cmd = " ".join(map(str, argv))
                self.calls.append(cmd)
                if "v5-status" in cmd:
                    return subprocess.CompletedProcess(
                        argv, 0, "OK v5_mode=two-tier macro_engine=r-plus ml_ready=1 pop_ready_obs=130", ""
                    )
                return subprocess.CompletedProcess(argv, 0, "", "")

            def popen(self, argv, stderr_path=None, stdout_path=None, cwd=None):
                self.popen_cmds.append(list(argv))
                self.calls.append(" ".join(map(str, argv)))
                p = mock.Mock()
                p.pid = 99999
                p.poll.return_value = 0
                p.wait.return_value = 0
                return p

            def sleep(self, seconds):
                pass

            def get(self, host, remote, local):
                Path(local).write_text(json.dumps({
                    "bots": {"count": 16, "total_tx_pkts": 100},
                    "benign": {"by_phase": {"sustain": {
                        "all_benign": {"attempted": 100, "sr_pct": 100.0, "censored_p95_ms": 5.0, "censored_p99_ms": 10.0},
                        "normal": {"sr_pct": 100.0},
                        "power_user": {"sr_pct": 100.0},
                    }}},
                }))
                return subprocess.CompletedProcess([], 0, "", "")

        runner = AblationRunner()
        cfg = {
            **self._fake_cfg(),
            "protected_ip": "192.168.20.3",
        }
        args = Namespace(
            dry_run=False,
            sustain_s=1,
            s3_sustain_s=1,
            recovery_s=0,
            min_warmup_s=0.0,
            max_warmup_s=1.0,
            s1_bot_pps=10,
            s2_bot_pps=10,
        )
        fake_cpu = {"total": 1000, "active": 100, "softirq": 10, "steal": 0}
        with mock.patch.object(live_ablation, "read_proc_stat", return_value=fake_cpu), \
             mock.patch.object(live_ablation, "_node3_reset_and_snap", return_value={"cpu": fake_cpu, "services": {}}):
            res = live_ablation._run_single(
                cfg, "s1_lowrate_pulsing", "lapis-v5-twotier", 1, 8001, args, deep_run_dir, runner
            )

        self.assertTrue(res["valid"], res)
        self.assertTrue((deep_run_dir / "result.json").is_file())
        lapis_cmds = [c for c in runner.popen_cmds if cfg["lapis_run"] in c]
        self.assertEqual(len(lapis_cmds), 1)
        ctl_sock = lapis_cmds[0][lapis_cmds[0].index("--control-socket") + 1]
        self.assertLess(len(ctl_sock), 100)
        self.assertTrue(ctl_sock.endswith("/ctl.sock"))
        self.assertFalse(Path(ctl_sock).parent.exists())

    def test_r3_twotier_warmup_engines_membership_and_gate(self):
        for eng in ("lapis-v5-twotier", "lapis-v5-shadow", "lapis-v5-twotier-hst", "lapis-v5-twotier-loda"):
            self.assertIn(eng, breaking_point.TWOTIER_WARMUP_ENGINES)

        class FastRunner(RecordingRunner):
            def sleep(self, seconds):
                pass

        cfg = self._fake_cfg()
        for eng in ("lapis-v5-twotier-hst", "lapis-v5-twotier-loda"):
            runs_ma = self.tmp / f"ma_{eng}"
            with mock.patch.object(multi_attack_bench, "_sample_v5_status", return_value={"v5_mode": "two-tier", "ml_ready": 0, "pop_ready_obs": 140}), \
                 mock.patch.object(breaking_point, "capture_ethtool_snapshot", return_value={}), \
                 mock.patch.object(lc, "recover_between_passes"), \
                 mock.patch.object(breaking_point, "_stop_proc"), \
                 mock.patch.object(multi_attack_bench.subprocess, "Popen") as popen_mock:
                with self.assertRaises(RuntimeError):
                    multi_attack_bench.run_one(
                        cfg, eng, 50000, 30, runs_ma,
                        warmup_s=10.0, max_warmup_s=20.0, ip_mode="shared24", runner=FastRunner(),
                    )
                popen_mock.assert_not_called()
            ma_sum = json.loads((runs_ma / f"multi5-pps50000-{eng}" / "summary.json").read_text())
            self.assertFalse(ma_sum["ml_ready_gate_ok"])

            runs_bp = self.tmp / f"bp_{eng}"
            with mock.patch.object(breaking_point, "_sample_v5_status", return_value={"v5_mode": "two-tier", "ml_ready": 0, "pop_ready_obs": 140}), \
                 mock.patch.object(breaking_point, "capture_ethtool_snapshot", return_value={}), \
                 mock.patch.object(lc, "recover_between_passes"), \
                 mock.patch.object(breaking_point, "_stop_proc"), \
                 mock.patch.object(breaking_point.subprocess, "Popen") as bp_popen_mock:
                with self.assertRaises(RuntimeError):
                    breaking_point.run_one(
                        cfg, eng, "mix", 50000, 30, runs_bp,
                        warmup_s=10.0, max_warmup_s=20.0, ip_mode="shared24", runner=FastRunner(),
                    )
                bp_popen_mock.assert_not_called()
            bp_sum = json.loads((runs_bp / f"bp-mix-shared24-30s-pps50000-{eng}" / "summary.json").read_text())
            self.assertFalse(bp_sum["ml_ready_gate_ok"])

    def test_r3_require_ml_ready_with_zero_warmup_or_no_benign(self):
        class FastRunner(RecordingRunner):
            def sleep(self, seconds):
                pass

        cfg = self._fake_cfg()
        # 1. Two-tier fails closed when require_ml_ready=True even with warmup_s=0 or with_benign=False
        for label, kw in (
            ("warmup0", {"with_benign": True, "warmup_s": 0.0}),
            ("nobenign", {"with_benign": False, "warmup_s": 10.0}),
        ):
            runs_ma = self.tmp / f"ma_req_{label}"
            with mock.patch.object(multi_attack_bench, "_sample_v5_status", return_value={"v5_mode": "two-tier", "ml_ready": 0, "pop_ready_obs": 0}), \
                 mock.patch.object(breaking_point, "capture_ethtool_snapshot", return_value={}), \
                 mock.patch.object(lc, "recover_between_passes"), \
                 mock.patch.object(breaking_point, "_stop_proc"), \
                 mock.patch.object(multi_attack_bench.subprocess, "Popen") as popen_mock:
                with self.assertRaises(RuntimeError):
                    multi_attack_bench.run_one(
                        cfg, "lapis-v5-twotier", 50000, 10, runs_ma,
                        require_ml_ready=True, ip_mode="shared24", runner=FastRunner(), **kw,
                    )
                popen_mock.assert_not_called()
            ma_sum = json.loads((runs_ma / "multi5-pps50000-lapis-v5-twotier" / "summary.json").read_text())
            self.assertFalse(ma_sum["ml_ready_gate_ok"])

            runs_bp = self.tmp / f"bp_req_{label}"
            with mock.patch.object(breaking_point, "_sample_v5_status", return_value={"v5_mode": "two-tier", "ml_ready": 0, "pop_ready_obs": 0}), \
                 mock.patch.object(breaking_point, "capture_ethtool_snapshot", return_value={}), \
                 mock.patch.object(lc, "recover_between_passes"), \
                 mock.patch.object(breaking_point, "_stop_proc"), \
                 mock.patch.object(breaking_point.subprocess, "Popen") as bp_popen_mock:
                with self.assertRaises(RuntimeError):
                    breaking_point.run_one(
                        cfg, "lapis-v5-twotier", "mix", 50000, 10, runs_bp,
                        require_ml_ready=True, ip_mode="shared24", runner=FastRunner(), **kw,
                    )
                bp_popen_mock.assert_not_called()
            bp_sum = json.loads((runs_bp / "bp-mix-shared24-10s-pps50000-lapis-v5-twotier" / "summary.json").read_text())
            self.assertFalse(bp_sum["ml_ready_gate_ok"])

        # 2. Non-twotier engines (lapis-v5-macro, none) do NOT fail when require_ml_ready=True with warmup_s=0 & with_benign=False
        def fake_get_ma(host, remote, local):
            p = Path(local)
            if p.name == "attack.json":
                p.write_text(json.dumps({"duration_s": 1.0, "raw_tx_packets": 100, "raw_achieved_pps": 100.0}))
            return subprocess.CompletedProcess([], 0, "", "")

        def fake_get_bp(host, remote, local):
            p = Path(local)
            if p.name == "blast.json":
                p.write_text(json.dumps({"duration_s": 1.0, "tx_packets": 100, "achieved_pps": 100.0}))
            return subprocess.CompletedProcess([], 0, "", "")

        for eng in ("lapis-v5-macro", "none"):
            fake_atk = mock.Mock()
            fake_atk.poll.return_value = 0
            fake_atk.returncode = 0
            fake_atk.communicate.return_value = ("", "")
            r_ma = FastRunner()
            r_ma.get = fake_get_ma
            runs_ma_ok = self.tmp / f"ma_non_tt_{eng}"
            (runs_ma_ok / f"multi5-pps50000-{eng}").mkdir(parents=True)
            (runs_ma_ok / f"multi5-pps50000-{eng}" / "lapis-events.jsonl").write_text("")
            with mock.patch.object(multi_attack_bench, "_sample_v5_status", return_value={"v5_mode": "macro-only", "ml_ready": 0, "pop_ready_obs": 0}), \
                 mock.patch.object(multi_attack_bench, "_sample_v5_sources", return_value=[]), \
                 mock.patch.object(breaking_point, "_node3_snapshot", return_value=None), \
                 mock.patch.object(breaking_point, "capture_ethtool_snapshot", return_value={}), \
                 mock.patch.object(lc, "recover_between_passes"), \
                 mock.patch.object(breaking_point, "_stop_proc"), \
                 mock.patch.object(multi_attack_bench.subprocess, "Popen", return_value=fake_atk), \
                 mock.patch.object(multi_attack_bench.time, "sleep"):
                row_ma = multi_attack_bench.run_one(
                    cfg, eng, 50000, 1, runs_ma_ok,
                    with_benign=False, warmup_s=0.0, require_ml_ready=True, ip_mode="shared24", runner=r_ma,
                )
            self.assertTrue(row_ma["ml_ready_gate_ok"])

            fake_blast = mock.Mock()
            fake_blast.poll.return_value = 0
            fake_blast.returncode = 0
            fake_blast.communicate.return_value = ("", "")
            r_bp = FastRunner()
            r_bp.get = fake_get_bp
            runs_bp_ok = self.tmp / f"bp_non_tt_{eng}"
            (runs_bp_ok / f"bp-mix-shared24-1s-pps50000-{eng}").mkdir(parents=True)
            (runs_bp_ok / f"bp-mix-shared24-1s-pps50000-{eng}" / "lapis-events.jsonl").write_text("")
            with mock.patch.object(breaking_point, "_sample_v5_status", return_value={"v5_mode": "macro-only", "ml_ready": 0, "pop_ready_obs": 0}), \
                 mock.patch.object(breaking_point, "_sample_v5_sources", return_value=[]), \
                 mock.patch.object(breaking_point, "_node3_snapshot", return_value=None), \
                 mock.patch.object(breaking_point, "capture_ethtool_snapshot", return_value={}), \
                 mock.patch.object(lc, "recover_between_passes"), \
                 mock.patch.object(breaking_point, "_stop_proc"), \
                 mock.patch.object(breaking_point.subprocess, "Popen", return_value=fake_blast), \
                 mock.patch.object(breaking_point.time, "sleep"):
                row_bp = breaking_point.run_one(
                    cfg, eng, "mix", 50000, 1, runs_bp_ok,
                    with_benign=False, warmup_s=0.0, require_ml_ready=True, ip_mode="shared24", runner=r_bp,
                )
            self.assertTrue(row_bp["ml_ready_gate_ok"])

    def test_r3_pop_ready_obs_below_128_fails_closed(self):
        class FastRunner(RecordingRunner):
            def sleep(self, seconds):
                pass

        cfg = self._fake_cfg()
        status = {"v5_mode": "two-tier", "macro_engine": "r-plus", "ml_ready": 1, "pop_ready_obs": 127}

        runs_ma = self.tmp / "ma_pop127"
        with mock.patch.object(multi_attack_bench, "_sample_v5_status", return_value=status), \
             mock.patch.object(breaking_point, "capture_ethtool_snapshot", return_value={}), \
             mock.patch.object(lc, "recover_between_passes"), \
             mock.patch.object(breaking_point, "_stop_proc"), \
             mock.patch.object(multi_attack_bench.subprocess, "Popen") as popen_mock:
            with self.assertRaises(RuntimeError):
                multi_attack_bench.run_one(
                    cfg, "lapis-v5-twotier", 50000, 30, runs_ma,
                    warmup_s=10.0, max_warmup_s=20.0, ip_mode="shared24", runner=FastRunner(),
                )
            popen_mock.assert_not_called()
        ma_sum = json.loads((runs_ma / "multi5-pps50000-lapis-v5-twotier" / "summary.json").read_text())
        self.assertFalse(ma_sum["ml_ready_gate_ok"])
        self.assertEqual(ma_sum["warmup_ml_ready"], 1)
        self.assertEqual(ma_sum["warmup_pop_ready_obs"], 127)

        runs_bp = self.tmp / "bp_pop127"
        with mock.patch.object(breaking_point, "_sample_v5_status", return_value=status), \
             mock.patch.object(breaking_point, "capture_ethtool_snapshot", return_value={}), \
             mock.patch.object(lc, "recover_between_passes"), \
             mock.patch.object(breaking_point, "_stop_proc"), \
             mock.patch.object(breaking_point.subprocess, "Popen") as bp_popen_mock:
            with self.assertRaises(RuntimeError):
                breaking_point.run_one(
                    cfg, "lapis-v5-twotier", "mix", 50000, 30, runs_bp,
                    warmup_s=10.0, max_warmup_s=20.0, ip_mode="shared24", runner=FastRunner(),
                )
            bp_popen_mock.assert_not_called()
        bp_sum = json.loads((runs_bp / "bp-mix-shared24-30s-pps50000-lapis-v5-twotier" / "summary.json").read_text())
        self.assertFalse(bp_sum["ml_ready_gate_ok"])
        self.assertEqual(bp_sum["warmup_ml_ready"], 1)
        self.assertEqual(bp_sum["warmup_pop_ready_obs"], 127)

    def test_r3_resume_legacy_rows_per_run_summary_and_no_resume(self):
        cfg = self._fake_cfg()
        ben_ok = {
            "min_sr_pct": 100.0, "min_scheduled_sr_pct": 100.0, "min_submitted_sr_pct": 100.0,
            "max_censored_p95_ms": 5.0, "max_censored_p99_ms": 10.0, "max_p99_ms": 10.0, "max_p99_success_ms": 10.0,
        }

        # --- A. multi_attack_bench --resume ---
        # Legacy rows missing ml_ready_gate_ok:
        #   - lapis-v5-twotier: ml_ready=0 -> reject
        #   - lapis-v5-twotier-hst: ml_ready=1, pop_ready_obs=127 -> reject
        #   - lapis-v5-twotier-loda: ml_ready=1, pop_ready_obs=128 -> accept
        # Stale top-level True overridden by per-run summary.json False:
        #   - lapis-v5-shadow -> reject
        ma_dir = self.tmp / "ma_r3_resume"
        ma_dir.mkdir(parents=True)
        (ma_dir / "multi5-pps50000-lapis-v5-shadow").mkdir(parents=True)
        (ma_dir / "multi5-pps50000-lapis-v5-shadow" / "summary.json").write_text(json.dumps({"ml_ready_gate_ok": False}))
        (ma_dir / "multi5_summary.json").write_text(json.dumps([
            {"run_id": "multi5-pps50000-lapis-v5-twotier", "engine": "lapis-v5-twotier", "target_pps": 50000,
             "raw_tx_packets": 1000, "n2_cpu_avg": 10.0, "n2_cpu_peak": 12.0, "benign_valid": True,
             "warmup_ml_ready": 0, "warmup_pop_ready_obs": 140, "benign": ben_ok},
            {"run_id": "multi5-pps50000-lapis-v5-twotier-hst", "engine": "lapis-v5-twotier-hst", "target_pps": 50000,
             "raw_tx_packets": 1000, "n2_cpu_avg": 10.0, "n2_cpu_peak": 12.0, "benign_valid": True,
             "warmup_ml_ready": 1, "warmup_pop_ready_obs": 127, "benign": ben_ok},
            {"run_id": "multi5-pps50000-lapis-v5-twotier-loda", "engine": "lapis-v5-twotier-loda", "target_pps": 50000,
             "raw_tx_packets": 1000, "n2_cpu_avg": 10.0, "n2_cpu_peak": 12.0, "benign_valid": True,
             "warmup_ml_ready": 1, "warmup_pop_ready_obs": 128, "benign": ben_ok},
            {"run_id": "multi5-pps50000-lapis-v5-shadow", "engine": "lapis-v5-shadow", "target_pps": 50000,
             "raw_tx_packets": 1000, "n2_cpu_avg": 10.0, "n2_cpu_peak": 12.0, "benign_valid": True,
             "ml_ready_gate_ok": True, "benign": ben_ok},
            {"run_id": "multi5-pps100000-none", "engine": "none", "target_pps": 100000,
             "raw_tx_packets": 1000, "n2_cpu_avg": 10.0, "n2_cpu_peak": 12.0, "benign_valid": True,
             "ml_ready_gate_ok": True, "benign": ben_ok},
        ]))

        called_ma = []
        def fake_ma_run_one(cfg_, eng_, pps_, *a, **kw):
            called_ma.append(eng_)
            return {
                "run_id": f"multi5-pps{pps_}-{eng_}", "engine": eng_, "target_pps": pps_,
                "repeat": 1, "seed": 1, "raw_tx_packets": 1000, "offered_l3_tx_pps": float(pps_),
                "rx_gap_pct": 0.0, "l3_attack_reduction_pct": 99.0, "dns_queries_tx": 0,
                "n2_cpu_avg": 10.0, "n2_cpu_peak": 12.0, "n3_cpu_pct": 2.0, "benign_degraded": False,
                "ml_ready_gate_ok": True, "lapis": None, "benign": ben_ok,
            }

        with mock.patch.object(os, "geteuid", return_value=1000), \
             mock.patch.object(breaking_point, "TESTBED_LOCK_PATH", str(self.tmp / "lapis_testbed.lock")), \
             mock.patch.object(multi_attack_bench.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")), \
             mock.patch.object(breaking_point, "check_monitoring_stopped"), \
             mock.patch.object(multi_attack_bench, "_sync_node1_generator"), \
             mock.patch.object(lc, "validate_cfg", return_value=cfg), \
             mock.patch.object(multi_attack_bench, "run_one", side_effect=fake_ma_run_one):
            multi_attack_bench.main([
                "--engines", "lapis-v5-twotier", "lapis-v5-twotier-hst", "lapis-v5-twotier-loda", "lapis-v5-shadow",
                "--pps", "50000", "--seconds", "10", "--warmup-s", "25",
                "--runs-dir", str(ma_dir), "--resume", "--isolated-confirmed",
            ])
        self.assertEqual(called_ma, ["lapis-two-tier-rule", "lapis-two-tier-hst", "lapis-shadow-rule"])

        # Running WITHOUT --resume must NOT skip or merge prior rows
        called_ma_nores = []
        def fake_ma_run_one_nores(cfg_, eng_, pps_, *a, **kw):
            called_ma_nores.append(eng_)
            return {
                "run_id": f"multi5-pps{pps_}-{eng_}", "engine": eng_, "target_pps": pps_,
                "repeat": 1, "seed": 1, "raw_tx_packets": 1000, "offered_l3_tx_pps": float(pps_),
                "rx_gap_pct": 0.0, "l3_attack_reduction_pct": 0.0, "dns_queries_tx": 0,
                "n2_cpu_avg": 10.0, "n2_cpu_peak": 12.0, "n3_cpu_pct": 2.0, "benign_degraded": False,
                "ml_ready_gate_ok": True, "lapis": None, "benign": ben_ok,
            }

        with mock.patch.object(os, "geteuid", return_value=1000), \
             mock.patch.object(breaking_point, "TESTBED_LOCK_PATH", str(self.tmp / "lapis_testbed.lock")), \
             mock.patch.object(multi_attack_bench.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")), \
             mock.patch.object(breaking_point, "check_monitoring_stopped"), \
             mock.patch.object(multi_attack_bench, "_sync_node1_generator"), \
             mock.patch.object(lc, "validate_cfg", return_value=cfg), \
             mock.patch.object(multi_attack_bench, "run_one", side_effect=fake_ma_run_one_nores):
            multi_attack_bench.main([
                "--engines", "none", "--pps", "50000", "--seconds", "10",
                "--runs-dir", str(ma_dir), "--isolated-confirmed",
            ])
        self.assertEqual(called_ma_nores, ["none"])
        ma_nores_rows = json.loads((ma_dir / "multi5_summary.json").read_text())
        self.assertEqual([r["run_id"] for r in ma_nores_rows], ["multi5-pps50000-none"])

        # --- B. breaking_point --resume ---
        bp_dir = self.tmp / "bp_r3_resume"
        bp_dir.mkdir(parents=True)
        (bp_dir / "bp-mix-disjoint-30s-pps50000-lapis-v5-shadow").mkdir(parents=True)
        (bp_dir / "bp-mix-disjoint-30s-pps50000-lapis-v5-shadow" / "summary.json").write_text(json.dumps({"ml_ready_gate_ok": False}))
        (bp_dir / "breaking_summary.json").write_text(json.dumps([
            {"run_id": "bp-mix-disjoint-30s-pps50000-lapis-v5-twotier", "profile": "mix", "engine": "lapis-v5-twotier",
             "target_pps": 50000, "tx_achieved_pps": 50000.0, "n2_cpu_avg": 10.0, "n2_cpu_peak": 12.0,
             "n2_softnet_drop_tot": 0, "benign_valid": True,
             "warmup_ml_ready": 0, "warmup_pop_ready_obs": 140, "benign": ben_ok},
            {"run_id": "bp-mix-disjoint-30s-pps50000-lapis-v5-twotier-hst", "profile": "mix", "engine": "lapis-v5-twotier-hst",
             "target_pps": 50000, "tx_achieved_pps": 50000.0, "n2_cpu_avg": 10.0, "n2_cpu_peak": 12.0,
             "n2_softnet_drop_tot": 0, "benign_valid": True,
             "warmup_ml_ready": 1, "warmup_pop_ready_obs": 127, "benign": ben_ok},
            {"run_id": "bp-mix-disjoint-30s-pps50000-lapis-v5-twotier-loda", "profile": "mix", "engine": "lapis-v5-twotier-loda",
             "target_pps": 50000, "tx_achieved_pps": 50000.0, "n2_cpu_avg": 10.0, "n2_cpu_peak": 12.0,
             "n2_softnet_drop_tot": 0, "benign_valid": True,
             "warmup_ml_ready": 1, "warmup_pop_ready_obs": 128, "benign": ben_ok},
            {"run_id": "bp-mix-disjoint-30s-pps50000-lapis-v5-shadow", "profile": "mix", "engine": "lapis-v5-shadow",
             "target_pps": 50000, "tx_achieved_pps": 50000.0, "n2_cpu_avg": 10.0, "n2_cpu_peak": 12.0,
             "n2_softnet_drop_tot": 0, "benign_valid": True, "ml_ready_gate_ok": True, "benign": ben_ok},
            {"run_id": "bp-mix-disjoint-30s-pps100000-none", "profile": "mix", "engine": "none",
             "target_pps": 100000, "tx_achieved_pps": 100000.0, "n2_cpu_avg": 10.0, "n2_cpu_peak": 12.0,
             "n2_softnet_drop_tot": 0, "benign_valid": True, "ml_ready_gate_ok": True, "benign": ben_ok},
        ]))

        called_bp = []
        def fake_bp_run_one(cfg_, eng_, prof_, pps_, *a, **kw):
            called_bp.append(eng_)
            return {
                "run_id": f"bp-{prof_}-disjoint-30s-pps{pps_}-{eng_}", "profile": prof_, "engine": eng_, "target_pps": pps_,
                "repeat": 1, "tx_achieved_pps": float(pps_), "offered_l3_tx_pps": float(pps_),
                "rx_gap_pct": 0.0, "l3_attack_reduction_pct": 99.0, "n2_rx_drop_virtio_incl_xdp": 0,
                "n2_softnet_drop_tot": 0, "n2_cpu_avg": 10.0, "n2_cpu_peak": 12.0, "n3_cpu_pct": 2.0,
                "benign_degraded": False, "ml_ready_gate_ok": True, "benign": ben_ok,
            }

        with mock.patch.object(os, "geteuid", return_value=1000), \
             mock.patch.object(breaking_point, "TESTBED_LOCK_PATH", str(self.tmp / "lapis_testbed.lock")), \
             mock.patch.object(breaking_point.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")), \
             mock.patch.object(breaking_point, "check_monitoring_stopped"), \
             mock.patch.object(breaking_point, "_sync_node1_burst_sender"), \
             mock.patch.object(lc, "validate_cfg", return_value=cfg), \
             mock.patch.object(breaking_point, "run_one", side_effect=fake_bp_run_one):
            breaking_point.main([
                "--engines", "lapis-v5-twotier", "lapis-v5-twotier-hst", "lapis-v5-twotier-loda", "lapis-v5-shadow",
                "--pps-list", "50000", "--profile", "mix", "--ip-mode", "disjoint",
                "--seconds", "30", "--warmup-s", "25", "--runs-dir", str(bp_dir),
                "--resume", "--isolated-confirmed",
            ])
        self.assertEqual(called_bp, ["lapis-two-tier-rule", "lapis-two-tier-hst", "lapis-shadow-rule"])

        # Running WITHOUT --resume must NOT skip or merge prior rows
        called_bp_nores = []
        def fake_bp_run_one_nores(cfg_, eng_, prof_, pps_, *a, **kw):
            called_bp_nores.append(eng_)
            return {
                "run_id": f"bp-{prof_}-disjoint-30s-pps{pps_}-{eng_}", "profile": prof_, "engine": eng_, "target_pps": pps_,
                "repeat": 1, "tx_achieved_pps": float(pps_), "offered_l3_tx_pps": float(pps_),
                "rx_gap_pct": 0.0, "l3_attack_reduction_pct": 0.0, "n2_rx_drop_virtio_incl_xdp": 0,
                "n2_softnet_drop_tot": 0, "n2_cpu_avg": 10.0, "n2_cpu_peak": 12.0, "n3_cpu_pct": 2.0,
                "benign_degraded": False, "ml_ready_gate_ok": True, "benign": ben_ok,
            }

        with mock.patch.object(os, "geteuid", return_value=1000), \
             mock.patch.object(breaking_point, "TESTBED_LOCK_PATH", str(self.tmp / "lapis_testbed.lock")), \
             mock.patch.object(breaking_point.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")), \
             mock.patch.object(breaking_point, "check_monitoring_stopped"), \
             mock.patch.object(breaking_point, "_sync_node1_burst_sender"), \
             mock.patch.object(lc, "validate_cfg", return_value=cfg), \
             mock.patch.object(breaking_point, "run_one", side_effect=fake_bp_run_one_nores):
            breaking_point.main([
                "--engines", "none", "--pps-list", "50000", "--profile", "mix", "--ip-mode", "disjoint",
                "--seconds", "30", "--runs-dir", str(bp_dir), "--isolated-confirmed",
            ])
        self.assertEqual(called_bp_nores, ["none"])
        bp_nores_rows = json.loads((bp_dir / "breaking_summary.json").read_text())
        self.assertEqual([r["run_id"] for r in bp_nores_rows], ["bp-mix-disjoint-30s-pps50000-none"])


if __name__ == "__main__":
    unittest.main()


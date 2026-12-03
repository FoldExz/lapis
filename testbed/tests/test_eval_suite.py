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

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "testbed" / "node2"))
sys.path.insert(0, str(ROOT / "testbed" / "common"))

from eval_suite import baselines, breaking_point, compare_baselines, multi_attack_bench, summarize_enforce, sweep_runner  # noqa: E402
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
        from eval_suite.host_2vm_security_scenarios import evaluate_security_scenario_gates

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
        sys.path.insert(0, str(ROOT / "testbed" / "node3"))
        import node3_service
        st_path = self.tmp / "node3_state.json"
        node3_service._write_state_file(st_path, {"ok": True})
        self.assertEqual(st_path.stat().st_mode & 0o777, 0o644)


if __name__ == "__main__":
    unittest.main()


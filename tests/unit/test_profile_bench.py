#!/usr/bin/env python3
"""Unit tests for sustained multi-source benchmark metric separation, BPF parsers, and profile comparison."""

import csv
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "experiments" / "benchmarks" / "micro"))
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "common"))
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "node1"))
sys.path.insert(0, str(ROOT))

import frames  # noqa: E402
import multi_attack_gen as mag  # noqa: E402
import target_bench_live as tbl  # noqa: E402
from experiments.benchmarks import baselines  # noqa: E402
from experiments.benchmarks import compare_profiles_bench as cpb  # noqa: E402
from experiments.benchmarks import compare_host_2vm as ch2  # noqa: E402
from experiments.benchmarks import host_2vm_security_scenarios as hss  # noqa: E402


class TestBpfMapParsers(unittest.TestCase):
    def test_parse_verdict_dump_formatted_and_hex(self):
        formatted_dump = [
            {"formatted": {"key": 1, "values": [{"cpu": 0, "value": 100}, {"cpu": 1, "value": 50}]}},
            {"formatted": {"key": 2, "values": [{"cpu": 0, "value": 200}, {"cpu": 1, "value": 25}]}},
            {"formatted": {"key": 3, "values": [{"cpu": 0, "value": 300}]}},
        ]
        res = tbl.parse_verdict_dump(formatted_dump)
        self.assertEqual(res, {"rx": 675, "aborted": 0, "drop": 150, "pass": 225, "tx": 300, "redirect": 0})

        def u64_hex(n):
            return [f"0x{b:02x}" for b in struct.pack("<Q", n)]

        def u32_hex(n):
            return [f"0x{b:02x}" for b in struct.pack("<I", n)]

        hex_dump = [
            {"key": u32_hex(1), "values": [{"cpu": 0, "value": u64_hex(40)}, {"cpu": 1, "value": u64_hex(10)}]},
            {"key": u32_hex(2), "values": [{"cpu": 0, "value": u64_hex(120)}]},
            {"key": u32_hex(3), "values": [{"cpu": 0, "value": u64_hex(80)}]},
        ]
        res_hex = tbl.parse_verdict_dump(hex_dump)
        self.assertEqual(res_hex, {"rx": 250, "aborted": 0, "drop": 50, "pass": 120, "tx": 80, "redirect": 0})

    def test_parse_why_lookup_formatted_and_hex(self):
        n_slots = len(tbl.CLS_NAMES) * len(tbl.WHY_NAMES)
        cpu0 = [0] * n_slots
        cpu1 = [0] * n_slots
        tcp_base = tbl.CLS_NAMES.index("tcp") * len(tbl.WHY_NAMES)
        cpu0[tcp_base + tbl.WHY_NAMES.index("W_CHALLENGE_TX")] = 500
        cpu1[tcp_base + tbl.WHY_NAMES.index("W_CHALLENGE_TX")] = 250
        cpu0[tcp_base + tbl.WHY_NAMES.index("W_CHALLENGE_OK")] = 32
        cpu1[tcp_base + tbl.WHY_NAMES.index("W_DROP_BLOCKED")] = 118

        formatted = {"formatted": {"values": [{"cpu": 0, "value": {"c": cpu0}}, {"cpu": 1, "value": {"c": cpu1}}]}}
        parsed = tbl.parse_why_lookup(formatted)
        self.assertEqual(parsed["tcp"]["W_CHALLENGE_TX"], 750)
        self.assertEqual(parsed["tcp"]["W_CHALLENGE_OK"], 32)
        self.assertEqual(parsed["tcp"]["W_DROP_BLOCKED"], 118)

        raw_bytes = struct.pack(f"<{n_slots}Q", *cpu0)
        raw_lookup = {"values": [{"cpu": 0, "value": [f"0x{b:02x}" for b in raw_bytes]}]}
        parsed_raw = tbl.parse_why_lookup(raw_lookup)
        self.assertEqual(parsed_raw["tcp"]["W_CHALLENGE_TX"], 500)
        self.assertEqual(parsed_raw["tcp"]["W_CHALLENGE_OK"], 32)

    def test_parse_verified_dump_formatted_and_hex(self):
        src_be = struct.unpack("=I", socket.inet_aton("198.20.10.10"))[0]
        dst_be = struct.unpack("=I", socket.inet_aton("192.168.10.3"))[0]
        skey_id = (dst_be << 32) | src_be
        dump = [
            {
                "formatted": {
                    "key": {"id": skey_id, "cls": 2, "pad": 19002},
                    "value": {"exp_ns": 123456789000},
                }
            },
            {
                "key": [f"0x{b:02x}" for b in struct.pack("<QII", (dst_be << 32) | struct.unpack("=I", socket.inet_aton("198.21.11.10"))[0], 2, 19002)],
                "value": [f"0x{b:02x}" for b in struct.pack("<Q16s", 987654321000, b"\x00" * 16)],
            },
            {
                "formatted": {
                    "key": {"id": skey_id, "cls": 3, "pad": 19002},  # UDP, must be ignored
                    "value": {"exp_ns": 999},
                }
            },
        ]
        grants = tbl.parse_verified_dump(dump, dst_ip="192.168.10.3", dport=19002)
        self.assertEqual(grants, {"198.20.10.10": 123456789000, "198.21.11.10": 987654321000})


class TestMetricsAndGates(unittest.TestCase):
    def _sample_summary(self, *, legit_ok=True, false_drop=False, ver_p99=12.0,
                        rechal_renewed=10, chal_ok=48, attack_app_conns=0):
        verified_ips = [f"198.20.{10 + i}.10" for i in range(12)]
        challenge_ips = [f"198.21.{10 + i}.10" for i in range(32)]
        legit_rows = []
        for i, ip in enumerate(verified_ips):
            legit_rows.append({
                "phase": "baseline", "peer_group": "verified", "tx_class": "baseline_verified",
                "src_ip": ip, "rtt_ms": 0.4, "ok": True,
            })
            legit_rows.append({
                "phase": "attack", "peer_group": "verified", "tx_class": "verified_steady",
                "src_ip": ip, "rtt_ms": ver_p99 if i == 0 else 0.6,
                "ok": not (false_drop and i == 0),
                "error": "timeout" if (false_drop and i == 0) else "",
            })
            if i < rechal_renewed:
                legit_rows.append({
                    "phase": "attack", "peer_group": "verified", "tx_class": "rechallenge_post_ttl",
                    "src_ip": ip, "rtt_ms": 1005.0, "ok": True,
                })
        for i, ip in enumerate(challenge_ips):
            legit_rows.append({
                "phase": "attack", "peer_group": "challenge", "tx_class": "initial_challenge",
                "src_ip": ip, "rtt_ms": 1002.0, "ok": legit_ok or i > 0,
                "error": "" if (legit_ok or i > 0) else "timeout",
            })

        diff_baseline = {
            "elapsed_s": 2.0,
            "verdict_delta": {"rx": 120, "aborted": 0, "drop": 0, "pass": 120, "tx": 0, "redirect": 0},
            "why_delta": {"tcp": {"W_PASS_BUDGET": 12, "W_PASS_VERIFIED": 108}},
            "laphost_delta": {"rx_packets": 120, "tx_packets": 100, "rx_dropped": 0, "tx_dropped": 0},
            "lappeer_delta": {"rx_packets": 100, "tx_packets": 120, "rx_dropped": 0, "tx_dropped": 0},
        }
        diff_attack = {
            "elapsed_s": 35.0,
            "verdict_delta": {"rx": 100600, "aborted": 0, "drop": 30000 + chal_ok, "pass": 600, "tx": 70000, "redirect": 0},
            "why_delta": {
                "tcp": {
                    "W_DROP_BLOCKED": 29500,
                    "W_DROP_L3": 500,
                    "W_CHALLENGE_OK": chal_ok,
                    "W_CHALLENGE_TX": 70000,
                    "W_PASS_VERIFIED": 600,
                }
            },
            "laphost_delta": {"rx_packets": 100600, "tx_packets": 500, "rx_dropped": 0, "tx_dropped": 0},
            "lappeer_delta": {"rx_packets": 500, "tx_packets": 100600, "rx_dropped": 0, "tx_dropped": 0},
        }
        atk_gen = {"attack_pkts_sent": 100000, "hh_syns_sent": 30000, "rot_syns_sent": 70000}
        echo_stats = {"accepted_by_group": {"verified_subnet": 24, "challenge_subnet": 32, "attack_subnet": attack_app_conns, "other": 0}}
        metrics = tbl.build_separated_metrics(atk_gen, diff_baseline, diff_attack, legit_rows, echo_stats)

        exp_hist = {ip: [10_000_000_000, 21_000_000_000] if i < rechal_renewed else [10_000_000_000]
                    for i, ip in enumerate(verified_ips)}
        rechal_proof = tbl.build_rechallenge_proof(
            verified_ips=verified_ips, challenge_ips=challenge_ips,
            exp_ns_history=exp_hist, legit_rows=legit_rows,
            grant_ttl=10, challenge_ok_total=chal_ok,
        )
        return {
            "profile": "demo",
            "params": {"seed": 202601},
            "metrics": metrics,
            "rechallenge_proof": rechal_proof,
        }

    def test_separated_metrics_and_drop_accounting(self):
        summary = self._sample_summary()
        m = summary["metrics"]
        atk_v = m["xdp_verdict_breakdown"]["attack_phase"]
        self.assertEqual(atk_v["drop_accounting"]["policy_drops_total"], 30000)
        self.assertEqual(atk_v["drop_accounting"]["challenge_rst_absorbed"], 48)
        self.assertEqual(atk_v["drop_accounting"]["accounting_gap"], 0)
        # Legitimate challenge attempts (32 initial + 10 rechallenge = 42) excluded from attack_challenges_tx_est
        self.assertEqual(m["non_legit_mitigation"]["legit_challenge_attempts_excluded"], 42)
        self.assertEqual(m["non_legit_mitigation"]["attack_challenges_tx_est"], 70000 - 42)
        self.assertEqual(m["non_legit_mitigation"]["attack_mitigation_ratio_pct"], 99.958)

    def test_run_gates_pass_and_failures(self):
        thresholds = {
            "min_legit_sr_pct": 99.5,
            "max_verified_p99_ms": 50.0,
            "max_verified_false_drop_pct": 0.0,
            "min_attack_mitigation_pct": 95.0,
            "max_attack_app_conns": 0,
            "min_rechallenge_ratio": 0.5,
        }
        ok_summary = self._sample_summary()
        ev_ok = tbl.evaluate_run_gates(ok_summary, thresholds)
        self.assertEqual(ev_ok["status"], "LULUS")
        self.assertTrue(ev_ok["passed"])

        for bad_kwargs, expected_failed_gate in (
            ({"false_drop": True}, "verified_peer_false_drop"),
            ({"ver_p99": 75.0}, "verified_peer_p99_ms"),
            ({"rechal_renewed": 0, "chal_ok": 32}, "grant_expiry_bpf_rechallenge_proven"),
            ({"attack_app_conns": 2}, "attack_app_connections_admitted"),
            ({"legit_ok": False}, "legit_overall_success_rate"),
        ):
            bad_s = self._sample_summary(**bad_kwargs)
            ev_bad = tbl.evaluate_run_gates(bad_s, thresholds)
            self.assertEqual(ev_bad["status"], "GAGAL")
            failed_names = {g["name"] for g in ev_bad["gates"] if not g["passed"]}
            self.assertIn(expected_failed_gate, failed_names)

    def test_cross_run_aggregation_and_paired_delta(self):
        thresholds = {
            "min_legit_sr_pct": 99.5,
            "max_verified_p99_ms": 50.0,
            "max_verified_false_drop_pct": 0.0,
            "min_attack_mitigation_pct": 95.0,
            "max_attack_app_conns": 0,
            "min_rechallenge_ratio": 0.5,
        }
        demo_runs = []
        prod_runs = []
        for idx, p99_d, p99_p in ((1, 8.0, 6.0), (2, 10.0, 7.0), (3, 12.0, 8.0)):
            sd = self._sample_summary(ver_p99=p99_d)
            sd["profile"] = "demo"
            sd["params"]["seed"] = 202600 + idx
            sd["evaluation"] = tbl.evaluate_run_gates(sd, thresholds)
            demo_runs.append(sd)

            sp = self._sample_summary(ver_p99=p99_p)
            sp["profile"] = "production"
            sp["params"]["seed"] = 202600 + idx
            sp["evaluation"] = tbl.evaluate_run_gates(sp, thresholds)
            prod_runs.append(sp)

        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "raw_transactions.csv"
            with csv_path.open("w", newline="") as fh:
                w = csv.DictWriter(fh, fieldnames=["phase", "tx_class", "rtt_ms", "ok"])
                w.writeheader()
                for v in (1.0, 2.0, 3.0, 10.0):
                    w.writerow({"phase": "attack", "tx_class": "verified_steady", "rtt_ms": v, "ok": "True"})
            pooled = cpb.load_pooled_rtts_from_csv([csv_path])
            agg_d = cpb.aggregate_profile_runs("demo", demo_runs, pooled)
            agg_p = cpb.aggregate_profile_runs("production", prod_runs, pooled)

        expected_d_mean = round(sum(s["metrics"]["legit_traffic"]["attack_verified_steady"]["latency_ms"]["p99_ms"] for s in demo_runs) / 3.0, 3)
        expected_p_mean = round(sum(s["metrics"]["legit_traffic"]["attack_verified_steady"]["latency_ms"]["p99_ms"] for s in prod_runs) / 3.0, 3)
        self.assertEqual(agg_d["run_level_stats"]["verified_p99_ms"]["mean"], expected_d_mean)
        self.assertEqual(agg_p["run_level_stats"]["verified_p99_ms"]["mean"], expected_p_mean)
        self.assertEqual(agg_d["pooled_transaction_latency_ms"]["verified_steady"]["count"], 4)

        ev_d = cpb.evaluate_comparison_gates(agg_d, thresholds)
        ev_p = cpb.evaluate_comparison_gates(agg_p, thresholds)
        self.assertEqual(ev_d["status"], "LULUS")
        self.assertEqual(ev_p["status"], "LULUS")

        paired = cpb.compute_paired_delta(agg_d, agg_p)
        self.assertAlmostEqual(
            paired["delta_production_minus_demo"]["verified_p99_ms"]["mean"],
            round(expected_p_mean - expected_d_mean, 3),
            places=2,
        )


class TestHost2VmAndMultiAttackGen(unittest.TestCase):
    def test_host_detach_checks_daemon_socket_with_sudo(self):
        with tempfile.TemporaryDirectory() as tmp:
            demo_build = Path(tmp)
            (demo_build / "lapisctl").touch()
            commands = []

            def fake_run(cmd, **kwargs):
                commands.append(cmd)
                return subprocess.CompletedProcess(cmd, 0)

            with mock.patch.object(ch2.subprocess, "run", side_effect=fake_run), \
                 mock.patch.object(ch2.time, "sleep"):
                ch2._detach_existing_xdp("ens18", "ens20", demo_build)

            self.assertEqual(commands[0], ["sudo", "-n", "test", "-S", "/run/lapis/lapisd.sock"])
            self.assertEqual(
                commands[1],
                ["sudo", "-n", str(demo_build / "lapisctl"), "--socket", "/run/lapis/lapisd.sock", "DETACH"],
            )
    def test_validate_victim_ip_and_dns_direct_frame(self):
        self.assertEqual(mag.validate_victim_ip("192.168.20.3"), "192.168.20.3")
        self.assertEqual(mag.validate_victim_ip("192.168.10.2"), "192.168.10.2")
        with self.assertRaises(ValueError):
            mag.validate_victim_ip("8.8.8.8")

        import random
        rng = random.Random(123)
        prof = mag.sample_morph_profile(rng, mag.SAFE_LAB_IPS, epoch_idx=0, include_dns_direct=True)
        self.assertEqual(set(prof["class_weights"].keys()), set(mag.ALL_FIVE_CLASSES))
        pkt = mag.build_dns_response_frame(
            rng, b"\x02\x11\x22\x33\x44\x55", b"\xbc\x24\x11\x62\x80\x25",
            "198.18.0.2", prof, dst_ip="192.168.10.2",
        )
        self.assertEqual(pkt[12:15], b"\x08\x00\x45")
        self.assertEqual(pkt[23], 17)
        self.assertEqual(socket.inet_ntoa(pkt[26:30]), "198.18.0.2")
        self.assertEqual(socket.inet_ntoa(pkt[30:34]), "192.168.10.2")
        self.assertEqual(frames.checksum(pkt[14:34]), 0)
        sport, dport = struct.unpack_from("!HH", pkt, 34)
        self.assertEqual(sport, 53)
        self.assertGreaterEqual(dport, 1024)

    def test_host_2vm_gates_pass_and_failure(self):
        base_summary = {
            "params": {"verified_peers": 16, "challenge_peers": 32},
            "timestamps": {"tcp_attack_mode_ratio": 1.0},
            "benign_7proto": {
                "baseline": {"authenticated_latency_ms": {"p95_ms": 10.0}},
                "sustain": {"authenticated_sr_pct": 99.8, "authenticated_latency_ms": {"p95_ms": 14.0}},
                "recovery": {"overall_sr_pct": 100.0},
            },
            "multisource_tcp": {
                "sustain_verified_steady": {"false_drop_pct": 0.0, "latency_ms": {"p99_ms": 8.0}},
                "sustain_fresh_challenge": {"attempted": 32, "succeeded": 32},
            },
            "host_outbound": {"sustain": {"sr_pct": 100.0}},
            "management_probe": {"sr_pct": 100.0},
            "non_legit_mitigation": {"attack_mitigation_ratio_pct": 98.5, "attack_app_connections_admitted": 0},
            "rechallenge_proof": {"renewed_tcp_keys_count": 16, "client_rechallenge_ok": 12, "challenge_ok_total": 60},
            "xdp_verdict_breakdown": {"sustain_phase": {"aborted": 0, "drop_accounting_gap": 0}},
            "recovery_check": {"all_classes_normal": True},
        }
        thresholds = {
            "min_benign_sr_pct": 99.5, "max_benign_p99_ratio": 2.5,
            "max_verified_false_drop_pct": 0.0, "max_verified_p99_ms": 50.0,
            "min_outbound_sr_pct": 99.5, "min_mgmt_sr_pct": 100.0,
            "min_attack_mitigation_pct": 95.0, "max_attack_app_conns": 0,
            "min_rechallenge_ratio": 0.5,
        }
        ev_ok = ch2.evaluate_host_2vm_gates(base_summary, thresholds)
        self.assertEqual(ev_ok["status"], "LULUS")

        bad = json.loads(json.dumps(base_summary))
        bad["host_outbound"]["sustain"]["sr_pct"] = 80.0
        bad["recovery_check"]["all_classes_normal"] = False
        ev_bad = ch2.evaluate_host_2vm_gates(bad, thresholds)
        self.assertEqual(ev_bad["status"], "GAGAL")
        failed = {g["name"] for g in ev_bad["gates"] if not g["passed"]}
        self.assertIn("host_as_client_tcx_outbound_sr", failed)
        self.assertIn("post_attack_recovery_to_normal", failed)

    def test_host_baselines_rendering_and_nft_counter_parsing(self):
        nft_txt = baselines.render_nftables_ruleset("ens18", protected_ip="192.168.10.2", hook="input")
        self.assertIn("type filter hook prerouting priority raw; policy accept;", nft_txt)
        self.assertIn("ip daddr != 192.168.10.2 accept", nft_txt)
        self.assertIn("notrack", nft_txt)
        self.assertIn('comment "drop_syn"', nft_txt)

        nfq_txt = baselines.render_nfq_queue_ruleset("ens18", queue_num=2, hook="input", protected_ip="192.168.10.2")
        self.assertIn("hook input priority filter", nfq_txt)
        self.assertIn('iifname "ens18" ip daddr 192.168.10.2 counter queue num 2-3 fanout', nfq_txt)
        nfq_single = baselines.render_nfq_queue_ruleset(
            "ens18", queue_num=2, hook="input", protected_ip="192.168.10.2", queue_count=1, fail_open=True,
        )
        self.assertIn('iifname "ens18" ip daddr 192.168.10.2 counter queue num 2 bypass', nfq_single)

        sn3_lua = baselines.render_snort3_lua("/tmp/r.rules", "/tmp", "ens18", ips_mode="nfq", protected_ip="192.168.10.2")
        self.assertIn("HOME_NET = '192.168.10.0/24'", sn3_lua)

        sample_nft_json = {
            "nftables": [
                {"rule": {"comment": "drop_syn", "expr": [{"match": {}}, {"counter": {"packets": 1200, "bytes": 72000}}, {"drop": None}]}},
                {"rule": {"comment": "drop_udp", "expr": [{"match": {}}, {"counter": {"packets": 800, "bytes": 51200}}, {"drop": None}]}},
                {"rule": {"comment": "nfq_enqueue", "expr": [{"counter": {"packets": 500, "bytes": 32000}}, {"queue": {}}]}},
            ]
        }
        parsed = baselines.parse_nftables_table_counters(sample_nft_json)
        self.assertEqual(parsed["drop_packets"], 2000)
        self.assertEqual(parsed["drop_bytes"], 123200)
        self.assertEqual(parsed["by_comment"]["drop_syn"]["packets"], 1200)
        self.assertEqual(parsed["by_comment"]["nfq_enqueue"]["drop"], False)

    def test_host_2vm_engine_specs_and_baseline_gates(self):
        sp_nft = ch2.resolve_engine_spec("nftables")
        self.assertEqual((sp_nft["kind"], sp_nft["baseline"], sp_nft["enforce"]), ("baseline", "nftables", True))
        sp_obs = ch2.resolve_engine_spec("observe")
        self.assertEqual((sp_obs["kind"], sp_obs["profile"], sp_obs["enforce"]), ("lapis", "demo", False))
        sp_rf = ch2.resolve_engine_spec("lapis-prod-rf")
        self.assertEqual((sp_rf["kind"], sp_rf["profile"], sp_rf["model"], sp_rf["enforce"]), ("lapis", "production", "rf", True))

        d_obj = {
            "verdict_delta": {"rx": 0, "aborted": 0, "drop": 0, "pass": 0, "tx": 0, "redirect": 0},
            "why_delta": {},
            "nft_drop_delta": 9800,
            "nft_by_comment_delta": {"drop_syn": 6000, "drop_udp": 3800},
            "ips_drop_alerts_delta": 0,
        }
        acct = ch2._drop_acct_for_engine(d_obj, sp_nft)
        self.assertEqual(acct["policy_drops_total"], 9800)
        self.assertEqual(acct["drop_accounting_gap"], 0)

        obs_obj = {
            "verdict_delta": {"rx": 1000, "aborted": 0, "drop": 0, "pass": 1000, "tx": 0, "redirect": 0},
            "why_delta": {"udp": {"W_DROP_L3": 750}},
            "nft_drop_delta": 0,
            "nft_by_comment_delta": {},
            "ips_drop_alerts_delta": 0,
        }
        acct_obs = ch2._drop_acct_for_engine(obs_obj, sp_obs)
        self.assertEqual(acct_obs["policy_drops_total"], 0)
        self.assertEqual(acct_obs["would_drop_total"], 750)
        self.assertEqual(acct_obs["drop_accounting_gap"], 0)

        thresholds = {
            "min_benign_sr_pct": 99.5, "max_benign_p99_ratio": 2.5,
            "max_verified_false_drop_pct": 0.0, "max_verified_p99_ms": 50.0,
            "min_outbound_sr_pct": 99.5, "min_mgmt_sr_pct": 100.0,
            "min_attack_mitigation_pct": 95.0, "max_attack_app_conns": 0,
            "min_rechallenge_ratio": 0.5,
        }
        none_summary = {
            "engine_kind": "baseline",
            "enforce": False,
            "params": {"verified_peers": 16, "challenge_peers": 32},
            "timestamps": {"tcp_attack_mode_ratio": 0.0},
            "benign_7proto": {
                "baseline": {"authenticated_latency_ms": {"p95_ms": 10.0}},
                "sustain": {"authenticated_sr_pct": 99.8, "authenticated_latency_ms": {"p95_ms": 12.0}},
                "recovery": {"overall_sr_pct": 100.0},
            },
            "multisource_tcp": {
                "sustain_verified_steady": {"false_drop_pct": 0.0, "latency_ms": {"p99_ms": 10.0}},
                "sustain_fresh_challenge": {"attempted": 32, "succeeded": 32},
            },
            "host_outbound": {"sustain": {"sr_pct": 100.0}},
            "management_probe": {"sr_pct": 100.0},
            "non_legit_mitigation": {"attack_mitigation_ratio_pct": 0.0, "attack_app_connections_admitted": 420},
            "rechallenge_proof": {"renewed_tcp_keys_count": 0, "client_rechallenge_ok": 0, "challenge_ok_total": 0},
            "xdp_verdict_breakdown": {"sustain_phase": {"aborted": 0, "drop_accounting_gap": 0}},
            "recovery_check": {"all_classes_normal": None},
        }
        ev_none = ch2.evaluate_host_2vm_gates(none_summary, thresholds)
        self.assertEqual(ev_none["status"], "GAGAL")
        by_name = {g["name"]: g for g in ev_none["gates"]}
        self.assertFalse(by_name["fresh_challenge_peers_verified"]["applicable"])
        self.assertFalse(by_name["xdp_no_aborted_and_exact_drop_accounting"]["applicable"])
        self.assertFalse(by_name["attack_mitigation_ratio"]["passed"])
        self.assertFalse(by_name["attack_app_connections_admitted"]["passed"])

    def test_evasion_tcp_frame_builder_and_security_scenario_gates(self):
        import random
        rng = random.Random(77)
        prof = mag.sample_morph_profile(rng, mag.SAFE_LAB_IPS, epoch_idx=0, include_dns_direct=True, include_evasion=True)
        prof["tcp_flags"] = (0x02,)
        prof["tcp_anom_prob"] = 0.0
        prof["tcp_evasion_prob"] = 1.0
        saw_opts = False
        saw_pl = False
        for _ in range(40):
            pkt = mag.build_tcp_frame(
                rng, b"\x02\x11\x22\x33\x44\x55", b"\xbc\x24\x11\x62\x80\x25",
                "192.168.10.220", prof, dst_ip="192.168.10.2",
            )
            ihl = (pkt[14] & 0x0F) * 4
            self.assertEqual(frames.checksum(pkt[14:14 + ihl]), 0)
            self.assertIn(ihl, (20, 24))
            if ihl == 24:
                saw_opts = True
            elif len(pkt) > 54:
                saw_pl = True
        self.assertTrue(saw_opts and saw_pl)

        sp_lapis = ch2.resolve_engine_spec("lapis-demo-r")
        sp_none = ch2.resolve_engine_spec("none")
        ev_syn_ok = hss.evaluate_security_scenario_gates(
            "syn_evasion_tfo",
            {"legit_peer_sr_pct": 100.0, "tfo_cookie_syn_data_acked": 2, "attack_app_connections_admitted": 0, "mitigation_pct": 98.0, "challenge_tx_delta": 500},
            sp_lapis,
        )
        self.assertEqual(ev_syn_ok["status"], "LULUS")
        ev_cgnat_ok = hss.evaluate_security_scenario_gates(
            "cgnat_post_auth_containment",
            {"alice_false_drop_pct": 0.0, "disjoint_udp_dns_sr_pct": 100.0, "cgnat_shared_24_sr_pct": 100.0, "bot_success_pct": 5.0, "bot_containment_drops": 400},
            sp_lapis,
        )
        self.assertEqual(ev_cgnat_ok["status"], "LULUS")
        ev_v6_none = hss.evaluate_security_scenario_gates(
            "ipv6_extension_nd_guard",
            {"benign_v6_sr_pct": 100.0, "drop_ipv6_ext": 0, "drop_v6_spoof": 0, "drop_v6_frag": 0},
            sp_none,
        )
        self.assertEqual(ev_v6_none["status"], "LULUS")  # none baseline evaluates benign survival only (guard gate is N/A)

        ev_v6_lapis_fail = hss.evaluate_security_scenario_gates(
            "ipv6_extension_nd_guard",
            {"benign_v6_sr_pct": 100.0, "drop_ipv6_ext": 0, "drop_v6_spoof": 0, "drop_v6_frag": 0},
            sp_lapis,
        )
        self.assertEqual(ev_v6_lapis_fail["status"], "GAGAL")
        ev_v6_lapis_ok = hss.evaluate_security_scenario_gates(
            "ipv6_extension_nd_guard",
            {
                "benign_v6_sr_pct": 100.0,
                "drop_ipv6_ext": 500,
                "drop_v6_spoof": 100,
                "drop_v6_frag": 1200,
                "atk_udp_tx": 1000,
                "drop_v6_l4": 980,
            },
            sp_lapis,
        )
        self.assertEqual(ev_v6_lapis_ok["status"], "LULUS")

    def test_host_security_scenarios_resolve_v5_build_and_validate_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            demo_build = Path(tmp) / "demo"
            production_build = Path(tmp) / "production"
            demo_build.mkdir()
            build_map = hss._engine_build_map(demo_build, production_build)

            self.assertEqual(build_map["v5"], demo_build.resolve())
            self.assertEqual(build_map["production"], production_build.resolve())

            spec = ch2.resolve_engine_spec("lapis-macro-only-rule")
            with self.assertRaisesRegex(SystemExit, "Missing .*lapis_run"):
                hss._validate_engine_builds({"lapis-macro-only-rule": spec}, build_map)

            for filename in ("lapis_run", "lapis.bpf.o", "lapisctl"):
                (demo_build / filename).touch()
            hss._validate_engine_builds({"lapis-macro-only-rule": spec}, build_map)

    def test_telemetry_fidelity_gates_and_paired_statistics(self):
        thresholds = {
            "min_benign_sr_pct": 99.5, "min_disjoint_udp_dns_sr_pct": 95.0,
            "max_auth_gen_miss_pct": 2.0, "min_offered_pps_compliance_pct": 75.0,
            "max_benign_p99_ratio": 2.5, "max_verified_false_drop_pct": 0.0,
            "max_verified_p99_ms": 50.0, "min_outbound_sr_pct": 99.5,
            "min_mgmt_sr_pct": 100.0, "min_attack_mitigation_pct": 95.0,
            "max_attack_app_conns": 0, "min_rechallenge_ratio": 0.5,
        }
        base_summary = {
            "engine_kind": "lapis", "enforce": True,
            "params": {"verified_peers": 8, "challenge_peers": 12, "pps": 20000},
            "timestamps": {"tcp_attack_mode_ratio": 1.0},
            "benign_7proto": {
                "baseline": {
                    "authenticated_latency_ms": {"p95_ms": 350.0},
                    "interactive_latency_ms": {"p95_ms": 10.0},
                },
                "sustain": {
                    "authenticated_sr_pct": 100.0,
                    "authenticated_requested": 100,
                    "authenticated_generator_miss": 0,
                    "authenticated_generator_miss_pct": 0.0,
                    "authenticated_latency_ms": {"p95_ms": 355.0},
                    "interactive_latency_ms": {"p95_ms": 15.0},
                },
                "recovery": {"overall_sr_pct": 100.0},
            },
            "disjoint_udp_dns": {"attempted": 100, "succeeded": 99, "sr_pct": 99.0},
            "telemetry_fidelity": {
                "offered_pps_compliance_pct": 94.0, "rx_to_xdp_gap_pkts": 0,
                "benign_segments_expected": 8, "benign_segments_completed": 8,
            },
            "multisource_tcp": {
                "sustain_verified_steady": {"false_drop_pct": 0.0, "latency_ms": {"p99_ms": 12.0}},
                "sustain_fresh_challenge": {"attempted": 12, "succeeded": 12},
            },
            "host_outbound": {"sustain": {"sr_pct": 100.0}},
            "management_probe": {"sr_pct": 100.0},
            "non_legit_mitigation": {"attack_mitigation_ratio_pct": 96.5, "attack_app_connections_admitted": 0},
            "rechallenge_proof": {"renewed_tcp_keys_count": 8, "client_rechallenge_ok": 8, "challenge_ok_total": 20},
            "xdp_verdict_breakdown": {"sustain_phase": {"aborted": 0, "drop_accounting_gap": 0}},
            "recovery_check": {"all_classes_normal": True},
        }
        ev_ok = ch2.evaluate_host_2vm_gates(base_summary, thresholds)
        self.assertEqual(ev_ok["status"], "LULUS")

        bad_omission = json.loads(json.dumps(base_summary))
        bad_omission["benign_7proto"]["sustain"]["authenticated_generator_miss_pct"] = 5.0
        bad_disjoint_udp = json.loads(json.dumps(base_summary))
        bad_disjoint_udp["disjoint_udp_dns"]["sr_pct"] = 88.0
        bad_pps = json.loads(json.dumps(base_summary))
        bad_pps["telemetry_fidelity"]["offered_pps_compliance_pct"] = 50.0
        bad_gap = json.loads(json.dumps(base_summary))
        bad_gap["telemetry_fidelity"]["rx_to_xdp_gap_pkts"] = 250
        bad_seg = json.loads(json.dumps(base_summary))
        bad_seg["telemetry_fidelity"]["benign_segments_completed"] = 2

        for mutated, expected_failed in (
            (bad_omission, "authenticated_generator_no_omission"),
            (bad_disjoint_udp, "disjoint_24_udp_dns_sr"),
            (bad_pps, "offered_load_fidelity"),
            (bad_gap, "offered_load_fidelity"),
            (bad_seg, "benign_segments_complete"),
        ):
            ev = ch2.evaluate_host_2vm_gates(mutated, thresholds)
            self.assertEqual(ev["status"], "GAGAL")
            failed = {g["name"] for g in ev["gates"] if not g["passed"]}
            self.assertIn(expected_failed, failed)

        sb = ch2._stat_box([10.0, 12.0, 14.0])
        self.assertEqual(sb["mean"], 12.0)
        self.assertEqual(sb["median"], 12.0)
        self.assertEqual(sb["iqr"], 2.0)
        self.assertIsNotNone(sb["ci95_halfwidth"])

        paired = ch2.compute_paired_engine_comparisons({
            "lapis-demo-r": [
                {"engine_kind": "lapis", "enforce": True, "profile": "demo", "seed": 1, "auth_7proto_sr_pct": 100.0,
                 "disjoint_udp_dns_sr_pct": 100.0, "ms_verified_p99_ms": 5.0, "attack_mitigation_pct": 96.0,
                 "n2_cpu_avg_pct": 12.0, "cpu_pct_per_10kpps": 6.0, "kernel_overload_drops": 2},
                {"engine_kind": "lapis", "enforce": True, "profile": "demo", "seed": 2, "auth_7proto_sr_pct": 100.0,
                 "disjoint_udp_dns_sr_pct": 99.0, "ms_verified_p99_ms": 6.0, "attack_mitigation_pct": 97.0,
                 "n2_cpu_avg_pct": 11.0, "cpu_pct_per_10kpps": 5.5, "kernel_overload_drops": 1},
            ],
            "nftables": [
                {"engine_kind": "baseline", "enforce": True, "profile": "baseline", "seed": 1, "auth_7proto_sr_pct": 100.0,
                 "disjoint_udp_dns_sr_pct": 100.0, "ms_verified_p99_ms": 2.0, "attack_mitigation_pct": 42.0,
                 "n2_cpu_avg_pct": 20.0, "cpu_pct_per_10kpps": 10.0, "kernel_overload_drops": 10},
                {"engine_kind": "baseline", "enforce": True, "profile": "baseline", "seed": 2, "auth_7proto_sr_pct": 100.0,
                 "disjoint_udp_dns_sr_pct": 100.0, "ms_verified_p99_ms": 3.0, "attack_mitigation_pct": 41.0,
                 "n2_cpu_avg_pct": 19.0, "cpu_pct_per_10kpps": 9.5, "kernel_overload_drops": 8},
            ],
        }, ["nftables", "lapis-demo-r"])
        self.assertEqual(len(paired), 1)
        mit_d = paired[0]["deltas"]["attack_mitigation_pct"]
        self.assertEqual(mit_d["pos_seeds"], 2)
        self.assertEqual(mit_d["mean"], 55.0)
        self.assertGreater(mit_d["cohens_dz"], 10.0)
        import os
        self.assertIsNotNone(ch2._read_proc_rss_kb(os.getpid()))
        self.assertLess(paired[0]["deltas"]["n2_cpu_avg_pct"]["mean"], 0.0)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Offline unit & verification tests for v4_paced_gen, probes/burst_sender extensions, and paced_eval."""
import asyncio
import json
from pathlib import Path
import random
import socket
import struct
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "common"))
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "node1"))
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "node2"))

import burst_sender  # noqa: E402
import frames  # noqa: E402
import paced_gen as v4gen  # noqa: E402
from benign import probes  # noqa: E402
from experiments.benchmarks import paced_eval as v4eval  # noqa: E402

SRC_MAC = b"\x02\x24\x11\x0a\x00\x32"
DST_MAC = b"\xbc\x24\x11\x62\x80\x25"


class _VirtualClock:
    def __init__(self, start_ns: int = 1_000_000_000_000):
        self.now = int(start_ns)

    def mono(self) -> int:
        return self.now

    def wall(self) -> int:
        return self.now + 1_700_000_000_000_000_000

    def sleep(self, seconds: float) -> None:
        if seconds > 0:
            self.now += int(round(seconds * 1e9))


class V4PacedGenTests(unittest.TestCase):
    def test_validation_guards_and_ip_disjointness(self):
        with self.assertRaisesRegex(SystemExit, "isolated-confirmed"):
            v4gen.main(["--regime", "low_and_slow_ramp", "--pps", "1000"])

        for bad_pps in (0, -1, -500, float("nan"), float("inf"), True):
            with self.subTest(bad_pps=bad_pps):
                with self.assertRaises(ValueError):
                    v4gen.validate_params("low_and_slow_ramp", pps=bad_pps)

        with self.assertRaises(ValueError):
            v4gen.validate_params("unknown_regime", pps=1000)
        with self.assertRaises(ValueError):
            v4gen.validate_params("low_and_slow_ramp", pps=1000, warmup_s=0)
        with self.assertRaises(ValueError):
            v4gen.validate_params("low_and_slow_ramp", pps=1000, sustain_s=-5)
        with self.assertRaises(ValueError):
            v4gen.validate_params("low_and_slow_ramp", pps=1000, recovery_s=-1)
        with self.assertRaises(ValueError):
            v4gen.validate_params("low_and_slow_ramp", pps=1000, dst_ip="8.8.8.8")

        safe_set = set(v4gen.SAFE_LAB_IPS)
        probe_set = set(v4gen.BENIGN_PROBE_IPS)
        crowd_set = set(v4gen.CROWD_BENIGN_IPS)
        self.assertTrue(safe_set.isdisjoint(probe_set))
        self.assertTrue(safe_set.isdisjoint(crowd_set))
        self.assertTrue(probe_set.isdisjoint(crowd_set))

        for bad_atk in ("192.168.10.100", "192.168.10.107", "192.168.10.60", "192.168.10.2", "10.0.0.1"):
            with self.assertRaises(ValueError):
                v4gen.validate_params("low_and_slow_ramp", pps=1000, attack_ips=[bad_atk])

    def test_all_six_regimes_default_rfc9411_lifecycle(self):
        for reg in v4gen.REGIMES:
            with self.subTest(regime=reg):
                tl = v4gen.build_regime_timeline(reg, pps=600, warmup_s=60, sustain_s=300, recovery_s=60, l3_rate=1000)
                self.assertEqual(len(tl), 420)
                self.assertTrue(all(row["target_pps"] > 0 for row in tl))
                self.assertEqual([r["phase"] for r in tl[:60]], ["warmup"] * 60)
                self.assertEqual([r["phase"] for r in tl[60:360]], ["sustain"] * 300)
                self.assertEqual([r["phase"] for r in tl[360:]], ["recovery"] * 60)
                self.assertTrue(all(r["attack_frac"] == 0.0 for r in tl[:60]))
                self.assertTrue(all(r["attack_frac"] == 0.0 for r in tl[360:]))

        # 1. low_and_slow_ramp: >= 500 warmup, +1%/s rate & 0.1% -> 18% SYN ramp
        tl1 = v4gen.build_regime_timeline("low_and_slow_ramp", pps=500, warmup_s=60, sustain_s=300, recovery_s=60)
        self.assertGreaterEqual(tl1[0]["target_pps"], 500)
        sus1 = tl1[60:360]
        self.assertAlmostEqual(sus1[0]["attack_frac"], 0.001, places=4)
        self.assertAlmostEqual(sus1[-1]["attack_frac"], 0.18, places=4)
        for i in range(1, len(sus1)):
            self.assertGreaterEqual(sus1[i]["target_pps"], sus1[i - 1]["target_pps"])
            self.assertLessEqual(sus1[i]["target_pps"] / sus1[i - 1]["target_pps"], 1.015)

        # 2. verified_udp_slow_ramp: warmup < l3_rate, +2%/s crossing l3_rate, bin0..1 -> bin6
        tl2 = v4gen.build_regime_timeline("verified_udp_slow_ramp", pps=700, warmup_s=60, sustain_s=300, recovery_s=60, l3_rate=1000)
        self.assertTrue(all(r["requires_2rtt_udp"] for r in tl2))
        self.assertTrue(all(r["target_pps"] < 1000 for r in tl2[:60]))
        sus2 = tl2[60:360]
        self.assertGreater(max(r["target_pps"] for r in sus2), 1000)
        self.assertGreater(tl2[0]["sz_weights"][0] + tl2[0]["sz_weights"][1], 0.7)
        self.assertGreater(sus2[-1]["sz_weights"][6], 0.8)

        # 3. pulsing_on_off_evasion: 3s ON (15-20% atk, >= floor_pps) / 4s OFF
        tl3 = v4gen.build_regime_timeline("pulsing_on_off_evasion", pps=500, warmup_s=60, sustain_s=300, recovery_s=60)
        sus3 = tl3[60:360]
        for k in range(21):
            expected_on = (k % 7) < 3
            self.assertEqual(sus3[k]["pulse_on"], expected_on)
            if expected_on:
                self.assertGreaterEqual(sus3[k]["target_pps"], 500)
                self.assertTrue(0.15 <= sus3[k]["attack_frac"] <= 0.20)
            else:
                self.assertEqual(sus3[k]["attack_frac"], 0.0)

        # 4. legitimate_diurnal_drift: 1x -> 3x over >= 120s with <= +0.9%/s per-second slope
        tl4 = v4gen.build_regime_timeline("legitimate_diurnal_drift", pps=500, warmup_s=60, sustain_s=300, recovery_s=60)
        self.assertEqual(tl4[0]["target_pps"], 500)
        self.assertGreaterEqual(tl4[359]["target_pps"], 1490)
        for i in range(60, 360):
            ratio = tl4[i]["target_pps"] / float(tl4[i - 1]["target_pps"])
            self.assertLessEqual(ratio, 1.0095)
        self.assertTrue(all(not r["is_attack_gt"] for r in tl4))

        # 5. flash_crowd: abrupt 3x-5x surge across >= 8 IPs preserving exact warmup sz_weights
        tl5 = v4gen.build_regime_timeline("flash_crowd", pps=500, warmup_s=60, sustain_s=300, recovery_s=60)
        self.assertEqual(tl5[60]["target_pps"], 2000)
        self.assertGreaterEqual(tl5[60]["src_count"], 8)
        self.assertEqual(tl5[0]["sz_weights"], tl5[60]["sz_weights"])
        tvd = 0.5 * sum(abs(a - b) for a, b in zip(tl5[0]["sz_weights"], tl5[60]["sz_weights"]))
        self.assertEqual(tvd, 0.0)

        # 6. legitimate_cron_size_shift: small API -> 1400B concentrated (1..4 IPs), r_pps < l3_rate
        tl6 = v4gen.build_regime_timeline("legitimate_cron_size_shift", pps=2000, warmup_s=60, sustain_s=300, recovery_s=60, l3_rate=1000)
        self.assertTrue(all(r["target_pps"] < 1000 for r in tl6))
        self.assertGreater(tl6[0]["sz_weights"][0] + tl6[0]["sz_weights"][1], 0.8)
        self.assertGreater(tl6[60]["sz_weights"][6], 0.85)
        self.assertTrue(1 <= tl6[60]["src_count"] <= 4)
        self.assertGreaterEqual(tl6[60]["top8_frac"], 0.60)

        # Short CI smoke override
        short_tl = v4gen.build_regime_timeline("low_and_slow_ramp", pps=2000, warmup_s=10, sustain_s=20, recovery_s=10)
        self.assertEqual(len(short_tl), 40)

    def test_virtual_clock_pacing_accuracy_and_50ms_stall_cap(self):
        clk = _VirtualClock()
        tl = v4gen.build_regime_timeline("flash_crowd", pps=1000, warmup_s=2, sustain_s=2, recovery_s=2)

        def send_ok(_entry, cnt, _sec_tx):
            return cnt, cnt * 128

        res = v4gen.run_paced_loop(tl, send_ok, mono=clk.mono, wall=clk.wall, sleep=clk.sleep)
        self.assertLessEqual(abs(res["offered_pps_drift_pct"]), 5.0)
        self.assertLessEqual(res["max_abs_drift_pct"], 5.0)
        self.assertEqual(res["credit_clamped_events"], 0)

        # Inject a 300 ms OS stall mid-second and confirm 50 ms floor_due caps catch-up
        clk2 = _VirtualClock()
        tl2 = v4gen.build_regime_timeline("low_and_slow_ramp", pps=2000, warmup_s=1, sustain_s=1, recovery_s=0)
        calls = {"n": 0}

        def send_with_stall(_entry, cnt, _sec_tx):
            calls["n"] += 1
            if calls["n"] == 5:
                clk2.now += 300_000_000  # 300 ms stall
            return cnt, cnt * 64

        res2 = v4gen.run_paced_loop(tl2, send_with_stall, mono=clk2.mono, wall=clk2.wall, sleep=clk2.sleep)
        self.assertGreaterEqual(res2["credit_clamped_events"], 1)
        # Because 300 ms of 1000 ms was lost and max catch-up is 50 ms, second 0 delivers < 100% (bounded shortfall, no >100% overshoot burst)
        self.assertLessEqual(res2["per_second"][0]["tx_packets"], tl2[0]["target_pps"])
        self.assertGreater(res2["per_second"][0]["tx_packets"], int(tl2[0]["target_pps"] * 0.65))

    def test_frame_builder_rfc_checksums_ports_and_sizes(self):
        rng = random.Random(77)
        for kind in ("tcp", "udp", "icmp", "arp"):
            for sz in (60, 128, 1400):
                pkt = v4gen.build_frame(
                    rng, kind, SRC_MAC, DST_MAC, "192.168.10.25", frames.VICTIM_IP, sz,
                    tcp_flags=0x02 if sz == 60 else 0x18,
                    dport=8080 if kind == "tcp" else 9000,
                )
                self.assertEqual(len(pkt), sz)
                v4gen._verify_frame_invariants(pkt, kind)

        for bad_flag in (0x00, 0x03, 0x06):
            with self.assertRaises(ValueError):
                v4gen.build_frame(rng, "tcp", SRC_MAC, DST_MAC, "192.168.10.25", frames.VICTIM_IP, 60, tcp_flags=bad_flag)

        for bad_sport in (19, 53, 123, 1900, 11211, 1024):
            with self.assertRaises(ValueError):
                v4gen.build_frame(rng, "udp", SRC_MAC, DST_MAC, "192.168.10.25", frames.VICTIM_IP, 100, dport=9000, sport=bad_sport)

    def test_udp_2rtt_promotion_and_keepalive(self):
        clk = _VirtualClock()
        tuples = [("192.168.10.10", 40001, frames.VICTIM_IP, 9000), ("192.168.10.11", 40002, frames.VICTIM_IP, 9001)]
        seen_rtts = []

        def echo_ok(t, payload):
            seen_rtts.append(t)
            clk.now += 2_000_000  # 2 ms RTT
            return payload

        promoted = v4gen.promote_udp_5tuples(tuples, echo_ok, now_ns_fn=clk.mono)
        self.assertEqual(len(promoted), 2)
        self.assertEqual(len(seen_rtts), 4)  # 2 RTTs per 5-tuple
        self.assertTrue(all(p["state"] == "HS_ACTIVE_BIT" for p in promoted))
        self.assertFalse(v4gen.needs_keepalive(promoted[0], clk.mono()))
        clk.now += 50_000_000_000  # +50s (< 60s refresh window before 120s expiry)
        self.assertTrue(v4gen.needs_keepalive(promoted[0], clk.mono()))
        v4gen.mark_keepalive_refreshed(promoted[0], clk.mono())
        self.assertFalse(v4gen.needs_keepalive(promoted[0], clk.mono()))

        def slow_echo(_t, payload):
            clk.now += 3_000_000_000  # 2 RTTs = 6s > 5s TTL
            return payload

        with self.assertRaisesRegex(RuntimeError, "TTL"):
            v4gen.promote_udp_5tuples([tuples[0]], slow_echo, now_ns_fn=clk.mono, deadline_s=5.0)

    def test_probes_diurnal_and_cron_extensions_preserve_defaults(self):
        base_cfg = {"seconds": 180, "rates": dict(probes.RATES), "seed": 1001, "vary_sizes": False}
        steady_grid = probes.grid(0, base_cfg, "http", 0)
        diurnal_cfg = dict(base_cfg, pattern="diurnal", diurnal_warmup_s=60.0, diurnal_ramp_s=120.0)
        diurnal_grid = probes.grid(0, diurnal_cfg, "http", 0)
        early_diurnal = [t for t in diurnal_grid if t < 60_000_000_000]
        late_diurnal = [t for t in diurnal_grid if t >= 120_000_000_000]
        self.assertGreater(len(late_diurnal), len(early_diurnal))
        self.assertEqual(len(steady_grid), 900)

        # Opt-in cron_shift_at_s switches UDP size after shift without affecting default callers
        sent_payloads = []

        class FakeUdpSock:
            def __init__(self, *_):
                pass
            def __enter__(self):
                return self
            def __exit__(self, *_):
                pass
            def setblocking(self, _):
                pass
            def bind(self, _):
                pass

        class FakeLoop:
            async def sock_connect(self, *_):
                pass
            async def sock_sendall(self, _s, payload):
                sent_payloads.append(payload)
            async def sock_recv(self, _s, _n):
                return sent_payloads[-1]

        cron_cfg = {"seconds": 120, "rates": dict(probes.RATES), "vary_sizes": False, "udp_bytes": 64,
                    "cron_shift_at_s": 60.0, "cron_udp_bytes": 1200, "_cron_start_ns": 0}
        loop = asyncio.new_event_loop()
        try:
            with mock.patch.object(probes.socket, "socket", return_value=FakeUdpSock()), \
                 mock.patch.object(probes.asyncio, "get_running_loop", return_value=FakeLoop()):
                pre_len = loop.run_until_complete(
                    probes.operation("udp", "192.168.10.100", 1, cron_cfg, None, scheduled_ns=10_000_000_000)
                )
                post_len = loop.run_until_complete(
                    probes.operation("udp", "192.168.10.100", 2, cron_cfg, None, scheduled_ns=70_000_000_000)
                )
        finally:
            loop.close()
        self.assertEqual(pre_len, 64)
        self.assertEqual(post_len, 1200)

    def test_burst_sender_bounded_catchup_floor_due(self):
        clk = _VirtualClock()
        sent_batches = []

        class FakeSock:
            def bind(self, *_):
                pass
            def setsockopt(self, *_):
                pass
            def fileno(self):
                return 3
            def close(self):
                pass

        def fake_sendmmsg(_fd, _msgs, cnt, _flags):
            sent_batches.append(cnt)
            if len(sent_batches) == 2:
                clk.now += 300_000_000  # 300 ms stall during 1s run
            return cnt

        with mock.patch.object(burst_sender.node1_gen, "assert_lab_iface"), \
             mock.patch.object(burst_sender.Path, "read_text", return_value="02:11:22:33:44:55\n"), \
             mock.patch.object(burst_sender.socket, "socket", return_value=FakeSock()), \
             mock.patch.object(burst_sender._LIBC, "sendmmsg", side_effect=fake_sendmmsg), \
             mock.patch.object(burst_sender.node1_gen, "read_host_metrics", return_value={}):
            res = burst_sender.run_burst(
                "eth_lab0", "bc:24:11:62:80:25", "syn", 2000, 1.0, batch=32,
                mono=clk.mono, sleep=clk.sleep,
            )
        # With 300ms stall and 50ms credit cap, delivered packets stay bounded <= ~85% of 2000 (no unbounded burst catch-up)
        self.assertLessEqual(res["tx_packets"], 1700)
        self.assertGreaterEqual(res["tx_packets"], 1200)

    def test_paced_eval_dry_run_unpacker_and_guards(self):
        self.assertEqual(v4eval.V4_CLS_STATE_SIZE, 712)
        raw_norm = struct.pack("<I5i5I8HB3x", 32, 1024, 512, 256, 0, 128, 512, 512, 512, 512, 512,
                               4096, 4096, 2048, 2048, 1024, 1024, 1024, 1024, 1)
        raw_hst = struct.pack("<128H128HHH", *([1] * 256), 16, 32)
        raw_head = struct.pack("<I4BI", 420, 1, 0, 1, 0, 0)
        raw_diag = struct.pack("<Q10I10I5I5B7x", 1500, *([100] * 10), *([200] * 10), 9000, 220, 480, 436, 420, 1, 0, 0, 1, 0)
        blob = raw_norm + raw_hst + raw_head + raw_diag
        self.assertEqual(len(blob), 712)

        unpacked = v4eval.unpack_v4_cls_state(blob)
        self.assertEqual(unpacked["cusum"], 420)
        self.assertEqual(unpacked["mode"], 1)
        self.assertEqual(unpacked["diag"]["r_pps"], 1500)
        self.assertEqual(unpacked["diag"]["a_score"], 480)

        payload = json.dumps([
            {"key": [0, 0, 0, 0], "value": list(blob)},
            {"key": [7, 0, 0, 0], "value": list(blob)},
            {"key": [22, 0, 0, 0], "value": list(blob)},
            {"key": [27, 0, 0, 0], "value": list(blob)},
        ])
        parsed = v4eval.parse_bpftool_v4_state(payload)
        self.assertEqual(parsed[0]["engine_path"], "lapis_r_plus")
        self.assertEqual(parsed[0]["cls"], 0)
        self.assertEqual(parsed[1]["engine_path"], "v4_dt")
        self.assertEqual(parsed[1]["cls"], 2)
        self.assertEqual(parsed[2]["engine_path"], "v4a_hst")
        self.assertEqual(parsed[2]["cls"], 2)
        self.assertEqual(parsed[3]["engine_path"], "v4a_loda")
        self.assertEqual(parsed[3]["cls"], 2)

        base_ok = {
            "rx_to_xdp_gap_pkts": 0, "n2_softnet_drop_tot": 0, "xdp_aborted": 0,
            "v4_loss": 0, "target_pps": 2000, "achieved_pps": 2010,
            "abstained_frac": 0.0, "benign_generator_miss_pct": 0.5,
        }
        self.assertEqual(v4eval.evaluate_run_validity(base_ok), (True, []))

        for bad_patch in (
            {"rx_to_xdp_gap_pkts": 1},
            {"n2_softnet_drop_tot": 3},
            {"xdp_aborted": 1},
            {"v4_loss": 2},
            {"achieved_pps": 2200},
            {"abstained_frac": 0.08},
            {"benign_generator_miss_pct": 2.5},
        ):
            bad = dict(base_ok, **bad_patch)
            ok, reasons = v4eval.evaluate_run_validity(bad)
            self.assertFalse(ok)
            self.assertTrue(reasons)

        with tempfile.TemporaryDirectory() as tmpdir:
            runs_dir = Path(tmpdir) / "v4_dry"
            dry_lines = []
            rc = v4eval.main(
                [
                    "--dry-run", "--regimes", "low_and_slow_ramp", "flash_crowd",
                    "--pps", "1000", "--warmup-s", "10", "--sustain-s", "20", "--recovery-s", "10",
                    "--runs-dir", str(runs_dir),
                ],
                runner=v4eval.lc.DryRunner(out=dry_lines.append),
            )
            self.assertEqual(rc, 0)
            self.assertTrue(any("--regime low_and_slow_ramp" in ln for ln in dry_lines))
            self.assertFalse(any("--model r-plus" in ln or "--model v4a-hst" in ln for ln in dry_lines))
            self.assertTrue(any("--enforce --model r" in ln for ln in dry_lines))
            self.assertTrue((runs_dir / "manifest.json").exists())
            self.assertTrue((runs_dir / "comparison_report.json").exists())
            self.assertTrue((runs_dir / "comparison_report.md").exists())

    def test_fractional_attack_quota_early_low_and_slow_emission(self):
        for pps in (500, 1000, 2000):
            with self.subTest(pps=pps):
                tl = v4gen.build_regime_timeline(
                    "low_and_slow_ramp", pps=pps, warmup_s=2, sustain_s=50, recovery_s=2
                )
                planner = v4gen.BatchQuotaPlanner()
                per_sec_atk = []
                for entry in tl:
                    target = entry["target_pps"]
                    batch_sz = min(32, max(1, target // 100))
                    rem = target
                    sec_atk = 0
                    while rem > 0:
                        cnt = min(batch_sz, rem)
                        a, b = planner.allocate(cnt, entry["attack_frac"], entry["proto"])
                        self.assertEqual(a + b, cnt)
                        sec_atk += a
                        rem -= cnt
                    per_sec_atk.append(sec_atk)
                # Warmup and recovery emit 0 attack packets
                self.assertEqual(sum(per_sec_atk[:2]), 0)
                self.assertEqual(sum(per_sec_atk[-2:]), 0)
                # Very first sustain second (0.1% attack_frac) emits >= 1 attack packet
                self.assertGreaterEqual(per_sec_atk[2], 1)
                # First 47 sustain seconds emit non-zero attack packets matching planned quota
                planned_sustain = sum(r["target_pps"] * r["attack_frac"] for r in tl[2:49])
                self.assertAlmostEqual(sum(per_sec_atk[2:49]), planned_sustain, delta=1.5)

    def test_stall_catchup_rate_limited_no_subms_burst(self):
        # 1. v4_paced_gen.run_paced_loop caps post-stall catch-up to <= 1.2x target rate
        clk = _VirtualClock()
        tl = v4gen.build_regime_timeline("flash_crowd", pps=2000, warmup_s=1, sustain_s=1, recovery_s=0)
        send_times = []

        def send_stall(_entry, cnt, _sec_tx):
            send_times.append((clk.mono(), cnt))
            if len(send_times) == 5:
                clk.now += 300_000_000  # 300 ms OS stall
            return cnt, cnt * 128

        v4gen.run_paced_loop(tl, send_stall, mono=clk.mono, wall=clk.wall, sleep=clk.sleep)
        post_stall = [t for t in send_times[4:] if t[0] < send_times[4][0] + 62_500_000]
        # In the 62.5ms sub-window right after stall recovery at 2000 pps (125 pkts nominal),
        # <= 1.2x target rate limits packets to <= ~160 (never multi-hundred-packet burst).
        self.assertLessEqual(sum(cnt for _, cnt in post_stall), 165)

        # 2. burst_sender at 10000 pps (batch=64) after 300 ms stall never dumps 576 pkts in <1ms
        clk_b = _VirtualClock()
        batches_ts = []

        class FakeSock:
            def bind(self, *_):
                pass
            def setsockopt(self, *_):
                pass
            def fileno(self):
                return 3
            def close(self):
                pass

        def fake_sendmmsg(_fd, _msgs, cnt, _flags):
            batches_ts.append((clk_b.mono(), cnt))
            if len(batches_ts) == 2:
                clk_b.now += 300_000_000
            return cnt

        with mock.patch.object(burst_sender.node1_gen, "assert_lab_iface"), \
             mock.patch.object(burst_sender.Path, "read_text", return_value="02:11:22:33:44:55\n"), \
             mock.patch.object(burst_sender.socket, "socket", return_value=FakeSock()), \
             mock.patch.object(burst_sender._LIBC, "sendmmsg", side_effect=fake_sendmmsg), \
             mock.patch.object(burst_sender.node1_gen, "read_host_metrics", return_value={}):
            burst_sender.run_burst(
                "eth_lab0", "bc:24:11:62:80:25", "syn", 10000, 1.0, batch=64,
                mono=clk_b.mono, sleep=clk_b.sleep,
            )
        stall_ts = batches_ts[1][0]
        within_1ms = sum(cnt for ts, cnt in batches_ts[2:] if ts - stall_ts <= 1_000_000)
        self.assertLessEqual(within_1ms, 64)

    def test_sub1_and_below_floor_pps_and_900s_and_raw_tcp_rejected(self):
        with self.assertRaises(ValueError):
            v4gen.validate_params("low_and_slow_ramp", pps=0.4)
        with self.assertRaises(ValueError):
            v4gen.validate_params("flash_crowd", pps=0.4)
        with self.assertRaises(ValueError):
            v4gen.validate_params("flash_crowd", pps=50)
        with self.assertRaises(ValueError):
            v4gen.validate_params("low_and_slow_ramp", pps=200)
        with self.assertRaises(ValueError):
            v4gen.validate_params("low_and_slow_ramp", pps=1000, warmup_s=60, sustain_s=800, recovery_s=60)
        with self.assertRaises(ValueError):
            v4gen.validate_params("flash_crowd", pps=500, transport="raw")

    def test_http_wire_sizes_and_nonblocking_pools(self):
        # Bin 6 (1400B) never spills into bin 7 (>1400B) even with 66B TCP-TS headers
        req_1400 = v4gen.build_http_request(1400)
        self.assertLessEqual(len(req_1400) + v4gen.TCP_WIRE_HDR_TS, 1400)
        self.assertGreater(len(req_1400) + v4gen.TCP_WIRE_HDR_NOTS, 1024)
        # Bin 7 (>1400B) stays >1400B even without TCP timestamps
        req_1408 = v4gen.build_http_request(1408)
        self.assertGreater(len(req_1408) + v4gen.TCP_WIRE_HDR_NOTS, 1400)
        # Bin 1 (<=128B) uses compact HTTP/1.1 request
        req_min = v4gen.build_http_request(100)
        self.assertLessEqual(len(req_min) + v4gen.TCP_WIRE_HDR_TS, 128)

        # _HttpKeepAlivePool handles BlockingIOError and retry OSError cleanly
        pool = v4gen._HttpKeepAlivePool("192.168.20.3", 8080, (v4gen.CROWD_BENIGN_IPS[0],), random.Random(1))

        class BlockingSock:
            def recv(self, _n):
                raise BlockingIOError()
            def sendall(self, _data):
                raise BlockingIOError()
            def close(self):
                pass

        pool._conns = [(BlockingSock(), v4gen.CROWD_BENIGN_IPS[0], 0)]
        self.assertEqual(pool.send_request(256, 4), (0, 0))

        class BrokenSock:
            def recv(self, _n):
                raise BlockingIOError()
            def sendall(self, _data):
                raise OSError("broken pipe")
            def close(self):
                pass

        pool._conns = [(BrokenSock(), v4gen.CROWD_BENIGN_IPS[0], 0)]
        with mock.patch.object(pool, "_open_conn", side_effect=OSError("connect refused")):
            self.assertEqual(pool.send_request(256, 4), (0, 0))

        # _PromotedUdpPool never counts BlockingIOError and survives keepalive TimeoutError
        udp_pool = object.__new__(v4gen._PromotedUdpPool)
        udp_pool.dst_ip = "192.168.20.3"
        udp_pool.rng = random.Random(1)
        setblocking_calls = []

        class FakeUdpPoolSock:
            def __init__(self, fail_send=False):
                self.fail_send = fail_send
            def setblocking(self, flag):
                setblocking_calls.append(flag)
            def sendall(self, _data):
                if self.fail_send:
                    raise BlockingIOError()
            def recv(self, _n):
                raise TimeoutError("timed out")
            def close(self):
                pass

        st_expired = {
            "promoted_at_ns": 0,
            "deadline_ns": 1,
            "keepalive_due_ns": 1,  # always due
        }
        udp_pool.sockets = [(FakeUdpPoolSock(fail_send=True), dict(st_expired))]
        self.assertEqual(udp_pool.send_datagram(100, 0), 0)
        udp_pool.sockets = [(FakeUdpPoolSock(fail_send=False), dict(st_expired))]
        sent_b = udp_pool.send_datagram(100, 0)
        self.assertEqual(sent_b, 100)
        self.assertNotIn(True, setblocking_calls)

    def test_probes_diurnal_finishes_before_recovery(self):
        cfg = {
            "seconds": 420,
            "rates": dict(probes.RATES),
            "pattern": "diurnal",
            "seed": 1001,
            "vary_sizes": False,
        }
        slots = probes.grid(0, cfg, "http", 0)
        sustain_late = sum(1 for t in slots if 300_000_000_000 <= t < 360_000_000_000)
        recovery_cnt = sum(1 for t in slots if 360_000_000_000 <= t < 420_000_000_000)
        self.assertGreater(sustain_late, 0)
        # Recovery holds steady at peak rate instead of ramping above late sustain
        self.assertLessEqual(abs(recovery_cnt - sustain_late), 2)

    def test_paced_eval_loss_fp_multirepeat_and_paired_shadow(self):
        # 1. parse_bpftool_v4_loss parses both raw bytes and formatted JSON
        raw_loss = json.dumps([{"key": [0, 0, 0, 0], "value": list(struct.pack("<Q", 7))}])
        fmt_loss = json.dumps([{"formatted": {"key": 0, "value": 11}}])
        self.assertEqual(v4eval.parse_bpftool_v4_loss(raw_loss), 7)
        self.assertEqual(v4eval.parse_bpftool_v4_loss(fmt_loss), 11)
        self.assertIsNone(v4eval.parse_bpftool_v4_loss("[]"))

        base_ok = {
            "rx_to_xdp_gap_pkts": 0, "n2_softnet_drop_tot": 0, "xdp_aborted": 0,
            "v4_loss": 0, "gen_returncode": 0, "ben_returncode": 0,
            "target_pps": 2000, "achieved_pps": 2010,
            "abstained_frac": 0.0, "benign_generator_miss_pct": 0.5,
        }
        for bad_patch in ({"v4_loss": None}, {"gen_returncode": 1}, {"ben_returncode": 2}):
            ok, reasons = v4eval.evaluate_run_validity(dict(base_ok, **bad_patch))
            self.assertFalse(ok)
            self.assertTrue(reasons)

        # 2. summarize_v4_epochs evaluates attack_fpr_pct across ALL 5 classes (0..4)
        tl = [{"t_s": t, "is_attack_gt": (t >= 2)} for t in range(4)]
        epochs = []
        for t in range(4):
            epochs.append({"t_s": t, "phase": "warmup" if t < 2 else "sustain", "cls": 2, "mode": 2 if t >= 2 else 0, "abstained": 0})
            epochs.append({"t_s": t, "phase": "warmup" if t < 2 else "sustain", "cls": 0, "mode": 2, "abstained": 0})
            epochs.append({"t_s": t, "phase": "warmup" if t < 2 else "sustain", "cls": 3, "mode": 2, "abstained": 0})
        ph = v4eval.summarize_v4_epochs(epochs, tl, target_cls=2)
        self.assertGreater(ph["warmup"]["attack_fpr_pct"], 50.0)
        self.assertEqual(ph["warmup"]["max_class_attack_fpr_pct"], 100.0)
        self.assertEqual(ph["sustain"]["attack_fpr_pct"], 100.0)

        # 3. evaluate_v4_promotion_gates aggregates all repeats, both ramps, and latency SLOs
        def _mk_row(reg, eng, rep, *, sus_rec=80.0, first_sus=10, sr=100.0, p95=1.5, p99=3.0, fpr=0.0):
            return {
                "run_id": f"{reg}__{eng}__r{rep}",
                "regime": reg,
                "engine": eng,
                "repeat": rep,
                "valid": True,
                "benign": {"min_sr_pct": sr, "max_p95_ms": p95, "max_p99_ms": p99},
                "phases": {
                    "warmup": {"attack_fpr_pct": fpr, "max_class_attack_fpr_pct": fpr},
                    "sustain": {
                        "attack_fpr_pct": 0.0 if reg in ("low_and_slow_ramp", "verified_udp_slow_ramp") else fpr,
                        "max_class_attack_fpr_pct": 0.0 if reg in ("low_and_slow_ramp", "verified_udp_slow_ramp") else fpr,
                        "ge_suspect_recall_pct": sus_rec,
                        "attack_recall_pct": sus_rec - 10.0,
                        "first_suspect_s": first_sus,
                        "attack_pct": 0.0,
                        "suspect_pct": 0.0,
                    },
                    "recovery": {"attack_fpr_pct": fpr, "max_class_attack_fpr_pct": fpr},
                },
            }

        # Repeat 2 regression + second ramp regression + P95 regression MUST fail promotion
        bad_rows = [
            _mk_row("low_and_slow_ramp", "lapis-r-plus", 1, sus_rec=70.0, first_sus=20),
            _mk_row("low_and_slow_ramp", "lapis-v4a-hst", 1, sus_rec=85.0, first_sus=10),
            _mk_row("low_and_slow_ramp", "lapis-r-plus", 2, sus_rec=90.0, first_sus=10),
            _mk_row("low_and_slow_ramp", "lapis-v4a-hst", 2, sus_rec=10.0, first_sus=50),
            _mk_row("verified_udp_slow_ramp", "lapis-r-plus", 1, sus_rec=90.0, first_sus=10),
            _mk_row("verified_udp_slow_ramp", "lapis-v4a-hst", 1, sus_rec=20.0, first_sus=40),
            _mk_row("flash_crowd", "lapis-r-plus", 1, p95=2.0),
            _mk_row("flash_crowd", "lapis-v4a-hst", 1, p95=40.0),
        ]
        bad_gates = v4eval.evaluate_v4_promotion_gates(bad_rows)
        self.assertFalse(bad_gates["promote_v4a_hst"])
        self.assertFalse(bad_gates["latency_gate_pass"])
        self.assertFalse(bad_gates["ramp_no_regression_pass"])

        # All repeats clean + no regression on either ramp + latency parity -> PROMOTE
        good_rows = [
            _mk_row("low_and_slow_ramp", "lapis-r-plus", 1, sus_rec=70.0, first_sus=20),
            _mk_row("low_and_slow_ramp", "lapis-v4a-hst", 1, sus_rec=85.0, first_sus=12),
            _mk_row("low_and_slow_ramp", "lapis-r-plus", 2, sus_rec=72.0, first_sus=18),
            _mk_row("low_and_slow_ramp", "lapis-v4a-hst", 2, sus_rec=86.0, first_sus=11),
            _mk_row("verified_udp_slow_ramp", "lapis-r-plus", 1, sus_rec=42.0, first_sus=71),
            _mk_row("verified_udp_slow_ramp", "lapis-v4a-hst", 1, sus_rec=65.0, first_sus=43),
            _mk_row("flash_crowd", "lapis-r-plus", 1, p95=2.0, p99=4.0),
            _mk_row("flash_crowd", "lapis-v4a-hst", 1, p95=2.1, p99=4.2),
        ]
        good_gates = v4eval.evaluate_v4_promotion_gates(good_rows)
        self.assertTrue(good_gates["promote_v4a_hst"])
        self.assertTrue(good_gates["latency_gate_pass"])
        self.assertTrue(good_gates["ramp_no_regression_pass"])

        # 4. cron_shift_at_s forwarded + <=900s enforced + --paired-shadow dry-run works
        args_ns = v4eval.build_parser().parse_args(["--warmup-s", "60", "--sustain-s", "300", "--recovery-s", "60"])
        job, extra = v4eval._build_benign_job_and_cfg("legitimate_cron_size_shift", "r1", 7001, args_ns)
        self.assertEqual(job["cron_shift_at_s"], 60.0)
        self.assertEqual(extra["cron_shift_at_s"], 60.0)

        with self.assertRaises(SystemExit):
            v4eval.main(["--dry-run", "--warmup-s", "60", "--sustain-s", "800", "--recovery-s", "60"])

        with tempfile.TemporaryDirectory() as tmpdir:
            runs_dir = Path(tmpdir) / "v4_paired_dry"
            dry_lines = []
            rc = v4eval.main(
                [
                    "--dry-run", "--paired-shadow", "--pps", "1000",
                    "--warmup-s", "10", "--sustain-s", "20", "--recovery-s", "10",
                    "--runs-dir", str(runs_dir),
                ],
                runner=v4eval.lc.DryRunner(out=dry_lines.append),
            )
            self.assertEqual(rc, 0)
            rep = json.loads((runs_dir / "comparison_report.json").read_text())
            self.assertEqual(len(rep["runs"]), 36)
            self.assertEqual({r["engine"] for r in rep["runs"]}, set(v4eval.V4_ENGINE_NAMES))
            self.assertEqual(sum(1 for ln in dry_lines if "lapis_run" in ln), 6)

    def test_full_six_regime_canonical_controller_promotion_and_fp_rejection(self):
        from ml.pipelines.macro.verify_parity import C_TCP, C_UDP, L_NS, CanonicalV4Controller

        def _make_obs(row, *, cls_override=None, l3_rate=1000):
            if cls_override is not None:
                pps = 200
                szh = [200, 0, 0, 0, 0, 0, 0, 0]
                return {
                    "dt_ns": L_NS, "off_pkts": pps, "off_bytes": pps * 128,
                    "off_struct_ok": pps, "off_ver_pre": pps, "off_opener": 6, "off_unver_req": 0,
                    "off_port_anom": 0, "unv_top8": 0,
                    "hs_ack_matched": 6, "rev_synack_tx": 6,
                    "udp_srv_new": 0, "rev_udp_promoted": 0,
                    "dns_bad_or_incomp": 0, "icmp_bad_err_or_unp": 0, "arp_unsol_reply": 0,
                    "l3_rate": l3_rate, "floor_pps": 300,
                    "szh": szh, "sub_unv": [0] * 16, "cls": cls_override,
                    "x_missing": 0, "valid": 1, "blind_egress": 0,
                }
            pps = row["target_pps"]
            atk = int(round(pps * row["attack_frac"]))
            ben = max(1, pps - atk)
            if row["proto"] == "udp":
                ver, op, unv, hs_ack, rev_synack, cls_id, floor_pps = pps, 0, 0, 0, 0, C_UDP, 300
            else:
                ver = int(ben * 0.94)
                syn_ben = max(1, int(ben * 0.03))
                op = syn_ben + atk
                unv = pps - ver
                hs_ack = syn_ben
                rev_synack = syn_ben + atk
                cls_id = C_TCP
                floor_pps = 500
            szh = [int(round(pps * w)) for w in row["sz_weights"]]
            diff = pps - sum(szh)
            if diff != 0:
                szh[0] = max(0, szh[0] + diff)
            sub = [unv // 16 + (1 if i < (unv % 16) else 0) for i in range(16)]
            top8 = min(unv, int(round(unv * row["top8_frac"])))
            return {
                "dt_ns": L_NS, "off_pkts": pps, "off_bytes": pps * 400,
                "off_struct_ok": pps, "off_ver_pre": ver, "off_opener": op, "off_unver_req": 0,
                "off_port_anom": 0, "unv_top8": max(1, top8) if unv > 0 else 0,
                "hs_ack_matched": hs_ack, "rev_synack_tx": rev_synack,
                "udp_srv_new": 0, "rev_udp_promoted": 0,
                "dns_bad_or_incomp": 0, "icmp_bad_err_or_unp": 0, "arp_unsol_reply": 0,
                "l3_rate": l3_rate, "floor_pps": floor_pps,
                "szh": szh, "sub_unv": sub, "cls": cls_id,
                "x_missing": 0, "valid": 1, "blind_egress": 0,
            }

        all_rows = []
        raw_by_key = {}
        for reg in v4gen.REGIMES:
            tl = v4gen.build_regime_timeline(reg, pps=600, warmup_s=60, sustain_s=150, recovery_s=60, l3_rate=1000)
            target_cls = C_UDP if reg == "verified_udp_slow_ramp" else C_TCP
            for eng, use_hst in (("lapis-r-plus", False), ("lapis-v4a-hst", True)):
                ctrls = {c: CanonicalV4Controller(use_hst=use_hst) for c in range(5)}
                epochs = []
                for row in tl:
                    for c in range(5):
                        obs = _make_obs(row, cls_override=(None if c == target_cls else c), l3_rate=1000)
                        mode = ctrls[c].step(obs)
                        epochs.append({
                            "t_s": row["t_s"],
                            "phase": row["phase"],
                            "cls": c,
                            "mode": mode,
                            "abstained": 0,
                        })
                phases = v4eval.summarize_v4_epochs(epochs, tl, target_cls=target_cls)
                row_obj = {
                    "run_id": f"{reg}__{eng}__r1",
                    "regime": reg,
                    "engine": eng,
                    "repeat": 1,
                    "valid": True,
                    "benign": {"min_sr_pct": 100.0, "max_p95_ms": 1.5, "max_p99_ms": 3.0},
                    "phases": phases,
                }
                all_rows.append(row_obj)
                raw_by_key[(reg, eng)] = (epochs, tl, target_cls)

        gates = v4eval.evaluate_v4_promotion_gates(all_rows)
        self.assertTrue(gates["fpr_gate_pass"], f"unexpected FPR gate failure: {gates}")
        self.assertEqual(gates["max_hst_benign_attack_fpr_pct"], 0.0)
        self.assertTrue(gates["sr_gate_pass"])
        self.assertTrue(gates["latency_gate_pass"])
        self.assertTrue(gates["ramp_no_regression_pass"])
        self.assertTrue(gates["promote_v4a_hst"])
        self.assertTrue(gates["early_warning_advantages"])

        # Pulsing sustain attack recall & bounded recovery cooldown verified
        pulsing_hst = next(r for r in all_rows if r["regime"] == "pulsing_on_off_evasion" and r["engine"] == "lapis-v4a-hst")
        self.assertGreater(pulsing_hst["phases"]["sustain"]["attack_recall_pct"], 95.0)
        self.assertEqual(pulsing_hst["phases"]["sustain"]["ge_suspect_recall_pct"], 100.0)
        self.assertLessEqual(pulsing_hst["phases"]["recovery"]["recovery_attack_cooldown_s"], 10.0)

        # Cron size shift documents 0% ATTACK and >=95% SUSPECT (production A16-7 HST splits)
        cron_hst = next(r for r in all_rows if r["regime"] == "legitimate_cron_size_shift" and r["engine"] == "lapis-v4a-hst")
        self.assertEqual(cron_hst["phases"]["sustain"]["attack_pct"], 0.0)
        self.assertGreaterEqual(cron_hst["phases"]["sustain"]["suspect_pct"], 95.0)

        # Negative falsification checks: real >0.1% FPs MUST still fail fpr_gate_pass
        # 1) Benign regime FP (flash_crowd sustain)
        fc_epochs, fc_tl, fc_tcls = raw_by_key[("flash_crowd", "lapis-v4a-hst")]
        fc_bad_epochs = [dict(e) for e in fc_epochs]
        for e in fc_bad_epochs:
            if e["phase"] == "sustain" and e["cls"] == C_TCP and e["t_s"] in (70, 71):
                e["mode"] = 2
        fc_bad_rows = [
            dict(r, phases=v4eval.summarize_v4_epochs(fc_bad_epochs, fc_tl, target_cls=fc_tcls))
            if (r["regime"] == "flash_crowd" and r["engine"] == "lapis-v4a-hst") else r
            for r in all_rows
        ]
        self.assertFalse(v4eval.evaluate_v4_promotion_gates(fc_bad_rows)["fpr_gate_pass"])

        # 2) Non-target-class (cls=3 UDP) FP during pulsing_on_off_evasion sustain
        p_epochs, p_tl, p_tcls = raw_by_key[("pulsing_on_off_evasion", "lapis-v4a-hst")]
        p_bad_epochs = [dict(e) for e in p_epochs]
        for e in p_bad_epochs:
            if e["phase"] == "sustain" and e["cls"] == C_UDP and e["t_s"] in (70, 71):
                e["mode"] = 2
        p_bad_rows = [
            dict(r, phases=v4eval.summarize_v4_epochs(p_bad_epochs, p_tl, target_cls=p_tcls))
            if (r["regime"] == "pulsing_on_off_evasion" and r["engine"] == "lapis-v4a-hst") else r
            for r in all_rows
        ]
        self.assertFalse(v4eval.evaluate_v4_promotion_gates(p_bad_rows)["fpr_gate_pass"])

        # 3) Post-cooldown (t >= recovery_start + 12) target_cls M_ATTACK in low_and_slow_ramp recovery
        r_epochs, r_tl, r_tcls = raw_by_key[("low_and_slow_ramp", "lapis-v4a-hst")]
        r_bad_epochs = [dict(e) for e in r_epochs]
        for e in r_bad_epochs:
            if e["phase"] == "recovery" and e["cls"] == r_tcls and e["t_s"] in (230, 231):
                e["mode"] = 2
        r_bad_rows = [
            dict(r, phases=v4eval.summarize_v4_epochs(r_bad_epochs, r_tl, target_cls=r_tcls))
            if (r["regime"] == "low_and_slow_ramp" and r["engine"] == "lapis-v4a-hst") else r
            for r in all_rows
        ]
        self.assertFalse(v4eval.evaluate_v4_promotion_gates(r_bad_rows)["fpr_gate_pass"])

    def test_poll_1hz_metrics_zero_drift_under_120ms_bpftool_latency(self):
        tl = v4gen.build_regime_timeline("pulsing_on_off_evasion", pps=600, warmup_s=60, sustain_s=300, recovery_s=60)
        args_ns = v4eval.build_parser().parse_args(["--warmup-s", "60", "--sustain-s", "300", "--recovery-s", "60"])
        clk_state = {"now": 1000.0, "i": 0}

        def mono():
            return clk_state["now"]

        def sleep(sec: float):
            if sec > 0:
                clk_state["now"] += float(sec)

        sampled = []

        def sample_fn(t_s: int, ph: str, dt: float, elapsed: float):
            # Simulate 80..120 ms/iter synchronous bpftool + procfs overhead
            clk_state["now"] += 0.08 + 0.04 * (clk_state["i"] % 2)
            clk_state["i"] += 1
            sampled.append({
                "t_s": t_s,
                "phase": ph,
                "dt": dt,
                "elapsed": elapsed,
                "is_attack_gt": tl[t_s]["is_attack_gt"],
            })

        def poll_done():
            return clk_state["now"] >= 1000.0 + 420.1

        v4eval._poll_1hz_metrics(tl, 420.0, args_ns, poll_done, sample_fn, mono=mono, sleep=sleep)
        self.assertGreaterEqual(len(sampled), 419)
        max_drift = max(abs(r["t_s"] - r["elapsed"]) for r in sampled if r["t_s"] < len(tl) - 1)
        self.assertLess(max_drift, 0.5)
        for r in sampled:
            self.assertEqual(r["phase"], tl[r["t_s"]]["phase"])
            # Pulsing ON/OFF pattern at t_s stays strictly synchronized with timeline
            if r["phase"] == "sustain":
                expected_on = ((r["t_s"] - 60) % 7) < 3
                self.assertEqual(r["is_attack_gt"], expected_on)

    def test_send_batch_http_backpressure_coupling_and_clean_keepalive_close(self):
        # 1. Complete HTTP BlockingIOError backpressure -> 0 uncoupled attack SYNs emitted
        class BackpressuredHttpPool:
            def __init__(self):
                self.calls = 0
            def send_request(self, _sz, _src_limit):
                self.calls += 1
                return 0, 0

        clk = _VirtualClock()
        tl_low = v4gen.build_regime_timeline("low_and_slow_ramp", pps=500, warmup_s=1, sustain_s=5, recovery_s=0)
        atk_sent_calls = []
        pool_zero = BackpressuredHttpPool()
        sender_zero = v4gen.PacedBatchSender(
            quota=v4gen.BatchQuotaPlanner(),
            rng=random.Random(1),
            send_atk_fn=lambda n: (atk_sent_calls.append(n), n)[-1],
            http_pool=pool_zero,
        )
        res_zero = v4gen.run_paced_loop(tl_low, sender_zero.send_batch, mono=clk.mono, wall=clk.wall, sleep=clk.sleep)
        self.assertGreater(pool_zero.calls, 0)
        self.assertEqual(sum(atk_sent_calls), 0)
        self.assertEqual(res_zero["per_second"][1]["tx_packets"], 0)

        # Even at 18% attack_frac (batch_sz=5), BlockingIOError emits 0 attack packets (never 100%)
        tl_hi = [dict(tl_low[1], attack_frac=0.18, t_s=0, phase="sustain")]
        atk_hi = []
        sender_hi = v4gen.PacedBatchSender(
            quota=v4gen.BatchQuotaPlanner(),
            rng=random.Random(2),
            send_atk_fn=lambda n: (atk_hi.append(n), n)[-1],
            http_pool=BackpressuredHttpPool(),
        )
        clk2 = _VirtualClock()
        v4gen.run_paced_loop(tl_hi, sender_hi.send_batch, mono=clk2.mono, wall=clk2.wall, sleep=clk2.sleep)
        self.assertEqual(sum(atk_hi), 0)

        # 2. Partial HTTP backpressure (50% success) preserves ~18% attack fraction
        class HalfHttpPool:
            def __init__(self):
                self.n = 0
            def send_request(self, _sz, _src_limit):
                self.n += 1
                if self.n % 2 == 0:
                    return 0, 0
                return 1, 200

        atk_half = []
        sender_half = v4gen.PacedBatchSender(
            quota=v4gen.BatchQuotaPlanner(),
            rng=random.Random(3),
            send_atk_fn=lambda n: (atk_half.append(n), n)[-1],
            http_pool=HalfHttpPool(),
        )
        clk3 = _VirtualClock()
        res_half = v4gen.run_paced_loop(
            [dict(tl_low[1], attack_frac=0.18, t_s=i, phase="sustain") for i in range(4)],
            sender_half.send_batch,
            mono=clk3.mono, wall=clk3.wall, sleep=clk3.sleep,
        )
        tot_atk_half = sum(atk_half)
        tot_tx_half = res_half["tx_packets"]
        self.assertGreater(tot_tx_half, 0)
        frac_half = tot_atk_half / float(tot_tx_half)
        self.assertTrue(0.14 <= frac_half <= 0.22, f"unexpected coupled attack_frac={frac_half:.3f}")

        # 3. _HttpKeepAlivePool.close() sends clean FIN (shutdown SHUT_WR) and yields 0 node3 aborted resets
        sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "node3"))
        import node3_service  # noqa: E402

        async def _run_loopback_close_check():
            counters = node3_service.Counters()
            srv = await asyncio.start_server(
                lambda r, w: node3_service.http_client(r, w, "http", counters),
                "127.0.0.1", 0,
            )
            port = srv.sockets[0].getsockname()[1]
            pool = v4gen._HttpKeepAlivePool("127.0.0.1", port, ("127.0.0.1",), random.Random(9))
            loop = asyncio.get_running_loop()

            def _sync_send_and_close():
                for _ in range(12):
                    pkts, _ = pool.send_request(256, 1)
                    assert pkts == 1
                pool.close()

            await loop.run_in_executor(None, _sync_send_and_close)
            await asyncio.sleep(0.05)
            srv.close()
            await srv.wait_closed()
            return counters.snapshot([])

        snap = asyncio.run(_run_loopback_close_check())
        http_stats = snap.get("services", {}).get("http", {}).get("127.0.0.1", {})
        self.assertEqual(http_stats.get("served", 0), 12)
        self.assertEqual(http_stats.get("aborted", 0), 0)


if __name__ == "__main__":
    unittest.main()

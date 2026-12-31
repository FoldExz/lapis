#!/usr/bin/env python3
"""Offline unit & verification tests for paced_gen and probes/burst_sender extensions."""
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

        for bad_atk in ("192.168.10.1", "192.168.10.100", "192.168.10.107", "192.168.10.60", "192.168.10.2",
                        "198.18.10.10", "198.18.20.10", "10.0.0.1"):
            with self.assertRaises(ValueError):
                v4gen.validate_params("low_and_slow_ramp", pps=1000, attack_ips=[bad_atk])

        # VIP 198.18.20.10 is permitted and HTTP template uses nginx v2 /1k.bin
        v4gen.validate_params("low_and_slow_ramp", pps=1000, dst_ip="198.18.20.10")
        self.assertIn(b"GET /1k.bin HTTP/1.1", v4gen.MIN_HTTP_REQ)
        # burst_sender disjoint pool stays in 198.19.0.0/16 botnet range
        self.assertTrue(all(burst_sender._disjoint_src_ip(i).startswith("198.19.") for i in range(512)))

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

        # Realistic non-zero send latency (1.5 ms per 32-pkt batch at 4000 pps) must not
        # systematically throttle rate below target_pps via post_send-anchored min_catchup_due.
        clk_lat = _VirtualClock()
        def send_with_latency(_entry, cnt, _sec_tx):
            clk_lat.now += 1_500_000  # 1.5 ms HTTP keep-alive batch latency
            return cnt, cnt * 128

        res_lat = v4gen.run_paced_loop(tl, send_with_latency, mono=clk_lat.mono, wall=clk_lat.wall, sleep=clk_lat.sleep)
        self.assertLessEqual(abs(res_lat["offered_pps_drift_pct"]), 1.0)
        self.assertLessEqual(res_lat["max_abs_drift_pct"], 2.0)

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

        # 3. _HttpKeepAlivePool.close() sends clean FIN (shutdown SHUT_WR) and yields 0 aborted resets
        async def _run_loopback_close_check():
            stats = {"served": 0, "aborted": 0}

            async def _handle(reader, writer):
                try:
                    while True:
                        req = await reader.readuntil(b"\r\n\r\n")
                        if not req:
                            break
                        body = b"x" * 1024
                        resp = (
                            f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n"
                            "Connection: keep-alive\r\n\r\n"
                        ).encode("ascii") + body
                        writer.write(resp)
                        await writer.drain()
                        stats["served"] += 1
                except asyncio.IncompleteReadError as exc:
                    if exc.partial:
                        stats["aborted"] += 1
                except ConnectionResetError:
                    stats["aborted"] += 1
                finally:
                    writer.close()

            srv = await asyncio.start_server(_handle, "127.0.0.1", 0)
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
            return stats

        http_stats = asyncio.run(_run_loopback_close_check())
        self.assertEqual(http_stats.get("served", 0), 12)
        self.assertEqual(http_stats.get("aborted", 0), 0)


if __name__ == "__main__":
    unittest.main()

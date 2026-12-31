#!/usr/bin/env python3
"""Unit tests for testbed/node1/multi_attack_gen.py."""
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
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "common"))
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "node1"))

import frames  # noqa: E402
import multi_attack_gen as mag  # noqa: E402
import reflector  # noqa: E402

SRC_MAC = b"\x02\x11\x22\x33\x44\x55"
DST_MAC = b"\xbc\x24\x11\x62\x80\x25"


class MultiAttackGenTests(unittest.TestCase):
    def test_isolation_guards_refuse_unsafe_inputs(self):
        with self.assertRaisesRegex(SystemExit, "isolated-confirmed"):
            mag.main(["--seconds", "1"])

        for bad_ip in ("8.8.8.8", "10.0.0.101", "192.168.10.1", "192.168.10.2", "192.168.10.100", "192.168.10.65", "192.168.10.255"):
            with self.subTest(bad_ip=bad_ip):
                with self.assertRaises(ValueError):
                    mag.validate_lab_ip_pool([bad_ip])

        self.assertEqual(
            mag.validate_lab_ip_pool(["192.168.10.15", "192.168.10.200"]),
            ("192.168.10.15", "192.168.10.200"),
        )

    def test_all_five_vector_builders_produce_valid_randomized_frames(self):
        rng = random.Random(42)
        prof = mag.sample_morph_profile(rng, mag.SAFE_LAB_IPS, epoch_idx=0)
        # Force broader coverage of optional flags/frags/spoofs in this deterministic check
        prof["arp_spoof_prob"] = 0.5
        prof["arp_reply_prob"] = 0.5
        prof["tcp_anom_prob"] = 0.1
        prof["udp_frag_prob"] = 0.3

        arp_ops, arp_spoofs, arp_sizes = set(), set(), set()
        icmp_types, icmp_ttls, icmp_sizes = set(), set(), set()
        tcp_flags, tcp_ttls, tcp_sizes = set(), set(), set()
        udp_frags, udp_ttls, udp_sizes = set(), set(), set()
        dns_qtypes, dns_resp_sizes, dns_ttls = set(), set(), set()

        for _ in range(60):
            src_ip = rng.choice(prof["active_ips"])

            # 1. ARP
            arp_pkt = mag.build_arp_frame(rng, SRC_MAC, DST_MAC, src_ip, prof)
            self.assertEqual(arp_pkt[12:14], b"\x08\x06")
            self.assertGreaterEqual(len(arp_pkt), 60)
            op = struct.unpack_from("!H", arp_pkt, 20)[0]
            arp_ops.add(op)
            arp_spoofs.add(arp_pkt[6:12] != arp_pkt[22:28])
            arp_sizes.add(len(arp_pkt))

            # 2. ICMP
            icmp_pkt = mag.build_icmp_frame(rng, SRC_MAC, DST_MAC, src_ip, prof)
            self.assertEqual(icmp_pkt[12:15], b"\x08\x00\x45")
            self.assertEqual(icmp_pkt[23], 1)
            self.assertEqual(socket.inet_ntoa(icmp_pkt[30:34]), frames.VICTIM_IP)
            self.assertEqual(frames.checksum(icmp_pkt[14:34]), 0)
            self.assertEqual(frames.checksum(icmp_pkt[34:]), 0)
            icmp_types.add(icmp_pkt[34])
            icmp_ttls.add(icmp_pkt[22])
            icmp_sizes.add(len(icmp_pkt))

            # 3. TCP
            tcp_pkt = mag.build_tcp_frame(rng, SRC_MAC, DST_MAC, src_ip, prof)
            self.assertEqual(tcp_pkt[12:15], b"\x08\x00\x45")
            self.assertEqual(tcp_pkt[23], 6)
            self.assertEqual(socket.inet_ntoa(tcp_pkt[30:34]), frames.VICTIM_IP)
            self.assertEqual(frames.checksum(tcp_pkt[14:34]), 0)
            ip_total = struct.unpack_from("!H", tcp_pkt, 16)[0]
            self.assertGreaterEqual(len(tcp_pkt), max(60, 14 + ip_total))
            pseudo_tcp = tcp_pkt[26:34] + struct.pack("!BBH", 0, 6, ip_total - 20) + tcp_pkt[34:14 + ip_total]
            self.assertEqual(frames.checksum(pseudo_tcp), 0)
            tcp_flags.add(tcp_pkt[47])
            tcp_ttls.add(tcp_pkt[22])
            tcp_sizes.add(len(tcp_pkt))

            # 4. UDP
            udp_pkt = mag.build_udp_frame(rng, SRC_MAC, DST_MAC, src_ip, prof)
            self.assertEqual(udp_pkt[12:15], b"\x08\x00\x45")
            self.assertEqual(udp_pkt[23], 17)
            self.assertEqual(socket.inet_ntoa(udp_pkt[30:34]), frames.VICTIM_IP)
            self.assertEqual(frames.checksum(udp_pkt[14:34]), 0)
            frag_off = struct.unpack_from("!H", udp_pkt, 20)[0] & 0x1FFF
            udp_frags.add(frag_off > 0)
            if frag_off == 0:
                ip_total = struct.unpack_from("!H", udp_pkt, 16)[0]
                pseudo_udp = udp_pkt[26:34] + struct.pack("!BBH", 0, 17, ip_total - 20) + udp_pkt[34:]
                self.assertIn(frames.checksum(pseudo_udp), (0, 0xFFFF))
            udp_ttls.add(udp_pkt[22])
            udp_sizes.add(len(udp_pkt))

            # 5. DNS query -> reflector.answer() compatibility
            rip = rng.choice(mag.DNS_REFLECTOR_IPS)
            dns_pkt = mag.build_dns_query_frame(rng, SRC_MAC, DST_MAC, rip, "multi7007", prof)
            self.assertEqual(dns_pkt[12:15], b"\x08\x00\x45")
            self.assertEqual(dns_pkt[23], 17)
            self.assertEqual(socket.inet_ntoa(dns_pkt[26:30]), frames.VICTIM_IP)
            self.assertEqual(socket.inet_ntoa(dns_pkt[30:34]), rip)
            self.assertEqual(frames.checksum(dns_pkt[14:34]), 0)
            parsed = reflector.answer(dns_pkt[42:])
            self.assertIsNotNone(parsed)
            tok, reply = parsed
            self.assertEqual(tok, "multi7007")
            dns_qtypes.add(struct.unpack_from("!H", dns_pkt, len(dns_pkt) - 15)[0])
            dns_resp_sizes.add(len(reply))
            dns_ttls.add(dns_pkt[22])

        self.assertEqual(arp_ops, {1, 2})
        self.assertEqual(arp_spoofs, {True, False})
        self.assertGreaterEqual(len(icmp_types), 2)
        self.assertGreater(len(icmp_ttls), 5)
        self.assertGreater(len(icmp_sizes), 5)
        self.assertGreaterEqual(len(tcp_flags), 2)
        self.assertGreater(len(tcp_ttls), 5)
        self.assertGreater(len(tcp_sizes), 5)
        self.assertEqual(udp_frags, {True, False})
        self.assertGreater(len(udp_ttls), 5)
        self.assertGreater(len(udp_sizes), 5)
        self.assertGreater(len(dns_resp_sizes), 3)
        self.assertGreater(len(dns_ttls), 5)

    def test_morph_epochs_and_raw_bank_cover_all_classes(self):
        rng = random.Random(101)
        p0 = mag.sample_morph_profile(rng, mag.SAFE_LAB_IPS, morph_min_s=5.0, morph_max_s=10.0, epoch_idx=0)
        p1 = mag.sample_morph_profile(rng, mag.SAFE_LAB_IPS, morph_min_s=5.0, morph_max_s=10.0, epoch_idx=1)

        self.assertTrue(5.0 <= p0["duration_s"] <= 10.0)
        self.assertTrue(5.0 <= p1["duration_s"] <= 10.0)
        self.assertIn(p0["tactic"], mag.EPOCH_TACTICS)
        self.assertNotEqual(p0["class_weights"], p1["class_weights"])
        self.assertNotEqual(p0["active_ips"], p1["active_ips"])
        self.assertTrue(all(p0["class_weights"][c] > 0 for c in mag.RAW_CLASSES))

        p0_rot = mag.rotate_profile_ips(rng, p0, mag.SAFE_LAB_IPS)
        self.assertNotEqual(p0_rot["active_ips"], p0["active_ips"])
        self.assertEqual(p0_rot["l3_size_min"], p0["l3_size_min"])

        bank = mag.build_raw_bank(rng, SRC_MAC, DST_MAC, p0, pool_size=256, batch=64)
        self.assertEqual(bank["n_batches"], 4)
        self.assertEqual(len(bank["frames"]), 256)
        self.assertTrue(all(bank["class_counts"][c] >= 1 for c in mag.RAW_CLASSES))

    def test_default_seed_is_non_deterministic_and_defaults_to_10min(self):
        defaults = mag.build_parser().parse_args([])
        self.assertEqual(defaults.seconds, 600.0)
        self.assertIsNone(defaults.seed)
        self.assertEqual(defaults.pool_size, 4096)

    def test_run_multi_attack_morphs_and_rotates_with_mocked_socket(self):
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
            return cnt

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            out1 = tmp_path / "multi_report_1.json"
            out2 = tmp_path / "multi_report_2.json"
            argv_base = [
                "--iface", "eth_lab0",
                "--seconds", "0.9",
                "--pps", "4000",
                "--batch", "32",
                "--pool-size", "128",
                "--morph-min-s", "0.25",
                "--morph-max-s", "0.35",
                "--ip-rot-min-s", "0.08",
                "--ip-rot-max-s", "0.12",
                "--isolated-confirmed",
            ]

            with mock.patch.object(mag.os, "geteuid", return_value=0), \
                 mock.patch.object(mag.node1_gen, "assert_lab_iface"), \
                 mock.patch.object(mag.Path, "read_text", return_value="02:11:22:33:44:55\n"), \
                 mock.patch.object(mag, "_discover_reflectors", return_value=[]), \
                 mock.patch.object(mag.socket, "socket", return_value=FakeSock()), \
                 mock.patch.object(mag._LIBC, "sendmmsg", side_effect=fake_sendmmsg), \
                 mock.patch.object(mag.node1_gen, "read_host_metrics", return_value={}):
                self.assertEqual(mag.run_multi_attack(mag.build_parser().parse_args([*argv_base, "--seed", "101", "--out", str(out1)])), 0)
                self.assertEqual(mag.run_multi_attack(mag.build_parser().parse_args([*argv_base, "--seed", "102", "--out", str(out2)])), 0)

            d1 = json.loads(out1.read_text())
            d2 = json.loads(out2.read_text())
            self.assertNotEqual(d1["seed"], d2["seed"])
            self.assertEqual(d1["raw_tx_packets"] + d2["raw_tx_packets"], sum(sent_batches))
            self.assertTrue(all(1 <= cnt <= 32 for cnt in sent_batches))
            self.assertGreaterEqual(d1["morph_epochs"], 2)
            self.assertGreaterEqual(d1["ip_rotations"], 1)

    def test_disjoint_ip_pool_spans_254_slash24s_and_keeps_arp_local(self):
        pool = mag.build_disjoint_ip_pool(1024)
        self.assertEqual(len(pool), 1024)
        slash24s = {".".join(ip.split(".")[:3]) for ip in pool}
        self.assertEqual(len(slash24s), 254)
        self.assertTrue(all(ip.startswith("198.19.") and not ip.startswith("198.19.0.") for ip in pool))
        self.assertEqual(mag.validate_lab_ip_pool(pool[:10], allow_disjoint_rfc2544=True), pool[:10])
        for forbidden in ("198.18.0.2", "198.18.10.10", "198.18.20.10", "198.18.200.1"):
            with self.assertRaises(ValueError):
                mag.validate_lab_ip_pool([forbidden], allow_disjoint_rfc2544=True)
        self.assertEqual(mag.validate_victim_ip("198.18.20.10"), "198.18.20.10")
        rng = random.Random(77)
        prof = mag.sample_morph_profile(rng, pool, epoch_idx=0, include_dns_direct=True)
        self.assertGreaterEqual(len(prof["active_ips"]), 256)
        bank = mag.build_raw_bank(rng, SRC_MAC, DST_MAC, prof, pool_size=256, batch=64, include_dns_direct=True, ip_mode="disjoint")
        for cls_name, pkt in zip(bank["frame_classes"], bank["frames"]):
            if cls_name == "arp":
                spa = socket.inet_ntoa(pkt[28:32])
                self.assertIn(spa, mag.SAFE_LAB_IPS)
            else:
                src = socket.inet_ntoa(pkt[26:30])
                self.assertTrue(src.startswith("198.19.") and not src.startswith("198.19.0."))

    def test_cgnat_shared24_pool_and_pure_syn_min_60b_padding(self):
        # CGNAT attack pool 100.64.24.100..254 is accepted and disjoint from benign .10..41
        self.assertEqual(
            mag.validate_lab_ip_pool(["100.64.24.100", "100.64.24.254"]),
            ("100.64.24.100", "100.64.24.254"),
        )
        for benign_cgnat in ("100.64.24.10", "100.64.24.25", "100.64.24.41"):
            with self.assertRaises(ValueError):
                mag.validate_lab_ip_pool([benign_cgnat])

        # Force pure SYN with zero payload: must be padded to 60 B L2 while keeping ip->tot_len == 40
        rng = random.Random(7)
        prof = mag.sample_morph_profile(rng, mag.CGNAT_SHARED24_IPS, epoch_idx=0)
        prof["tcp_flags"] = (0x02,)
        prof["tcp_anom_prob"] = 0.0
        prof["tcp_evasion_prob"] = 0.0
        saw_pure_syn = False
        for _ in range(30):
            pkt = mag.build_tcp_frame(rng, SRC_MAC, DST_MAC, "100.64.24.100", prof)
            self.assertGreaterEqual(len(pkt), 60)
            ip_total = struct.unpack_from("!H", pkt, 16)[0]
            self.assertEqual(frames.checksum(pkt[14:34]), 0)
            pseudo = pkt[26:34] + struct.pack("!BBH", 0, 6, ip_total - 20) + pkt[34:14 + ip_total]
            self.assertEqual(frames.checksum(pseudo), 0)
            if ip_total == 40:
                self.assertEqual(len(pkt), 60)
                saw_pure_syn = True
        self.assertTrue(saw_pure_syn)


if __name__ == "__main__":
    unittest.main()

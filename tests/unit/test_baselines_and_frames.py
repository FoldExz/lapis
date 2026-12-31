"""Checks for active comparator, frame builder, and BPF metric helpers."""

from pathlib import Path
import socket
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "node1"))

import frames  # noqa: E402
import multi_attack_gen as mag  # noqa: E402
from experiments.benchmarks import baselines  # noqa: E402
from experiments.testbed.common import bpf_metrics  # noqa: E402


class TestBpfMapParsers(unittest.TestCase):
    def test_parse_verdict_dump_formatted_and_hex(self):
        formatted_dump = [
            {"formatted": {"key": 1, "values": [{"cpu": 0, "value": 100}, {"cpu": 1, "value": 50}]}},
            {"formatted": {"key": 2, "values": [{"cpu": 0, "value": 200}, {"cpu": 1, "value": 25}]}},
            {"formatted": {"key": 3, "values": [{"cpu": 0, "value": 300}]}},
        ]
        res = bpf_metrics.parse_verdict_dump(formatted_dump)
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
        res_hex = bpf_metrics.parse_verdict_dump(hex_dump)
        self.assertEqual(res_hex, {"rx": 250, "aborted": 0, "drop": 50, "pass": 120, "tx": 80, "redirect": 0})

    def test_parse_why_lookup_formatted_and_hex(self):
        n_slots = len(bpf_metrics.CLS_NAMES) * len(bpf_metrics.WHY_NAMES)
        cpu0 = [0] * n_slots
        cpu1 = [0] * n_slots
        tcp_base = bpf_metrics.CLS_NAMES.index("tcp") * len(bpf_metrics.WHY_NAMES)
        cpu0[tcp_base + bpf_metrics.WHY_NAMES.index("W_CHALLENGE_TX")] = 500
        cpu1[tcp_base + bpf_metrics.WHY_NAMES.index("W_CHALLENGE_TX")] = 250
        cpu0[tcp_base + bpf_metrics.WHY_NAMES.index("W_CHALLENGE_OK")] = 32
        cpu1[tcp_base + bpf_metrics.WHY_NAMES.index("W_DROP_BLOCKED")] = 118

        formatted = {"formatted": {"values": [{"cpu": 0, "value": {"c": cpu0}}, {"cpu": 1, "value": {"c": cpu1}}]}}
        parsed = bpf_metrics.parse_why_lookup(formatted)
        self.assertEqual(parsed["tcp"]["W_CHALLENGE_TX"], 750)
        self.assertEqual(parsed["tcp"]["W_CHALLENGE_OK"], 32)
        self.assertEqual(parsed["tcp"]["W_DROP_BLOCKED"], 118)

        raw_bytes = struct.pack(f"<{n_slots}Q", *cpu0)
        raw_lookup = {"values": [{"cpu": 0, "value": [f"0x{b:02x}" for b in raw_bytes]}]}
        parsed_raw = bpf_metrics.parse_why_lookup(raw_lookup)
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
        grants = bpf_metrics.parse_verified_dump(dump, dst_ip="192.168.10.3", dport=19002)
        self.assertEqual(grants, {"198.20.10.10": 123456789000, "198.21.11.10": 987654321000})

    def test_a06_strict_bpf_parser_guards(self):
        with self.assertRaises(ValueError):
            bpf_metrics.parse_verdict_dump([])
        with self.assertRaises(ValueError):
            bpf_metrics.parse_verdict_dump([{"key": ["0x01", "0x00"], "values": [{"value": 1}]}])
        with self.assertRaisesRegex(ValueError, "incomplete"):
            bpf_metrics.parse_verdict_dump_directional(
                [{"key": 1, "values": [{"value": 1}]}], strict=True)
        with self.assertRaises(ValueError):
            bpf_metrics.parse_why_lookup({})
        with self.assertRaises(ValueError):
            bpf_metrics.parse_why_lookup({"values": [{"cpu": 0, "value": ["0x01", "0x00"]}]})
        with self.assertRaises(ValueError):
            bpf_metrics.parse_verified_dump([{"key": ["0x01"] * 8, "value": ["0x00"] * 24}])
        with self.assertRaises(ValueError):
            bpf_metrics.parse_verified_dump([{"key": ["0x01"] * 16, "value": ["0x00"] * 8}])



class TestBaselinesAndFrames(unittest.TestCase):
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

    def test_host_baselines_rendering_and_nft_counter_parsing(self):
        nft_txt = baselines.render_nftables_ruleset("ens18", protected_ip="192.168.10.2", hook="input")
        self.assertIn("type filter hook prerouting priority raw; policy accept;", nft_txt)
        self.assertIn("ip daddr != 192.168.10.2 accept", nft_txt)
        self.assertIn("notrack", nft_txt)
        self.assertIn('comment "drop_syn"', nft_txt)

        nfq_txt = baselines.render_nfq_queue_ruleset("ens18", queue_num=2, hook="input", protected_ip="192.168.10.2")
        self.assertIn("hook input priority filter", nfq_txt)
        self.assertIn('iifname "ens18" ip daddr 192.168.10.2 counter queue to symhash mod 2 offset 2 comment', nfq_txt)
        self.assertIn('oifname "ens18" ip saddr 192.168.10.2 notrack', nfq_txt)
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


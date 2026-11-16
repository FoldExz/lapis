"""Determinism and isolation tests for the 5 opt-in supplemental arms."""
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for p in (ROOT / "testbed/common", ROOT / "testbed/node1", ROOT / "testbed/node2", ROOT / "ml_lapis"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import attack_profiles as ap  # noqa: E402
from benign import defaults as bdef  # noqa: E402
from benign import probes  # noqa: E402
import lapis_campaign as lc  # noqa: E402
import lapis_controller as ctrl  # noqa: E402
import node1_gen as ng  # noqa: E402
import pcap_to_e13 as e13  # noqa: E402

# Frozen from baseline git commit 5c36d70 (all 36 existing arms: attack schedule + 7-protocol benign traces).
BASELINE_DIGESTS = {
    1001: (
        "bdd372992cca397757d0a233dcaa23725b8f02a6d340402c71b79b140bf56abf",
        "0cade0b2518abad86520a7132e356cf56d304923e8d34db718e1bbe6dc2e1c65",
    ),
    2002: (
        "4d1e22963330ce534b300046ab2382c9d0a3490b46996f17ec7af3329fd72cd6",
        "6498f52fbed1705cfbeccec367dfaebbf523b3950bd1d828a99c7df8810c8f39",
    ),
}


def _seed_trace_digests(seed: int):
    jobs = lc.build_lapis_jobs(seed=seed)
    arm_traces = []
    for j in jobs:
        bcfg = ng.build_benign_cfg(j)
        kind_traces = {}
        for idx, k in enumerate(bdef.KINDS):
            g = probes.grid(0, bcfg, k, idx)
            ops = []
            for n in range(len(g)):
                rng = probes._op_rng(bcfg, k, n)
                if k in ("http", "https"):
                    ops.append((n % 3 == 0, rng.choice(probes.HTTP_CHOICES)))
                elif k == "udp":
                    ops.append((rng.choice((9000, 9001, 9002)), rng.choice(probes.UDP_SIZES)))
                elif k == "dns":
                    ops.append(rng.choice(probes.DNS_LABELS))
                elif k == "icmp":
                    ops.append(rng.choice(probes.ICMP_SIZES))
            kind_traces[k] = [g, ops]
        atk = (
            ap.reflector_indices(j["arm"])
            if j["profile"] == "dns-amp"
            else ([] if j["profile"] == "control" else ap.workload_schedule(j))
        )
        arm_traces.append((j["arm"], bcfg, kind_traces, atk))
    jobs_sha = hashlib.sha256(json.dumps(jobs, sort_keys=True).encode()).hexdigest()
    arms_sha = hashlib.sha256(json.dumps(arm_traces, sort_keys=True).encode()).hexdigest()
    return jobs, jobs_sha, arms_sha


class SupplementalDeterminismTest(unittest.TestCase):
    def test_baseline_36_arms_identical_to_5c36d70(self):
        for seed, expected in BASELINE_DIGESTS.items():
            jobs, jobs_sha, arms_sha = _seed_trace_digests(seed)
            self.assertEqual(len(jobs), 36)
            self.assertEqual((jobs_sha, arms_sha), expected, f"seed {seed} baseline drifted")

    def test_supplemental_arms_valid_and_isolated(self):
        jobs = lc.build_supplemental_jobs(seed=1001, enforce=False)
        self.assertEqual([j["arm"] for j in jobs], list(ap.SUPPLEMENTAL_ARMS))
        self.assertEqual(len(lc.build_lapis_jobs(seed=1001, include_supplemental=True)), 41)

        crowd_octets = {int(ip.rsplit(".", 1)[1]) for ip in ap.CROWD_BENIGN_SOURCES}
        self.assertEqual(crowd_octets, set(range(60, 74)))
        self.assertTrue(crowd_octets.isdisjoint(set(range(10, 18))))
        self.assertTrue(crowd_octets.isdisjoint(set(range(100, 108))))
        self.assertTrue(crowd_octets.isdisjoint(set(range(120, 240))))

        for ip in ap.CROWD_BENIGN_SOURCES:
            self.assertEqual(probes._crowd_mac_for_ip(ip), ap.mac_for_ip(ip)[0])

        for job in jobs:
            ng.validate_job(job)
            bcfg = ng.build_benign_cfg(job)
            if job["arm"] in ("single_arp", "single_icmp", "single_syn"):
                self.assertEqual(ctrl.arm_kind(job), "stimulus")
                _, items = ng.plan_items(job)
                ips = {it["ip"] for it in items}
                self.assertEqual(len(ips), 1)
                self.assertFalse("imperfect" in bcfg or "crowd_arp_sources" in bcfg)
            else:
                self.assertEqual(ctrl.arm_kind(job), "control")
                with self.assertRaises(ValueError):
                    ng.plan_items(job)

    def test_benign_imperfect_warmup_never_misses(self):
        jobs = {j["arm"]: j for j in lc.build_supplemental_jobs(seed=1001)}
        imp = jobs["benign_imperfect"]["benign_imperfect"]
        for key, every in imp.items():
            self.assertGreater(every, 1)
            self.assertNotEqual((0 + 1) % every, 0, f"{key} must never miss warmup number=0")

    def test_pcap_to_e13_excludes_crowd_ip_pool(self):
        # Verify count_pcap_stimulus_per_second treats .60..79 as benign alongside .100..107
        import tempfile, struct
        frames = []
        dst_gw = b"\x02\x00\x00\x00\x00\x02"
        gw_ip = bytes([192, 168, 10, 2])
        for ip_last, mac_b in ((65, b"\x02\x24\x11\xa8\x0a\x41"), (100, b"\x02\x00\x00\x00\x00\x01"), (120, b"\x02\x24\x11\xa8\x0a\x78")):
            smac = mac_b
            src_ip = bytes([192, 168, 10, ip_last])
            body = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, smac, src_ip, b"\x00" * 6, gw_ip)
            frames.append((1_000_000_000, (dst_gw + smac + b"\x08\x06" + body).ljust(60, b"\x00")))
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "test.pcap"
            hdr = struct.pack("<IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1)
            body_bytes = b"".join(
                struct.pack("<IIII", ts // 1_000_000_000, ts % 1_000_000_000, len(f), len(f)) + f
                for ts, f in frames
            )
            p.write_bytes(hdr + body_bytes)
            counts = e13.count_pcap_stimulus_per_second(p, "single_arp", e13.C_ARP)
            self.assertEqual(counts, {1: 1})


if __name__ == "__main__":
    unittest.main()

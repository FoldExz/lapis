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

# Schedule/PRNG determinism snapshots (local credential paths cafile/ssh_key/known_hosts excluded).
BASELINE_DIGESTS = {
    1001: (
        "bdd372992cca397757d0a233dcaa23725b8f02a6d340402c71b79b140bf56abf",
        "d137664e2c7e0a741bd50b6ae1d3891d923e4ef20f986ab35e92244ecf585d2c",
    ),
    2002: (
        "4d1e22963330ce534b300046ab2382c9d0a3490b46996f17ec7af3329fd72cd6",
        "51391180bae5af761944fcfb785fa5fa29041a3afc60c1144bd4db08d73f5178",
    ),
}

# All 41 arms (36 baseline + 5 supplemental), excluding local credential paths.
FULL41_DIGESTS = {
    1001: (
        "37d3e53b9a1746ff8bd65087dac28a95b3c27db53074382f8b64aadf206b3f44",
        "782676c856a5dfd9be317e843d913c0a0a8a5d29d6850de6789e2f72d49ed0bc",
    ),
    2002: (
        "635354cf9be654411f932afe44d1e0d04bf98516c42239ff063b9ad080ba081c",
        "28a223e33ee41f578baced47d3b7c866417bce0dd98614a29f6a73691dfb2549",
    ),
}


def _seed_trace_digests(seed: int, include_supplemental: bool = False):
    jobs = lc.build_lapis_jobs(seed=seed, include_supplemental=include_supplemental)
    arm_traces = []
    for j in jobs:
        bcfg = ng.build_benign_cfg(j)
        if not {"cafile", "known_hosts", "ssh_key"} <= set(bcfg):
            raise AssertionError("build_benign_cfg must populate cafile, known_hosts, and ssh_key")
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
        bcfg_det = {k: v for k, v in bcfg.items() if k not in ("cafile", "known_hosts", "ssh_key")}
        arm_traces.append((j["arm"], bcfg_det, kind_traces, atk))
    jobs_sha = hashlib.sha256(json.dumps(jobs, sort_keys=True).encode()).hexdigest()
    arms_sha = hashlib.sha256(json.dumps(arm_traces, sort_keys=True).encode()).hexdigest()
    return jobs, jobs_sha, arms_sha


class SupplementalDeterminismTest(unittest.TestCase):
    def test_baseline_36_arms_identical_to_5c36d70(self):
        for seed, expected in BASELINE_DIGESTS.items():
            jobs, jobs_sha, arms_sha = _seed_trace_digests(seed, include_supplemental=False)
            self.assertEqual(len(jobs), 36)
            self.assertEqual((jobs_sha, arms_sha), expected, f"seed {seed} baseline drifted")

    def test_all_41_arms_identical_to_a9843dd(self):
        for seed, expected in FULL41_DIGESTS.items():
            jobs, jobs_sha, arms_sha = _seed_trace_digests(seed, include_supplemental=True)
            self.assertEqual(len(jobs), 41)
            self.assertEqual((jobs_sha, arms_sha), expected, f"seed {seed} 41-arm snapshot drifted")

    def test_challenge_arms_valid_and_ramped(self):
        cjobs = lc.build_challenge_jobs(seed=3003, enforce=False)
        self.assertEqual([j["arm"] for j in cjobs], list(ap.CHALLENGE_ARMS))
        for job in cjobs:
            ng.validate_job(job)
            arm = job["arm"]
            if arm == "chal_benign_busy":
                self.assertEqual(ctrl.arm_kind(job), "control")
                with self.assertRaises(ValueError):
                    ng.plan_items(job)
            elif arm == "chal_dns_ramp":
                self.assertEqual(ctrl.arm_kind(job), "dns")
                plan = ng.dns_segment_plan(arm, job["pps"], job["phase_seconds"])
                self.assertEqual([r for _, r, _ in plan], [24, 48, 96, 160])
            else:
                self.assertEqual(ctrl.arm_kind(job), "stimulus")
                _, items = ng.plan_items(job)
                by_sec = {}
                for it in items:
                    by_sec[it["second"]] = by_sec.get(it["second"], 0) + it["packets"]
                expected_steps = ap.CHALLENGE_SYN_RAMP[arm] if arm in ap.CHALLENGE_SYN_RAMP else ap.CHALLENGE_RAMP_SPECS[arm][1]
                for idx, rate in enumerate(expected_steps):
                    for s in range(2 + idx * 6, 8 + idx * 6):
                        self.assertEqual(by_sec[s], rate, f"{arm} sec={s}")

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

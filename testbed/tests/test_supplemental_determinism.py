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

    def test_schedule_and_cv_arms(self):
        self.assertEqual(e13.base_arm("calibrate_morearp"), "arp")
        self.assertEqual(e13.base_arm("matched"), "ramp")
        client = {"start_ns": 1000, "variable_schedule": [
            {"offset_us": 100, "span_us": 50, "packets": 1},
            {"offset_us": 100, "span_us": 50, "packets": 5},
            {"offset_us": 150, "span_us": 25, "packets": 0},
        ]}
        intervals = e13.scheduled_intervals(client, offset_ns=1000)
        self.assertEqual(intervals, [(100_000, 150_000)])
        self.assertEqual(e13.schedule_overlap(149_999, 200_000, intervals), 1)
        self.assertEqual(e13.schedule_overlap(150_000, 200_000, intervals), 0)

    def test_benign_cohorts_span_prefixes(self):
        from benign.defaults import select_sources

        pool = [f"198.19.{prefix}.{host}" for prefix in range(20) for host in range(2, 27)]
        for n in (4, 8, 32, 128, 500):
            selected = select_sources(pool, n, 202, diverse=True)
            self.assertEqual(len(set(selected)), n)
            self.assertGreater(len({ip.rsplit(".", 1)[0] for ip in selected}), 1)
            self.assertEqual(selected, select_sources(pool, n, 202, diverse=True))


if __name__ == "__main__":
    unittest.main()

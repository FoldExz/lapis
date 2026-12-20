import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from experiments.benchmarks import release_gates, shadow_profile
from experiments.testbed.node1.benign import probes


class ReleaseEvidenceTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.plan = {
            "profile": "D", "gen_id": 22, "development_sessions": ["training"],
            "deployment": {"version": "0.1.0", "kernel": "6.8.0", "hardware": "virtual lab", "hook": "tcx",
                           "topology": "host", "feature_set": "fixture", "object_sha256": "0" * 64,
                           "config_sha256": "1" * 64},
            "slo": {"services": {name: {"min_requests": 200, "max_p99_ms": 10} for name in ("http", "dns")},
                    "pps": 10, "bps": 100, "cps": 1, "sessions": 2, "soak_seconds": 600,
                    "measurement_max_seconds": 1, "timer_jitter_ns": 100, "min_benign_sessions": 20,
                    "min_attack_sessions": 1, "max_fpr_upper95": .15, "max_fnr_upper95": .96},
        }
        self.plan_path = self.root / "plan.json"
        self.plan_ref = self.write("plan.json", self.plan)

    def write(self, name, value):
        raw = json.dumps(value).encode()
        (self.root / name).write_bytes(raw)
        return {"path": name, "sha256": hashlib.sha256(raw).hexdigest()}

    def services(self, name, latency=3, success=None, usable=True, start=0, seconds=2, severity="NORMAL"):
        end = start + seconds * release_gates.NS
        requests = max(200, seconds)
        if success is None:
            success = requests
        operations = []
        for service in self.plan["slo"]["services"]:
            for i in range(requests):
                at = start + i * (end - start) // requests
                duration = round((latency or 0) * 1e6)
                result = ("success" if i < success else "timeout") if usable else "generator_miss"
                operations.append(dict(kind=service, scheduled_ns=at, start_ns=at, end_ns=at + duration,
                                       latency_ns=duration, outcome=result, response_bytes=1))
        return self.write(name, {"capture_id": name, "clock_id": "lab-clock", "mono_start_ns": start,
                                 "mono_sustain_end_ns": end, "operations": operations,
                                 "classification_windows": [{"start_ns": start, "end_ns": end, "mode": severity}],
                                 "protocols": probes.report(operations, [("during", start, end)])})

    def trace(self, seconds=2):
        return {"clock_id": "lab-clock", "lru_full": True, "rss_single_queue": True, "conntrack_active": True,
                "intervals": [{"start_ns": i * release_gates.NS, "end_ns": (i + 1) * release_gates.NS,
                               "offered_packets": 10, "offered_bits": 100, "new_connections": 1,
                               "min_active_sessions": 2, "management_requests": 1, "management_success": 1,
                               "sketch_factor": 4, "mgmt_reserved_passes": 1,
                               "oom": 0, "softlockup": 0, "event_drops": 0, "timer_jitter_ns": 100,
                               "offered_valid": True} for i in range(seconds)]}

    def flash(self):
        runs = [{"session_id": f"benign-{i}", "attack": False, "predicted_attack": False,
                 "shape": "flash_crowd" if i % 2 else "shared_source",
                 **self.services(f"run-{i}.json", start=2 * i * release_gates.NS)}
                for i in range(20)]
        return runs + [{"session_id": "attack", "attack": True, "predicted_attack": True,
                        **self.services("positive.json", start=40 * release_gates.NS, severity="ATTACK")}]


    def test_missing_and_mismatched_evidence(self):
        self.assertEqual(release_gates.assess(self.plan_path)["status"], "incomplete")
        evidence = self.root / "evidence.json"
        self.write(evidence.name, {"plan_sha256": self.plan_ref["sha256"], "gen_id": 23,
                                   "deployment": self.plan["deployment"]})
        with self.assertRaisesRegex(ValueError, "another plan"):
            release_gates.assess(self.plan_path, evidence)

    def test_complete_artifacts_for_profile_d(self):
        checks = {f"V{i}": {case: {"status": "pass", **self.write(f"{case}.json", {"test": case, "status": "pass"})}
                            for case in release_gates.CASES[i] + (("promotion_rollback",) if i == 6 else ())}
                  for i in (6, 9, 10)}
        manifest = {"plan_sha256": self.plan_ref["sha256"], "gen_id": 22, "deployment": self.plan["deployment"],
                    "gates": checks, "flash": self.flash(),
                    "soak": {"quiet": self.services("quiet.json"),
                             "services": self.services("soak.json", latency=6, seconds=600),
                             "measurements": self.write("trace.json", self.trace(seconds=600))}}
        evidence = self.root / "evidence.json"
        self.write(evidence.name, manifest)
        output = release_gates.assess(self.plan_path, evidence)
        self.assertEqual(output["status"], "pass")
        self.assertEqual(output["gates"]["V14"]["load_minima"], dict(pps=10, bps=100, cps=1, sessions=2))
        self.write("coherent_bundle.json", "changed artifact")
        self.assertEqual(release_gates.assess(self.plan_path, evidence)["gates"]["V6"]["status"], "incomplete")

    def test_claimed_status_must_match_artifact_verdict(self):
        # Audit F17: evidence cannot declare "pass" for an artifact whose own verdict is "fail".
        cases = release_gates.CASES[10]
        rec = {case: {"status": "pass", **self.write(f"{case}.json", {"status": "fail"})} for case in cases}
        with self.assertRaisesRegex(ValueError, "claimed pass but artifact says fail"):
            release_gates.check_cases("D", 10, rec, self.root)
        ok = {case: {"status": "pass", **self.write(f"{case}.json", {"status": "pass"})} for case in cases}
        self.assertEqual(release_gates.check_cases("D", 10, ok, self.root)["status"], "pass")
        # Audit F17 / B15: JSON artifact lacking a 'status' key must fail-closed, never trust manifest claim.
        no_status = {case: {"status": "pass", **self.write(f"{case}_nostat.json", {"test": case})} for case in cases}
        with self.assertRaisesRegex(ValueError, "missing valid verdict 'status'"):
            release_gates.check_cases("D", 10, no_status, self.root)

    def test_release_requires_600_seconds_and_inline_native_evidence(self):
        self.plan["profile"] = "E"
        self.plan["slo"]["soak_seconds"] = 599
        with self.assertRaisesRegex(ValueError, "Inline topology"):
            release_gates.validate_plan(self.plan)
        self.plan["deployment"].update(topology="inline", hook="xdp-native", ipv6_guard=False)
        self.write(self.plan_path.name, self.plan)
        with self.assertRaisesRegex(ValueError, "soak_seconds.*600"):
            release_gates.assess(self.plan_path)
        self.plan["slo"]["soak_seconds"] = 600
        plan_ref = self.write(self.plan_path.name, self.plan)
        gates = release_gates.assess(self.plan_path)["gates"]
        self.assertEqual(gates["V5"]["missing"], ["native_pair_lifecycle", "foreign_xdp"])
        self.assertIn("inline_endpoints", gates["V12"]["missing"])
        self.assertEqual(gates["V14"]["status"], "incomplete")
        evidence = self.root / "inline.json"
        self.write(evidence.name, {"plan_sha256": plan_ref["sha256"], "gen_id": 22,
                                   "deployment": self.plan["deployment"],
                                   "soak": {"quiet": self.services("quiet.json"),
                                            "services": self.services("short.json"),
                                            "measurements": self.write("short-trace.json", self.trace())}})
        self.assertEqual(release_gates.assess(self.plan_path, evidence)["gates"]["V14"]["missing"], ["sustain duration"])

    def short_soak(self):
        return {**self.plan["slo"], "soak_seconds": 2}

    def test_sample_units_and_ci(self):
        runs = self.flash()
        result = release_gates.check_flash(self.plan, runs, self.root)
        self.assertEqual(result["status"], "pass")
        self.assertEqual(result["confusion"], dict(tn=20, tp=1, fn=0, fp=0))
        self.assertAlmostEqual(result["fpr_upper95"], 1 - .05 ** (1/20))
        self.assertAlmostEqual(release_gates.binomial_upper95(1, 5), .6574083180)
        self.assertEqual(release_gates.check_flash(self.plan, runs[1:], self.root)["status"], "incomplete")
        runs[0]["predicted_attack"] = True
        with self.assertRaisesRegex(ValueError, "differs from captured classifications"):
            release_gates.check_flash(self.plan, runs, self.root)
        runs[0].update(self.services("run-0.json", severity="ATTACK"))
        self.assertEqual(release_gates.check_flash(self.plan, runs, self.root)["status"], "fail")
        with self.assertRaisesRegex(ValueError, "duplicate session evidence"):
            release_gates.check_flash(self.plan, runs + [{**runs[-1], "session_id": "new-id"}], self.root)
        runs[0]["session_id"] = "training"
        with self.assertRaisesRegex(ValueError, "used for development"):
            release_gates.check_flash(self.plan, runs, self.root)

    def test_flash_rejects_repackaged_and_overlapping_captures(self):
        runs = self.flash()
        report = release_gates.read_json(self.root / "run-0.json")
        runs[1].update(self.write("renamed.json", {**report, "notes": "changed metadata"}))
        with self.assertRaisesRegex(ValueError, "duplicate capture ID"):
            release_gates.check_flash(self.plan, runs, self.root)
        runs[1].update(self.write("renamed.json", {**report, "capture_id": "other"}))
        with self.assertRaisesRegex(ValueError, "duplicate benign probe operations"):
            release_gates.check_flash(self.plan, runs, self.root)
        shifted = {**report, "capture_id": "other", "operations": [
            {**op, "number": n} for n, op in enumerate(report["operations"])]}
        runs[1].update(self.write("renamed.json", shifted))
        with self.assertRaisesRegex(ValueError, "captures overlap"):
            release_gates.check_flash(self.plan, runs, self.root)

    def test_capacity_uses_each_interval_and_each_service(self):
        slo, trace = self.short_soak(), self.trace()
        refs = {"quiet": self.services("quiet.json"), "services": self.services("load.json", latency=6),
                "measurements": self.write("trace.json", trace)}
        self.assertEqual(release_gates.check_soak(slo, refs, self.root)["status"], "pass")
        short_probe = release_gates.read_json(self.root / "load.json")
        short_probe["mono_sustain_end_ns"] -= 1
        refs["services"] = self.write("short.json", short_probe)
        self.assertEqual(release_gates.check_soak(slo, refs, self.root)["missing"], ["probe coverage over sustain interval"])
        refs["services"] = self.services("load.json", latency=6)
        trace["intervals"][0]["offered_packets"] -= 1
        trace["intervals"][1]["offered_packets"] += 1
        refs["measurements"] = self.write("trace.json", trace)
        self.assertEqual(release_gates.check_soak(slo, refs, self.root)["load_shortfall"], ["pps"])
        refs["services"] = self.services("load.json", latency=6.01)
        self.assertEqual(release_gates.check_soak(slo, refs, self.root)["status"], "fail")
        refs["services"] = self.services("load.json", latency=None, success=0)
        self.assertEqual(release_gates.check_soak(slo, refs, self.root)["status"], "fail")
        refs["services"] = self.services("load.json", usable=False)
        with self.assertRaisesRegex(ValueError, "client failed"):
            release_gates.check_soak(slo, refs, self.root)

    def test_soak_rejects_same_duration_outside_sustain_and_aligns_clocks(self):
        slo = self.short_soak()
        trace = self.trace()
        refs = {"quiet": self.services("quiet.json"), "services": self.services("early.json", start=10 * release_gates.NS),
                "measurements": self.write("trace.json", trace)}
        self.assertEqual(release_gates.check_soak(slo, refs, self.root)["missing"], ["probe coverage over sustain interval"])
        report = release_gates.read_json(self.root / "early.json")
        refs["services"] = self.write("other-clock.json", {**report, "clock_id": "remote-clock"})
        trace["probe_clock_alignment"] = self.write("alignment.json", dict(probe_clock_id="remote-clock",
            load_clock_id="lab-clock", offset_ns=-10 * release_gates.NS, uncertainty_ns=0,
            valid_from_ns=0, valid_until_ns=2 * release_gates.NS))
        refs["measurements"] = self.write("trace.json", trace)
        self.assertEqual(release_gates.check_soak(slo, refs, self.root)["status"], "pass")

    def test_soak_rejects_sparse_probe_timestamps(self):
        refs = {"quiet": self.services("quiet.json"), "services": self.services("load.json"),
                "measurements": self.write("trace.json", self.trace())}
        report = release_gates.read_json(self.root / "load.json")
        for row in report["operations"]:
            row.update(scheduled_ns=0, start_ns=0, end_ns=3_000_000)
        refs["services"] = self.write("clustered.json", report)
        with self.assertRaisesRegex(ValueError, "probes do not cover sustain"):
            release_gates.check_soak(self.short_soak(), refs, self.root)

    def test_capacity_requires_sampling_and_reserved_admission(self):
        trace = self.trace()
        for row in trace["intervals"]:
            row.update(sketch_factor=1, overload_active=True, mgmt_reserved_passes=0)
        refs = {"quiet": self.services("quiet.json"), "services": self.services("load.json"),
                "measurements": self.write("trace.json", trace)}
        result = release_gates.check_soak(self.short_soak(), refs, self.root)
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(result["missing"], ["observed sketch sampling", "observed management reserve admission"])


class ShadowProfileTests(unittest.TestCase):
    def setUp(self):
        ns = release_gates.NS
        self.plan = {"gen_id": 35, "start_ns": ns, "end_ns": 3 * ns, "min_windows": 2,
                     "benign_label_verified": True, "egress_observation_complete": True,
                     "classes": {name: {"floor_min_abs": 1, "ceil_max_abs": 8, "previous_pps": 3}
                                 for name in shadow_profile.CLASSES}}
        self.health = {"ev": "health", "sample_ns": 1, "state": "OK", "confirmed_gen_id": 35,
                       "event_drops": 5, "state_update_failures": 0}
        self.events = [self.health, *({"ev": "window", "version": 1, "window_gen_id": 35, "valid": 1,
                                       "event_drops": 5, "epoch": t, "cls": k, "start_ns": t * ns,
                                       "end_ns": (t + 1) * ns, "off_pkts": 20, "off_ver": k * 3, "pass_ver": 0}
                                      for t in (1, 2) for k in range(5)), {**self.health, "sample_ns": 4 * ns}]

    def test_uses_pre_s4_rate_and_bounds(self):
        output = shadow_profile.recommend(self.events, self.plan)
        self.assertEqual(output["status"], "recommendation")
        self.assertEqual(output["floor_pps"], dict(arp=3, icmp=3, tcp=6, udp=8, dns=8))

    def test_freezes_on_missing_class_stale_gen_and_loss(self):
        for events in (self.events[:1] + self.events[2:],
                       self.events[:1] + [{**self.events[1], "sketch_factor": 4, "sampled_cpus": 1}] + self.events[2:],
                       self.events[:1] + [{**self.events[1], "window_gen_id": 44}] + self.events[2:],
                       self.events[:-1] + [{**self.events[-1], "confirmed_gen_id": 0}],
                       self.events[:-1] + [{**self.events[-1], "event_drops": 6}]):
            output = shadow_profile.recommend(events, self.plan)
            self.assertEqual(output["status"], "frozen")
            self.assertEqual(set(output["floor_pps"].values()), {3})
        self.plan["egress_observation_complete"] = False
        self.assertEqual(shadow_profile.recommend(self.events, self.plan)["status"], "frozen")

    def test_recovered_log_losses_freeze_recommendations(self):
        for key in ("log_write_errors", "audit_write_errors", "log_dropped_records", "audit_dropped_records"):
            for value in (1, True, -1, "0"):
                with self.subTest(key=key, value=value):
                    events = self.events[:-1] + [{**self.events[-1], key: value}]
                    result = shadow_profile.recommend(events, self.plan)
                    self.assertEqual(result["status"], "frozen")
                    self.assertEqual(set(result["floor_pps"].values()), {3})


class ProbeReportTests(unittest.TestCase):
    def test_p99_reports_the_99th_successful_observation(self):
        ops = [{"kind": "dns", "scheduled_ns": i, "outcome": "success", "latency_ns": i * 1_000_000,
                "response_bytes": 48} for i in range(1, 101)]
        ops.append({"kind": "dns", "scheduled_ns": 101, "outcome": "timeout"})
        result = probes.report(ops, [("during", 0, 200)])["dns"]["during"]
        self.assertEqual((result["requested"], result["p95_success_ms"], result["p99_success_ms"]), (101, 95, 99))


if __name__ == "__main__":
    unittest.main()

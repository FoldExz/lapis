"""Offline tests for lapis_controller. A fake runner stands in for ssh/scp/tcpdump/lapis_run; nothing touches a NIC."""
from pathlib import Path as _Path
import sys as _sys

_sys.path.insert(0, str(_Path(__file__).resolve().parents[3] / "experiments" / "testbed" / "common"))
import env as _env  # noqa: E402
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import env as _env_ok  # noqa: F401
import lapis_campaign
import lapis_controller as lc

CFG = dict(node1="n1", node3="n3", node1_iface="ens18", outside="ens18", inside="ens20",
           dst_mac="bc:24:11:62:80:25", remote_dir="/opt/lapis/generator", lapis_obj="/opt/lapis/lapis.o",
           lapis_run="/opt/lapis/lapis_run", node3_state="/run/lapis-node3.json", require_native=False)


def job(arm="udp", profile="udp", **kw):
    return dict(id=f"t-{arm}", arm=arm, profile=profile, enforce=False, phase_seconds=30, **kw)


class Proc:
    def __init__(self, rc=0):
        self.rc = rc

    def poll(self):
        return None

    def wait(self, timeout=None):
        return self.rc

    def terminate(self):
        pass

    def kill(self):
        pass


class FakeRunner(lc.Runner):
    """Records every command. Flags choose which step misbehaves."""

    def __init__(self, **flags):
        self.flags, self.calls, self.now = flags, [], 0.0

    def seen(self, word):
        return [c for c in self.calls if word in c]

    def sleep(self, seconds):
        self.now += seconds

    def run(self, argv, timeout=120):
        argv = [str(a) for a in argv]
        self.calls.append(" ".join(argv))
        ok = lambda out="": lc.subprocess.CompletedProcess(argv, 0, out, "")
        bad = lambda: lc.subprocess.CompletedProcess(argv, 1, "", "boom")
        if argv[1].endswith("node2_recorder.py"):
            sub = argv[2]
            if sub == "clock":
                return bad() if self.flags.get("clock_fail") else ok(json.dumps(dict(offset_ns=5, bound_ns=9, rtt_ns=18)))
            if sub == "verify":
                return bad() if self.flags.get("verify_fail") else ok()
            if sub == "compare":
                return bad() if self.flags.get("compare_fail") else ok()
        return ok()

    def popen(self, argv, stderr_path=None, cwd=None):
        argv = [str(a) for a in argv]
        self.calls.append(" ".join(argv))
        if argv[0] == "sudo":
            if not self.flags.get("lapis_silent"):
                Path(argv[-1] if argv[-1].endswith(".jsonl") else argv[5]).write_text('{"ev":"start"}\n')
            return Proc(self.flags.get("lapis_rc", 0))
        run_dir = Path(argv[argv.index("--run-dir") + 1])
        run_dir.mkdir(parents=True, exist_ok=True)
        (run_dir / "ready.json").write_text("{}")
        return Proc(0)

    def ssh(self, host, argv, timeout=120):
        self.calls.append(f"ssh {host} {' '.join(argv)}")
        rc = self.flags.get("node1_rc", 0) if "node1_gen.py" in " ".join(argv) and argv[1].endswith("node1_gen.py") else 0
        return lc.subprocess.CompletedProcess(argv, rc, "", "")

    def put(self, host, local, remote):
        self.calls.append(f"put {host} {remote}")
        return lc.subprocess.CompletedProcess([], 0, "", "")

    def get(self, host, remote, local):
        self.calls.append(f"get {host} {remote}")
        if host == "n3":
            if self.flags.get("node3_fail"):
                return lc.subprocess.CompletedProcess([], 1, "", "")
            Path(local).write_text("{}")
        else:
            reflect = ".out.json" in remote and self.flags.get("dns")
            body = dict(reflection=dict(send_errors=0, query_tx=4, scheduled_queries=4)) if reflect else \
                dict(timing_ok=not self.flags.get("late"), complete=True)
            Path(local).write_text(json.dumps(body))
        return lc.subprocess.CompletedProcess([], 0, "", "")


class ControllerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        clock = mock.patch.object(lc.time, "monotonic", side_effect=self._tick())
        parse = mock.patch.object(lapis_campaign, "parse_lapis_jsonl",
                                  side_effect=lambda p: dict(evidence_valid=not self.bad_log, enforce=False,
                                                              verdict_totals={}))
        self.bad_log = False
        clock.start(), parse.start()
        self.addCleanup(clock.stop), self.addCleanup(parse.stop)

    @staticmethod
    def _tick():
        t = [0.0]

        def f():
            t[0] += 0.5          # every poll advances the fake clock, so timeouts end instantly
            return t[0]
        return f

    def go(self, j, cfg_override=None, **flags):
        r = FakeRunner(**flags)
        use_cfg = dict(CFG, **(cfg_override or {}))
        return lc.run_job(use_cfg, j, self.tmp, r, self.tmp / "plan.json"), r

    def test_stimulus_job_passes_with_full_evidence(self):
        res, r = self.go(job())
        self.assertEqual(res["status"], "PASS")
        self.assertEqual(len(r.seen("node1_gen.py run")), 2)          # one per pass, same job
        self.assertTrue((self.tmp / "t-udp-r1" / "result.json").exists())

    def test_failed_arrival_verification_is_fail(self):
        res, _ = self.go(job(), verify_fail=True)
        self.assertEqual((res["status"], res["arrival_proof"]), ("FAIL", "FAIL"))

    def test_failed_compare_is_fail(self):
        res, _ = self.go(job(), compare_fail=True)
        self.assertEqual(res["status"], "FAIL")

    def test_late_slots_make_stimulus_incomplete(self):
        res, _ = self.go(job(), late=True)
        self.assertFalse(res["stimulus_complete"])
        self.assertEqual(res["status"], "FAIL")

    def test_node1_nonzero_exit_is_fail(self):
        res, _ = self.go(job(), node1_rc=1)
        self.assertEqual(res["status"], "FAIL")

    def test_clock_failure_blocks_arrival_proof(self):
        res, r = self.go(job(), clock_fail=True)
        self.assertEqual((res["status"], res["arrival_proof"]), ("FAIL", "FAIL"))
        self.assertFalse(r.seen("node2_recorder.py verify"))

    def test_missing_node3_counters_is_fail(self):
        res, _ = self.go(job(), node3_fail=True)
        self.assertFalse(res["node3_sampled"])
        self.assertEqual(res["status"], "FAIL")

    def test_lapis_that_never_starts_sends_no_lapis_pass_traffic(self):
        res, r = self.go(job(), lapis_silent=True)
        self.assertEqual(res["status"], "FAIL")
        self.assertEqual(len(r.seen("node1_gen.py run")), 1)          # only the calibrate pass transmitted

    def test_lapis_nonzero_exit_is_fail(self):
        res, _ = self.go(job(), lapis_rc=1)
        self.assertEqual(res["status"], "FAIL")

    def test_invalid_lapis_log_is_fail(self):
        self.bad_log = True
        res, _ = self.go(job())
        self.assertFalse(res["lapis_log_valid"])
        self.assertEqual(res["status"], "FAIL")

    def test_dns_arm_is_partial_by_default_and_pass_when_verify_dns_enabled(self):
        res, r = self.go(job("dnspulse", "dns-amp"), dns=True)
        self.assertEqual((res["status"], res["arrival_proof"]), ("PARTIAL", "not_applicable"))
        self.assertTrue(r.seen("node1_gen.py dns"))
        self.assertFalse(r.seen("node2_recorder.py verify"))

        res2, r2 = self.go(job("dns", "dns-amp"), cfg_override={"verify_dns": True}, dns=True)
        self.assertEqual((res2["status"], res2["arrival_proof"]), ("PASS", "PASS"))
        self.assertTrue(r2.seen("node2_recorder.py verify"))

    def test_control_arm_transmits_nothing_by_default_and_benign_when_enabled(self):
        res, r = self.go(job("control", "control"))
        self.assertEqual(res["status"], "PARTIAL")
        self.assertFalse(r.seen("node1_gen.py"))

        res_b, r_b = self.go(job("flash", "control"), cfg_override={"with_benign": True})
        self.assertEqual(res_b["status"], "PARTIAL")
        self.assertEqual(len(r_b.seen("node1_gen.py benign")), 2)

    def test_evidence_directory_is_never_reused(self):
        self.go(job())
        with self.assertRaises(FileExistsError):
            self.go(job())

    def test_dry_run_reports_dry_run_and_writes_nothing(self):
        lines = []
        runner = lc.DryRunner(out=lines.append)
        res = lc.run_job(CFG, job(), self.tmp / "dry", runner, self.tmp / "plan.json")
        self.assertEqual(res["status"], "DRY_RUN")
        self.assertFalse((self.tmp / "dry").exists())
        self.assertTrue(any("node1_gen.py run" in l for l in lines))

    def test_config_rejects_shell_metacharacters(self):
        for key, bad in (("node1", "n1;rm -rf /"), ("outside", "eth0 up"), ("remote_dir", "/a b"),
                         ("dst_mac", "zz:zz")):
            with self.assertRaises(ValueError, msg=key):
                lc.validate_cfg(dict(CFG, **{key: bad}))
        with self.assertRaises(ValueError):
            lc.validate_cfg(dict(CFG, inside="ens18"))

    def test_run_requires_isolation_confirmation(self):
        plan = self.tmp / "p.json"
        plan.write_text(json.dumps(dict(abi=10, jobs=[job()])))
        argv = ["run", "--node1", "n1", "--node3", "n3", "--node1-iface", "ens18", "--outside", "ens18",
                "--inside", "ens20", "--dst-mac", CFG["dst_mac"], "--remote-dir", CFG["remote_dir"],
                "--lapis-obj", CFG["lapis_obj"], "--lapis-run", CFG["lapis_run"], "--plan", str(plan),
                "--runs-dir", str(self.tmp / "r"), "--all"]
        with self.assertRaises(SystemExit):
            lc.main(argv, runner=FakeRunner())

    def test_real_plan_every_job_maps_to_a_node1_command(self):
        plan = self.tmp / "plan.json"
        subprocess.run([sys.executable, str(Path(lc.__file__).parent / "lapis_campaign.py"), "plan",
                        "--seed", "1", "--out", str(plan)], check=True, capture_output=True)
        jobs = json.loads(plan.read_text())["jobs"]
        self.assertEqual({lc.arm_kind(j) for j in jobs}, {"stimulus", "dns", "control"})
        for j in jobs:
            cmd = lc.node1_command(CFG, j, "/tmp/j.json", "/tmp/o.json")
            self.assertEqual(cmd[1], CFG["remote_dir"] + "/node1_gen.py")
            self.assertEqual(cmd[2], "dns" if lc.arm_kind(j) == "dns" else "run")
            self.assertEqual("--iface" in cmd, lc.arm_kind(j) == "stimulus")



    def test_with_benign_runs_concurrently_on_stimulus_and_records_impact(self):
        res, r = self.go(job("arp", "arp"), cfg_override={"with_benign": True})
        self.assertEqual(res["status"], "PASS")
        self.assertEqual(len(r.seen("node1_gen.py run")), 2)
        self.assertEqual(len(r.seen("node1_gen.py benign")), 2)
        self.assertIn("impact", res["passes"]["calibrate"])
        self.assertIn("impact", res["passes"]["lapis"])



    def test_config_env_provides_defaults_without_cli_flags(self):
        args = lc.build_parser().parse_args(["check"])
        self.assertEqual(args.node1, "fxz@10.0.0.101")
        self.assertEqual(args.node3, "fxz@10.0.0.103")
        self.assertEqual(args.node1_iface, "ens21")
        self.assertEqual(args.outside, "ens18")
        self.assertEqual(args.inside, "ens20")
        self.assertEqual(args.dst_mac, "bc:24:11:62:80:25")

    def test_lapis_command_passes_model_and_window_ms(self):
        cfg = dict(CFG, model="rf", window_ms=500)
        cmd = lc.lapis_command(cfg, job(), self.tmp / "events.jsonl")
        self.assertIn("--model", cmd)
        self.assertEqual(cmd[cmd.index("--model") + 1], "rf")
        self.assertIn("--window-ms", cmd)
        self.assertEqual(cmd[cmd.index("--window-ms") + 1], "500")
        # Job-level overrides take precedence over cfg defaults
        cmd2 = lc.lapis_command(cfg, job(model="mlp", window_ms=2000), self.tmp / "e2.jsonl")
        self.assertEqual(cmd2[cmd2.index("--model") + 1], "mlp")
        self.assertEqual(cmd2[cmd2.index("--window-ms") + 1], "2000")

    def test_summarize_impact_computes_cpu_util_delta(self):
        phase_dir = self.tmp / "imp" / "lapis"
        phase_dir.mkdir(parents=True)
        (phase_dir / "manifest.json").write_text(json.dumps({
            "host_stats": {
                "before": {"cpu": {"total": 1000, "active": 100, "softirq": 10}},
                "after": {"cpu": {"total": 2000, "active": 350, "softirq": 60}},
            }
        }))
        imp = lc.summarize_impact(self.tmp / "imp", "lapis")
        self.assertAlmostEqual(imp["node2_cpu_util_pct"], 25.0)
        self.assertAlmostEqual(imp["node2_softirq_pct"], 5.0)

    def test_fail_fast_stops_campaign_after_lapis_failure(self):
        plan = self.tmp / "plan-ff.json"
        plan.write_text(json.dumps(dict(abi=10, jobs=[job("j1", "syn"), job("j2", "udp")])))
        runs_dir = self.tmp / "runs-ff"
        runner = FakeRunner(lapis_rc=2, bad_log=False)
        argv = ["run", "--node1", "n1", "--node3", "n3", "--node1-iface", "ens21", "--outside", "ens18",
                "--inside", "ens20", "--dst-mac", CFG["dst_mac"], "--remote-dir", CFG["remote_dir"],
                "--lapis-obj", CFG["lapis_obj"], "--lapis-run", CFG["lapis_run"], "--plan", str(plan),
                "--runs-dir", str(runs_dir), "--all", "--isolated-confirmed", "--fail-fast",
                "--cooldown-s", "0"]
        rc = lc.main(argv, runner=runner)
        self.assertEqual(rc, 1)
        self.assertTrue((runs_dir / "t-j1-r1" / "result.json").exists())
        self.assertFalse((runs_dir / "t-j2-r1").exists())

    def test_fail_fast_data_quality_gates(self):
        cfg = dict(CFG, with_benign=True)
        j = job("flash", "control")
        good = {
            "status": "PARTIAL",
            "lapis_log_valid": True,
            "lapis_class_totals": {"dns": {"off_pkts": 300}},
            "passes": {
                "calibrate": {"dns_probe_exit": 0, "dns_probe_total": 300, "dns_probe_ok": 295},
                "lapis": {"lapis_started": True, "lapis_exit": 0, "dns_probe_exit": 0, "dns_probe_total": 300, "dns_probe_ok": 298},
            },
        }
        self.assertIsNone(lc.fail_fast_reason(cfg, j, good))

        trunc = json.loads(json.dumps(good))
        trunc["passes"]["lapis"]["dns_probe_total"] = 204
        self.assertIn("dns_probe_total", lc.fail_fast_reason(cfg, j, trunc))

        low_ok = json.loads(json.dumps(good))
        low_ok["passes"]["calibrate"]["dns_probe_ok"] = 17
        self.assertIn("dns_probe_ok", lc.fail_fast_reason(cfg, j, low_ok))

        low_cls4 = json.loads(json.dumps(good))
        low_cls4["lapis_class_totals"]["dns"]["off_pkts"] = 93
        self.assertIn("cls4(dns)", lc.fail_fast_reason(cfg, j, low_cls4))

    def test_validate_cfg_rejects_leading_dash_option_injection(self):
        bad_host = dict(CFG, node1="-oProxyCommand=id")
        with self.assertRaises(ValueError):
            lc.validate_cfg(bad_host)
        bad_iface = dict(CFG, outside="-ens18")
        with self.assertRaises(ValueError):
            lc.validate_cfg(bad_iface)


if __name__ == "__main__":
    unittest.main()

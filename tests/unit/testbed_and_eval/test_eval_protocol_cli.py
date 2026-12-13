"""Regression tests for WP-1C: eval_protocol CLI flag parity, live_ablation flock, and macro ML fallbacks."""
from __future__ import annotations

import fcntl
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "ml" / "pipelines" / "macro"))

from experiments.benchmarks import (  # noqa: E402
    breaking_point as bp,
    compare_host_2vm as h2,
    eval_protocol as ep,
    live_ablation as la,
    multi_attack_bench as mab,
)
from ml.pipelines.macro import verify_parity as vp  # noqa: E402


RUNNER_PARSERS = {
    "multi_attack_bench.py": mab.build_parser,
    "breaking_point.py": bp.build_parser,
    "live_ablation.py": la.build_parser,
    "compare_host_2vm.py": h2.build_parser,
}


class TestEvalProtocolCliAndLocks(unittest.TestCase):
    def test_all_eval_protocol_stage_commands_accepted_by_runner_parsers(self):
        cfg = ep.load_protocol()
        stages = ("stage0", "p2_n1", "p2_n2", "p2_n3", "p2_n3_confirm", "p2_n4", "p3_2vm")
        checked = 0
        for stage in stages:
            for resume in (False, True):
                cmds = ep.build_stage_commands(cfg, stage, resume=resume)
                for cmd in cmds:
                    if not cmd or cmd[0] == "bash":
                        continue
                    script_name = Path(cmd[1]).name
                    if script_name not in RUNNER_PARSERS:
                        continue
                    parser = RUNNER_PARSERS[script_name]()
                    parsed = parser.parse_args(cmd[2:])
                    checked += 1
                    if stage == "p3_2vm":
                        self.assertEqual(script_name, "compare_host_2vm.py")
                        self.assertNotIn("--sustain-s", cmd)
                        self.assertIn("--seconds", cmd)
                        self.assertEqual(parsed.seconds, 300.0)
        self.assertGreaterEqual(checked, 14)

    def test_live_ablation_rejects_concurrent_execution_via_flock(self):
        with tempfile.TemporaryDirectory() as td:
            lock_path = Path(td) / "testbed.lock"
            out_dir = Path(td) / "ablation_out"
            fd = os.open(str(lock_path), os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            held = os.fdopen(fd, "a")
            try:
                fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with mock.patch.object(la, "TESTBED_LOCK_PATH", str(lock_path)):
                    with self.assertRaises(SystemExit) as ctx:
                        la.main([
                            "--dry-run",
                            "--out-dir", str(out_dir),
                            "--scenarios", "s3_benign_stress",
                            "--engines", "none",
                            "--repeats", "1",
                        ])
                    self.assertIn("already running", str(ctx.exception))
            finally:
                fcntl.flock(held, fcntl.LOCK_UN)
                held.close()

            # Once lock is released, dry-run acquires and releases cleanly.
            with mock.patch.object(la, "TESTBED_LOCK_PATH", str(lock_path)):
                rc = la.main([
                    "--dry-run",
                    "--out-dir", str(out_dir),
                    "--scenarios", "s3_benign_stress",
                    "--engines", "none",
                    "--repeats", "1",
                ])
                self.assertEqual(rc, 0)

            # Verify lock was released after main() returned.
            fd2 = os.open(str(lock_path), os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            recheck = os.fdopen(fd2, "a")
            try:
                fcntl.flock(recheck, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                fcntl.flock(recheck, fcntl.LOCK_UN)
                recheck.close()

    def test_stress_episodes_work_without_legacy_gate0_module(self):
        seqs = vp.build_stress_episodes(None)
        self.assertEqual(
            set(seqs.keys()),
            {
                "1_strict_bf_syn",
                "2_strict_bf_udp",
                "3_diurnal_drift",
                "4_cron_size_shift",
                "5_pulsing_evasion",
            },
        )
        for name, seq in seqs.items():
            self.assertGreater(len(seq), 30, name)
            ctrl = vp.CanonicalV4Controller(engine=vp.V4_ENG_R_PLUS)
            for obs, _lbl in seq[:35]:
                m = ctrl.step(vp.obs_dict_from_v3(obs))
                self.assertIn(m, (vp.M_NORMAL, vp.M_SUSPECT, vp.M_ATTACK))

    def test_train_supervised_floor_pps_arp_guard_present(self):
        src = (ROOT / "ml" / "pipelines" / "macro" / "train_supervised.py").read_text(encoding="utf-8")
        self.assertIn("V4_ARP_MIN_FLOOR_PPS", src)
        self.assertIn("atk_floor = int(obs.floor_pps)", src)
        self.assertIn("od[\"cls\"] == C_ARP and atk_floor < V4_ARP_MIN_FLOOR_PPS", src)


if __name__ == "__main__":
    unittest.main()

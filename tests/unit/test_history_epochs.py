"""History must distinguish process gaps from monotonic clock resets on reboot."""

import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src" / "webui" / "backend"))
from lapis_ui.telemetry_log import _read_history

BOOT_A = "11111111-1111-4111-8111-111111111111"
BOOT_B = "abcdefab-cdef-4abc-8def-abcdefabcdef"


def verdict(t, epoch, passed, dropped=0):
    return {"ev": "verdict", "t": t, "epoch": epoch, "d_pass": passed, "d_drop": dropped}


def window(t, epoch, offered):
    return {"ev": "window", "t": t, "epoch": epoch, "cls": 2, "mode": 2,
            "off_pkts": offered, "would_drop": offered, "cb_ns": 1000}


class HistoryEpochTests(unittest.TestCase):
    def read(self, rows, **kwargs):
        with tempfile.TemporaryDirectory(prefix="lapis-history-epochs-") as directory:
            path = Path(directory) / "events"
            path.write_text("".join(json.dumps(row) + "\n" for row in rows))
            return _read_history(path, **kwargs)

    def test_incident_count_and_mode_preserve_legacy_rows(self):
        rows = [verdict(100 + i, i, i) for i in range(1, 31)]
        rows = [row for verdict_row in rows for row in (
            verdict_row, window(verdict_row["t"], verdict_row["epoch"], 14)
        )]
        rows[-1]["enforce"] = 0
        rows[-3]["enforce"] = 1
        rows[-5]["enforce"] = True
        result = self.read(rows)
        self.assertEqual(result["incident_count"], 30)
        self.assertEqual(len(result["incidents"]), 25)
        self.assertEqual(result["incidents"][0]["enforce"], 0)
        self.assertEqual(result["incidents"][1]["enforce"], 1)
        self.assertNotIn("enforce", result["incidents"][2])
        self.assertNotIn("enforce", result["incidents"][3])
        self.assertEqual(result["incidents"][0]["off_pkts"], "14")
        self.assertEqual(result["incidents"][0]["would_drop"], "14")

    def test_reboot_discards_old_clock_domain_and_old_incidents(self):
        result = self.read([{"ev": "start", "t": 100000}, verdict(100001, 50, 80, 20),
                            window(100001, 50, 100), {"ev": "start", "t": 10},
                            verdict(11, 1, 1), window(11, 1, 2)])
        self.assertEqual(result["summary"]["total_pass"], "1")
        self.assertEqual(result["summary"]["total_drop"], "0")
        self.assertEqual(result["summary"]["attack_windows"], 1)
        self.assertEqual(result["vectors"][0]["offered"], "2")
        self.assertEqual(result["vectors"][0]["would_drop"], "2")
        self.assertEqual(result["incidents"][0]["epoch"], 1)
        self.assertEqual(result["series"][0]["t_rel"], 0)

    def test_reboot_start_without_samples_does_not_relabel_old_data(self):
        result = self.read([verdict(100001, 50, 80), {"ev": "start", "t": 10}])
        self.assertEqual(result["summary"]["total_rx"], "0")
        self.assertEqual(result["series"], [])
        self.assertEqual(result["vectors"], [])

    def test_same_boot_restart_preserves_history_and_marks_gap(self):
        result = self.read([{"ev": "start", "t": 100}, verdict(101, 1, 4),
                            {"ev": "start", "t": 105}, verdict(106, 2, 6)])
        self.assertEqual(result["summary"]["total_pass"], "10")
        self.assertEqual(len(result["series"]), 2)
        self.assertFalse(result["series"][0]["break_before"])
        self.assertTrue(result["series"][1]["break_before"])

    def test_shutdown_epoch_zero_is_a_delta_not_a_reboot(self):
        result = self.read([{"ev": "start", "t": 100}, verdict(101, 1, 5),
                            verdict(102, 0, 2), {"ev": "stop", "t": 102},
                            {"ev": "start", "t": 103}, verdict(104, 1, 3)])
        self.assertEqual(result["summary"]["total_pass"], "10")
        self.assertEqual(len(result["series"]), 3)
        self.assertTrue(result["series"][2]["break_before"])

    def test_valid_clock_reset_without_start_marker(self):
        result = self.read([verdict(100001, 50, 80), window(100001, 50, 80),
                            verdict(11, 1, 3)])
        self.assertEqual(result["summary"]["total_pass"], "3")
        self.assertEqual(result["vectors"], [])

    def test_malformed_lower_timestamp_does_not_discard_history(self):
        result = self.read([verdict(100, 1, 4), {"ev": "window", "t": 1, "cls": 99},
                            {"ev": "verdict", "t": 2, "d_pass": -1},
                            {"ev": "start", "t": True}, verdict(101, 2, 6)])
        self.assertEqual(result["summary"]["total_pass"], "10")
        self.assertFalse(result["series"][1]["break_before"])

    def test_tail_rotation_without_start_marker_and_bounded_downsampling(self):
        with tempfile.TemporaryDirectory(prefix="lapis-history-tail-") as directory:
            path = Path(directory) / "events"
            path.write_text(json.dumps(verdict(100001, 50, 99)) + "\n" + "x" * (2 * 1024 * 1024) + "\n" +
                            "".join(json.dumps(verdict(11 + i, i + 1, 1)) + "\n" for i in range(10)))
            result = _read_history(path, max_points=3)
        self.assertTrue(result["tail_limited"])
        self.assertEqual(result["summary"]["total_pass"], "10")
        self.assertLessEqual(len(result["series"]), 3)

    def test_changed_boot_id_resets_even_when_uptime_increased(self):
        result = self.read([{"ev": "start", "t": 10, "boot_id": BOOT_A},
                            verdict(11, 1, 80, 20), window(11, 1, 100),
                            {"ev": "start", "t": 100, "boot_id": BOOT_B},
                            verdict(101, 1, 1), window(101, 1, 2)])
        self.assertEqual(result["summary"]["total_pass"], "1")
        self.assertEqual(result["summary"]["total_drop"], "0")
        self.assertEqual(result["vectors"][0]["offered"], "2")
        self.assertEqual(len(result["series"]), 1)

    def test_same_boot_id_preserves_history_and_shutdown_delta(self):
        result = self.read([{"ev": "start", "t": 10, "boot_id": BOOT_A},
                            verdict(11, 1, 4), verdict(12, 0, 1),
                            {"ev": "start", "t": 100, "boot_id": BOOT_A}, verdict(101, 1, 6)])
        self.assertEqual(result["summary"]["total_pass"], "11")
        self.assertEqual(len(result["series"]), 3)
        self.assertTrue(result["series"][2]["break_before"])

    def test_first_boot_id_discards_unidentifiable_legacy_samples(self):
        result = self.read([{"ev": "start", "t": 10}, verdict(11, 1, 80),
                            {"ev": "start", "t": 100, "boot_id": BOOT_A}, verdict(101, 1, 2)])
        self.assertEqual(result["summary"]["total_pass"], "2")
        self.assertEqual(len(result["series"]), 1)

    def test_legacy_start_does_not_invent_a_new_boot_id(self):
        result = self.read([{"ev": "start", "t": 10, "boot_id": BOOT_A}, verdict(11, 1, 4),
                            {"ev": "start", "t": 20}, verdict(21, 1, 2),
                            {"ev": "start", "t": 30, "boot_id": BOOT_A}, verdict(31, 1, 3)])
        self.assertEqual(result["summary"]["total_pass"], "9")
        self.assertEqual(len(result["series"]), 3)
        self.assertTrue(result["series"][1]["break_before"])
        self.assertTrue(result["series"][2]["break_before"])

    def test_malformed_boot_id_is_not_identity_and_keeps_clock_fallback(self):
        invalid = [None, [], 123, BOOT_B.upper(), BOOT_B + "\n", " " + BOOT_B,
                   BOOT_B.replace("-", ""), "g" + BOOT_B[1:]]
        for value in invalid:
            with self.subTest(value=value):
                result = self.read([{"ev": "start", "t": 10, "boot_id": BOOT_A}, verdict(11, 1, 4),
                                    {"ev": "start", "t": 20, "boot_id": value}, verdict(21, 1, 2),
                                    {"ev": "start", "t": 30, "boot_id": BOOT_A}, verdict(31, 1, 3)])
                self.assertEqual(result["summary"]["total_pass"], "9")
                reset = self.read([{"ev": "start", "t": 100, "boot_id": BOOT_A}, verdict(101, 1, 4),
                                   {"ev": "start", "t": 10, "boot_id": value}, verdict(11, 1, 2)])
                self.assertEqual(reset["summary"]["total_pass"], "2")


if __name__ == "__main__":
    unittest.main()

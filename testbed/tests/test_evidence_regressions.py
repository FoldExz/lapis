#!/usr/bin/env python3
"""Self-contained fail-closed regression tests; no TRex, SSH, root, or lab nodes required."""
from pathlib import Path as _Path
import sys as _sys

_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "common"))
import env as _env  # noqa: E402
import json
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "legacy_engine_a"))

import capture_wire
import lapis_campaign
import pcap_check



def good_log(records_per_class=1, enforce=0):
    records = [
        {"abi": 7, "ev": "start", "enforce": enforce, "xdp": ["native", "native"]},
    ]
    for cls_id in range(5):
        for _ in range(records_per_class):
            records.append({
                "abi": 7, "enforce": enforce, "ev": "window", "valid": 1, "cls": cls_id, "epoch": 1,
                "start_ns": 100, "end_ns": 200,
                "enc": [10] * 13 + [0, 0, 0], "raw": [10] * 14,
                "off_pkts": 10, "off_unver": 2, "would_drop": 0,
            })
    records.extend([
        {"ev": "verdict", "epoch": 0, "rx": 10, "pass": 10, "drop": 0, "tx": 0, "aborted": 0, "redirect": 0, "challenge_tx": 0, "challenge_ok": 0},
        {"ev": "health", "state": "OK"},
        {"ev": "stop", "active_tail_excluded": True, "verdict_read_errors": 0, "runtime_error": 0},
    ])
    return records


def write_log(path, records):
    path.write_text("\n".join(json.dumps(record) for record in records) + "\n")


def test_missing_terminal_evidence_fails_closed(tmp):
    path = tmp / "truncated.jsonl"
    write_log(path, [{"abi": 7, "ev": "start", "enforce": 0, "xdp": ["native", "native"]}])
    result = lapis_campaign.parse_lapis_jsonl(path)
    assert result["verdict_conserved"] is False
    assert result["health_ok"] is False
    assert result["stop_valid"] is False
    assert result["evidence_valid"] is False


def test_event_order_and_runtime_exit_status_are_mandatory(tmp):
    path = tmp / "bad-terminal.jsonl"
    records = good_log()
    records[-1]["runtime_error"] = 1
    write_log(path, records)
    assert lapis_campaign.parse_lapis_jsonl(path)["evidence_valid"] is False

    records = good_log()
    records[-1], records[-2] = records[-2], records[-1]  # stop before final health
    write_log(path, records)
    result = lapis_campaign.parse_lapis_jsonl(path)
    assert result["event_order_valid"] is False
    assert result["evidence_valid"] is False

    records = good_log()
    records.insert(-3, {"ev": "start", "abi": 7, "enforce": 0, "xdp": ["native", "native"]})
    write_log(path, records)
    assert lapis_campaign.parse_lapis_jsonl(path)["evidence_valid"] is False

    records = good_log()
    verdict = next(r for r in records if r.get("ev") == "verdict")
    verdict.update(rx=10, **{"pass": 9}, redirect=1)
    write_log(path, records)
    result = lapis_campaign.parse_lapis_jsonl(path)
    assert result["verdict_conserved"] is True
    assert result["no_unexpected_redirect"] is False
    assert result["evidence_valid"] is False

    records = good_log()
    next(r for r in records if r.get("ev") == "window")["abi"] = 6
    write_log(path, records)
    result = lapis_campaign.parse_lapis_jsonl(path)
    assert result["abi_events_valid"] is False
    assert result["evidence_valid"] is False

    records = good_log()
    records.insert(1, {"ev": "future_unknown_event"})
    write_log(path, records)
    result = lapis_campaign.parse_lapis_jsonl(path)
    assert result["unknown_events"] == ["future_unknown_event"]
    assert result["event_order_valid"] is False
    assert result["evidence_valid"] is False


def test_dataset_rejects_duplicate_class_and_unsynced_windows(tmp):
    path = tmp / "duplicate.jsonl"
    records = good_log()
    windows = [r for r in records if r.get("ev") == "window"]
    windows[1]["cls"] = 0
    write_log(path, records)
    manifest = [{"jsonl": str(path), "profile": "control"}]
    try:
        lapis_campaign.extract_dataset_from_runs(manifest, tmp / "out.csv")
    except ValueError as exc:
        assert "exactly one window per class" in str(exc)
    else:
        raise AssertionError("duplicate class windows unexpectedly passed")

    path = tmp / "unsynced.jsonl"
    records = good_log()
    next(r for r in records if r.get("ev") == "window" and r["cls"] == 4)["end_ns"] = 201
    write_log(path, records)
    manifest = [{"jsonl": str(path), "profile": "control"}]
    try:
        lapis_campaign.extract_dataset_from_runs(manifest, tmp / "out.csv")
    except ValueError as exc:
        assert "not synchronized" in str(exc)
    else:
        raise AssertionError("unsynchronized epoch unexpectedly passed")


def test_dataset_rejects_non_observe_or_missing_attack_bounds(tmp):
    path = tmp / "enforce.jsonl"
    write_log(path, good_log(enforce=1))
    try:
        lapis_campaign.extract_dataset_from_runs([{"jsonl": str(path), "profile": "control"}], tmp / "out.csv")
    except ValueError as exc:
        assert "observe mode" in str(exc)
    else:
        raise AssertionError("enforce-mode log unexpectedly entered observe dataset")

    # Closed-loop enforce mode works when explicitly requested via mode="enforce"
    res = lapis_campaign.extract_dataset_from_runs(
        [{"jsonl": str(path), "profile": "control"}], tmp / "out_enf.csv", mode="enforce"
    )
    assert res["samples"] == 5

    path = tmp / "observe.jsonl"
    write_log(path, good_log())
    try:
        lapis_campaign.extract_dataset_from_runs([{"jsonl": str(path), "profile": "syn"}], tmp / "out.csv")
    except ValueError as exc:
        assert "attack_start_ns/end_ns" in str(exc)
    else:
        raise AssertionError("attack run without label boundaries unexpectedly passed")


def test_verify_log_exit_code_requires_complete_evidence(tmp):
    from unittest.mock import patch

    path = tmp / "log.jsonl"
    write_log(path, good_log())
    with patch("sys.argv", ["lapis_campaign.py", "verify-log", str(path)]):
        assert lapis_campaign.main() == 0

    write_log(path, [{"abi": 7, "ev": "start", "enforce": 0, "xdp": ["native", "native"]}])
    with patch("sys.argv", ["lapis_campaign.py", "verify-log", str(path)]):
        assert lapis_campaign.main() == 1


def test_run_churn_eligibility_requires_scoped_capture_proof(tmp):
    report = tmp / "wire-check.txt"
    report.write_text("PASS\n")
    base = {
        "capture": {"returncode": 0, "kernel_drops": 0},
        "wire_check": {
            "exit": 0, "mode": "enforce", "report": str(report),
            "capture_drops": 0, "xdp_dropped": 12,
            "xdp_dropped_scope": "scheduled-workload",
        },
    }
    assert pcap_check.wire_evidence_passes(base, "enforce")
    missing_scope = json.loads(json.dumps(base))
    missing_scope["wire_check"]["xdp_dropped_scope"] = "global-map"
    assert not pcap_check.wire_evidence_passes(missing_scope, "enforce")
    capture_loss = json.loads(json.dumps(base))
    capture_loss["capture"]["kernel_drops"] = 1
    assert not pcap_check.wire_evidence_passes(capture_loss, "enforce")
    wrong_mode = json.loads(json.dumps(base))
    wrong_mode["wire_check"]["mode"] = "observe"
    assert not pcap_check.wire_evidence_passes(wrong_mode, "enforce")
    report.write_text("FAIL\n")
    assert not pcap_check.wire_evidence_passes(base, "enforce")


def make_udp_frame(*, vlan=False, ihl_words=5, fragment=0):
    src = socket.inet_aton("192.168.10.10")
    dst = socket.inet_aton("192.168.20.3")
    options = b"\x01\x01\x01\x01" if ihl_words == 6 else b""
    ihl = ihl_words * 4
    udp = struct.pack("!HHHH", 50000, 9000, 8, 0)
    ip = struct.pack("!BBHHHBBH4s4s", (4 << 4) | ihl_words, 0, ihl + len(udp),
                     1, fragment, 64, 17, 0, src, dst) + options
    if vlan:
        eth = bytes.fromhex("00112233445566778899aabb810000640800")
    else:
        eth = bytes.fromhex("00112233445566778899aabb0800")
    return eth + ip + udp


def test_pcap_parser_vlan_ihl_and_fragment_fail_closed():
    assert pcap_check.frame_fields(make_udp_frame(vlan=True, ihl_words=6), "udp") == (
        "192.168.10.10", 9000)
    try:
        pcap_check.frame_fields(make_udp_frame(fragment=1), "udp")
    except ValueError as exc:
        assert "fragmented" in str(exc)
    else:
        raise AssertionError("non-initial IPv4 fragments must not be parsed as UDP headers")


def test_pcap_checker_never_passes_unknown_loss_counters():
    expected = {"192.168.10.10": 100}
    assert not pcap_check.evaluate_counts({}, expected, mode="enforce", capture_drops=0)["ok"]
    assert not pcap_check.evaluate_counts({}, expected, mode="enforce", xdp_dropped=100)["ok"]
    assert not pcap_check.evaluate_counts(expected, expected, mode="observe")["ok"]
    assert not pcap_check.evaluate_counts(expected, expected, mode="observe", capture_drops=3)["ok"]
    assert not pcap_check.evaluate_counts(expected, expected, mode="observe", xdp_dropped=None,
                                         capture_drops=0)["ok"]
    assert pcap_check.evaluate_counts(expected, expected, mode="observe", xdp_dropped=0,
                                      capture_drops=0)["ok"]
    assert pcap_check.evaluate_counts({"192.168.10.10": 20}, expected, mode="enforce",
                                      xdp_dropped=80, capture_drops=0)["ok"]
    assert not pcap_check.evaluate_counts({"192.168.10.10": 20, "192.168.10.100": 12}, expected,
                                          mode="enforce", xdp_dropped=80,
                                          benign_expected={"192.168.10.100": 10}, capture_drops=0)["ok"]
    try:
        pcap_check.evaluate_counts({}, expected, mode="enforce", xdp_dropped=-1, capture_drops=0)
    except ValueError:
        pass
    else:
        raise AssertionError("negative XDP drop counter unexpectedly accepted")


def test_capture_drop_parser_distinguishes_unknown_from_zero():
    assert capture_wire.parse_kernel_drops("10 packets captured\n0 packets dropped by kernel\n") == 0
    assert capture_wire.parse_kernel_drops("10 packets captured\n2 packets dropped by kernel\n") == 2
    assert capture_wire.parse_kernel_drops("no final stats") is None


class EvidenceRegressionTests(unittest.TestCase):
    def test_recovered_logging_loss_invalidates_experiment(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            records = good_log()
            for field in ("log_write_errors", "audit_write_errors", "log_dropped_records", "audit_dropped_records"):
                for value in (0, 1, True, -1, "0"):
                    with self.subTest(field=field, value=value):
                        records[-2] = {"ev": "health", "state": "OK", field: value}
                        write_log(path, records)
                        self.assertEqual(lapis_campaign.parse_lapis_jsonl(path)["evidence_valid"],
                                         type(value) is int and value == 0)

    def test_abi10_campaign_evidence_and_dataset(self):
        records = good_log()
        for record in records:
            if "abi" in record:
                record["abi"] = 10
        records[0]["counter_scope"] = "attachment_all_ingress"
        health = records[-2]
        health.update(event_drops=0, state_update_failures=0)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "abi10.jsonl"
            write_log(path, records)
            self.assertTrue(lapis_campaign.parse_lapis_jsonl(path)["evidence_valid"])
            result = lapis_campaign.extract_dataset_from_runs(
                [{"jsonl": str(path), "profile": "control"}], Path(directory) / "dataset.csv"
            )
            self.assertEqual(result["samples"], 5)
            records[1]["abi"] = 8
            write_log(path, records)
            self.assertFalse(lapis_campaign.parse_lapis_jsonl(path)["evidence_valid"])
            records[1]["abi"] = 10
            health["event_drops"] = 1
            write_log(path, records)
            self.assertFalse(lapis_campaign.parse_lapis_jsonl(path)["evidence_valid"])

    def test_parity_artifact_rejects_incomplete_or_out_of_range_vectors(self):
        from ml_lapis.verify_parity_and_kernel import load_parity_vectors, vector_line

        valid = [{"cls": cls, "enc": [32767] * 13, "dt": 0, "rf": 1, "mlp": 0}
                 for cls in range(5)]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "vectors.json"
            path.write_text(json.dumps(valid))
            self.assertEqual(len(vector_line(load_parity_vectors(path)[-1]).split()), 17)
            for invalid in ([], valid[:-1], valid[:-1] + [dict(valid[-1], enc=[0] * 12)],
                            valid[:-1] + [dict(valid[-1], enc=[32768] * 13)],
                            valid[:-1] + [dict(valid[-1], mlp=True)]):
                with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                    path.write_text(json.dumps(invalid))
                    load_parity_vectors(path)

    def test_pcap_reader_preserves_precision_and_rejects_partial_evidence(self):
        from pcap_reader import read_pcap_frames

        frame = make_udp_frame()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.pcap"
            for endian in ("<", ">"):
                for magic, scale in ((0xA1B2C3D4, 1000), (0xA1B23C4D, 1)):
                    header = struct.pack(endian + "IHHIIII", magic, 2, 4, 0, 0, 65535, 1)
                    record = struct.pack(endian + "IIII", 2, 123, len(frame), len(frame))
                    path.write_bytes(header + record + frame)
                    self.assertEqual(list(read_pcap_frames(path)), [(2_000_000_000 + 123 * scale, len(frame), frame)])
            for invalid in (
                header[:-1], header + record[:-1], header + record + frame[:-1],
                header[:-4] + struct.pack(endian + "I", 113),
                header[:16] + struct.pack(endian + "II", 0xFFFFFFFF, 1)
                + struct.pack(endian + "IIII", 2, 0, 0xFFFFFFFF, 0xFFFFFFFF),
            ):
                path.write_bytes(invalid)
                with self.assertRaises(ValueError):
                    list(read_pcap_frames(path))
            fifo = Path(directory) / "capture-fifo"
            os.mkfifo(fifo)
            with self.assertRaisesRegex(ValueError, "regular pcap file"):
                list(read_pcap_frames(fifo))

    def test_all_regression_groups(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            test_missing_terminal_evidence_fails_closed(tmp)
            test_event_order_and_runtime_exit_status_are_mandatory(tmp)
            test_verify_log_exit_code_requires_complete_evidence(tmp)
            test_run_churn_eligibility_requires_scoped_capture_proof(tmp)
            test_dataset_rejects_duplicate_class_and_unsynced_windows(tmp)
            test_dataset_rejects_non_observe_or_missing_attack_bounds(tmp)
        test_pcap_checker_never_passes_unknown_loss_counters()
        test_pcap_parser_vlan_ihl_and_fragment_fail_closed()
        test_capture_drop_parser_distinguishes_unknown_from_zero()


def main():
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        test_missing_terminal_evidence_fails_closed(tmp)
        test_event_order_and_runtime_exit_status_are_mandatory(tmp)
        test_verify_log_exit_code_requires_complete_evidence(tmp)
        test_run_churn_eligibility_requires_scoped_capture_proof(tmp)
        test_dataset_rejects_duplicate_class_and_unsynced_windows(tmp)
        test_dataset_rejects_non_observe_or_missing_attack_bounds(tmp)
    test_pcap_checker_never_passes_unknown_loss_counters()
    test_pcap_parser_vlan_ihl_and_fragment_fail_closed()
    test_capture_drop_parser_distinguishes_unknown_from_zero()
    print("PASS: 9 fail-closed generator audit regression groups")


if __name__ == "__main__":
    main()

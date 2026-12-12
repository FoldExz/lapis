# SPDX-License-Identifier: BSD-2-Clause
"""Unit tests for WebUI daemon snapshots, resource parsers, interface rates, and telemetry files."""

import json
import os
import pathlib
import socket
import struct
import tempfile
import unittest
from unittest import mock

try:
    from .helpers import (
        _proc_stat_line,
        daemon_client,
        daemon_manager,
        telemetry_hub,
        telemetry_log,
        web_server,
    )
except ImportError:
    from helpers import (
        _proc_stat_line,
        daemon_client,
        daemon_manager,
        telemetry_hub,
        telemetry_log,
        web_server,
    )


class TestDaemonSnapshots(unittest.TestCase):
    def test_partial_operation_reply_is_uncertain_even_with_ok_prefix(self):
        peer = mock.Mock()
        peer.recv.side_effect = [b"OK preparing-commit generation=90", b""]
        client = daemon_client.LapisSocket("/fixture/lapisd.sock")
        client.operation = "a" * 32, "b" * 32
        with mock.patch.object(daemon_client.socket, "socket", return_value=peer):
            result = client.ok("COMMIT 30 IF 90", include_actor=True)
        self.assertFalse(result["ok"])
        self.assertTrue(client.delivery_uncertain)

    def test_control_change_does_not_hold_the_guard_while_sending_http(self):
        handler = object.__new__(web_server.LapisHandler)
        lapis = mock.Mock()
        lapis.ok.return_value = {"ok": True}
        handler._mode_reply = mock.Mock(return_value=({"ok": True}, 200))
        handler._attach_reply = mock.Mock(return_value=({"ok": True}, 200))
        seen = []

        def send(payload, status=200, **_kwargs):
            with daemon_manager.attachment_operation() as available:
                self.assertTrue(available)
                seen.append((status, payload))

        handler._send_json = mock.Mock(side_effect=send)
        # P0-02: operator is rejected with 403 admin_required on detach
        handler._dispatch_operation("detach", {}, lapis, "operator", scopes=frozenset({"read", "write"}))
        self.assertEqual(seen[-1][0], 403)
        self.assertEqual(seen[-1][1]["code"], "admin_required")

        # Admin with admin scope succeeds for mode, attach, and detach without holding guard during send
        admin_scopes = frozenset({"read", "write", "admin"})
        for action in ("mode", "attach", "detach"):
            handler._dispatch_operation(action, {}, lapis, "admin", scopes=admin_scopes)
            self.assertEqual(seen[-1], (200, {"ok": True}))
        self.assertEqual(handler._send_json.call_count, 4)

    def test_systemd_lifecycle_delegates_to_systemctl_and_serializes_concurrent_ops(self):
        ok_proc = mock.Mock(returncode=0, stdout="", stderr="")
        denied_proc = mock.Mock(returncode=1, stdout="", stderr="Access denied")
        with (mock.patch.object(daemon_manager, "_ACTION", None),
              mock.patch.object(daemon_manager, "_ERROR", "")):
            res_bad, code_bad = daemon_manager.systemd_lifecycle("reload")
            self.assertEqual(code_bad, 400)
            self.assertEqual(res_bad["code"], "invalid_lifecycle_action")

            res_unit, code_unit = daemon_manager.systemd_lifecycle("start", unit="ssh.service")
            self.assertEqual(code_unit, 400)
            self.assertEqual(res_unit["code"], "invalid_unit")

            with mock.patch.object(daemon_manager.subprocess, "run", return_value=ok_proc) as run_mock:
                res, code = daemon_manager.systemd_lifecycle("restart", unit="lapisd@edge0.service")
                self.assertEqual(code, 202)
                self.assertEqual(res["backend"], "systemd")
                self.assertEqual(res["state"], "starting")
                self.assertEqual(res["unit"], "lapisd@edge0.service")
                run_mock.assert_called_once_with(
                    ["systemctl", "--no-block", "restart", "lapisd@edge0.service"],
                    capture_output=True, text=True, timeout=5, check=False,
                )

            with daemon_manager.attachment_operation() as acquired:
                self.assertTrue(acquired)
                res_busy, code_busy = daemon_manager.systemd_lifecycle("stop")
                self.assertEqual(code_busy, 409)
                self.assertEqual(res_busy["code"], "engine_operation_pending")

            with mock.patch.object(daemon_manager.subprocess, "run", return_value=denied_proc):
                res_den, code_den = daemon_manager.systemd_lifecycle("stop")
                self.assertEqual(code_den, 403)
                self.assertEqual(res_den["code"], "systemd_denied")

            with mock.patch.object(daemon_manager.subprocess, "run", side_effect=FileNotFoundError):
                res_unavail, code_unavail = daemon_manager.systemd_lifecycle("start")
                self.assertEqual(code_unavail, 503)
                self.assertEqual(res_unavail["code"], "systemd_unavailable")

    def test_status_stops_at_a_replaced_socket_peer(self):
        first = mock.Mock()
        first.getsockopt.return_value = struct.pack("3i", 101, 0, 0)
        first.recv.side_effect = [b"OK running=yes attached=yes out=ens18\n", b""]
        replacement = mock.Mock()
        replacement.getsockopt.return_value = struct.pack("3i", 102, 0, 0)
        socket_api = mock.Mock(wraps=socket)
        socket_api.timeout = socket.timeout
        socket_api.socket.side_effect = [first, replacement]
        handler = object.__new__(web_server.LapisHandler)
        with mock.patch.object(daemon_client, "socket", socket_api):
            client = daemon_client.LapisSocket("/fixture/lapisd.sock")
            with self.assertRaises(daemon_client.DaemonChanged):
                handler._read_v1_status(client)
        first.sendall.assert_called_once_with(b"STATUS\n")
        replacement.sendall.assert_not_called()

    def test_daemon_status_can_manage_non_root_and_read_status_rejects_foreign_pid(self):
        foreign = mock.Mock(status_peer_pid=102)
        foreign.send.return_value = "OK running=yes attached=no health=standby"
        with self.assertRaisesRegex(RuntimeError, "belongs to a different process"):
            daemon_manager._read_status("/fixture/lapisd.sock", client=foreign, expected_pid=101)

        # P1-13: can_manage is True whenever ENABLE_LIFECYCLE_API=True, even for non-root users
        with (mock.patch.object(daemon_manager, "ENABLE_LIFECYCLE_API", True),
              mock.patch.object(daemon_manager, "_scan_lapis_pids", return_value=[]),
              mock.patch.object(daemon_manager, "_read_status", return_value={"running": "yes"}),
              mock.patch.object(os, "geteuid", return_value=1000)):
            st = daemon_manager.daemon_status("/fixture/lapisd.sock")
        self.assertTrue(st["can_manage"])
        self.assertTrue(st["lifecycle_api_enabled"])
        self.assertEqual(st["lifecycle_backend"], "systemd")
        self.assertFalse(st["managed_by_webui"])
        self.assertNotIn("last_spec", st)


class TestProcResources(unittest.TestCase):
    def test_cpu_and_memory_parsers_and_shared_sample(self):
        self.assertEqual(daemon_client._parse_cpu_ticks("cpu 100 0 50 800 50 0 0 0 18 3"), (1000, 850))
        self.assertIsNone(daemon_client._parse_cpu_ticks("cpu0 100 0 50 800"))
        self.assertIsNone(daemon_client._parse_cpu_ticks("cpu 100 nope 50 800"))
        self.assertIsNone(daemon_client._parse_memory("MemTotal: 100 kB\n"))
        self.assertIsNone(daemon_client._parse_memory("MemTotal: 100 kB\nMemAvailable: 101 kB\n"))
        self.assertEqual(daemon_client._parse_memory("MemTotal: 100 kB\nMemAvailable: 0 kB\n")["used_percent"], 100)
        with tempfile.TemporaryDirectory() as directory:
            proc = pathlib.Path(directory)
            stat = proc / "stat"
            stat.write_text("cpu 100 0 50 800 50 0 0 0 18 3\ncpu0 100 0 50 800\n")
            (proc / "meminfo").write_text("MemTotal: 8000 kB\nMemFree: 1000 kB\nMemAvailable: 3000 kB\n")
            sampler = telemetry_hub.HostResourceSampler(proc)
            with mock.patch.object(telemetry_hub.time, "monotonic", side_effect=[10, 10.5, 11, 12]):
                first = sampler.sample()
                self.assertIsNone(first["cpu_percent"])
                stat.write_text("cpu 120 0 60 860 60 0 0 0 25 3\n")
                self.assertIs(sampler.sample(), first)
                second = sampler.sample()
                self.assertEqual(second["cpu_percent"], 30)
                self.assertEqual(second["memory"], {
                    "total_bytes": 8000 * 1024, "used_bytes": 5000 * 1024, "used_percent": 62.5,
                })
                stat.write_text("cpu 1 0 0 9\n")
                self.assertIsNone(sampler.sample()["cpu_percent"])

    def test_daemon_rss_and_uptime_parsers(self):
        self.assertEqual(daemon_client._parse_proc_stat(_proc_stat_line("name ) with spaces", 500)),
                         ("name ) with spaces", 500))
        self.assertIsNone(daemon_client._parse_proc_stat("42 (lapis_run) S"))
        self.assertIsNone(daemon_client._parse_proc_stat(_proc_stat_line("lapis_run", 500, "Z")))
        with tempfile.TemporaryDirectory() as directory:
            proc = pathlib.Path(directory)
            daemon = proc / "42"
            daemon.mkdir()
            (proc / "uptime").write_text("105.50 92.0\n")
            (daemon / "stat").write_text(_proc_stat_line("lapis_run", os.sysconf("SC_CLK_TCK") * 5))
            status = daemon / "status"
            status.write_text("Name:\tlapis_run\nVmRSS:\t1536 kB\n")
            self.assertEqual(daemon_client._read_daemon_resources(42, proc),
                             {"rss_bytes": 1536 * 1024, "uptime_s": 100})
            status.write_text("VmRSS: invalid kB\n")
            self.assertIsNone(daemon_client._read_daemon_resources(42, proc)["rss_bytes"])
            (daemon / "stat").write_text(_proc_stat_line("different_process", 500))
            self.assertIsNone(daemon_client._read_daemon_resources(42, proc))
            self.assertIsNone(daemon_client._read_daemon_resources(99, proc))


class TestInterfaceRates(unittest.TestCase):
    def test_shared_sysfs_rates_and_discontinuities(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            sampler = telemetry_hub.InterfaceRateSampler(root)

            def write(name, index, rx, tx, packets):
                port = root / name
                (port / "statistics").mkdir(parents=True, exist_ok=True)
                (port / "operstate").write_text("up")
                (port / "ifindex").write_text(str(index))
                for key, value in (("rx_bytes", rx), ("tx_bytes", tx), ("rx_packets", packets)):
                    (port / "statistics" / key).write_text(str(value))

            for index in range(8):
                write(f"eth{index}", index, 100, 200, 1)
            write("lo", 10, 0, 0, 0)
            status = {"out_if": "eth7", "in_if": "eth6"}
            with mock.patch.object(telemetry_hub.time, "monotonic", side_effect=[10, 11, 12, 14, 16, 40]):
                baseline = sampler.sample(status)
                self.assertEqual(set(baseline), {"eth7", "eth6", "eth0", "eth1", "eth2", "eth3"})
                self.assertEqual(baseline["eth7"]["state"], "UP")
                self.assertIsNone(baseline["eth7"]["rx_bps"])
                write("eth7", 7, 2100, 1200, 5)
                self.assertIs(sampler.sample(status), baseline)
                rates = sampler.sample(status)
                self.assertEqual(rates["eth7"]["rx_bps"], 8000)
                self.assertEqual(rates["eth7"]["tx_bps"], 4000)
                self.assertEqual(rates["eth7"]["avg_rx_bytes"], 500)
                self.assertEqual(rates["eth6"]["rx_bps"], 0)
                self.assertIsNone(rates["eth6"]["avg_rx_bytes"])

                write("eth7", 7, 1, 2, 0)
                self.assertIsNone(sampler.sample(status)["eth7"]["rx_bps"])
                write("eth7", 99, 1500, 1500, 4)
                self.assertIsNone(sampler.sample(status)["eth7"]["tx_bps"])
                self.assertIsNone(sampler.sample(status)["eth7"]["rx_bps"])


class TestTelemetryFiles(unittest.TestCase):
    def test_reset_admin_password_preserves_accounts_and_rejects_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "admin.json"
            initial_salt = "1" * 32
            record = {
                "username": "admin",
                "salt": initial_salt,
                "hash": daemon_client.password_hash("old-password-123", initial_salt),
                "users": [{"username": "viewer", "salt": initial_salt,
                           "hash": daemon_client.password_hash("viewer-password-123", initial_salt),
                           "role": "observer"}],
            }
            path.write_text(json.dumps(record))
            os.chmod(path, 0o600)
            with mock.patch("lapis_ui.server.getpass.getpass", side_effect=["new-password-123", "mismatch"]):
                with self.assertRaisesRegex(ValueError, "Passwords do not match"):
                    web_server._reset_admin_password(path)
            self.assertEqual(json.loads(path.read_text()), record)
            with mock.patch("lapis_ui.server.getpass.getpass", side_effect=["new-password-123"] * 2):
                web_server._reset_admin_password(path)
            updated = json.loads(path.read_text())
            self.assertEqual(updated["username"], "admin")
            self.assertEqual(updated["users"], record["users"])
            self.assertEqual(updated["hash"], daemon_client.password_hash("new-password-123", updated["salt"]))
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_unavailable_control_does_not_claim_daemon_or_xdp_stopped(self):
        daemon = mock.Mock()
        daemon.ok.return_value = {"ok": False, "raw": "ERR daemon response timed out"}
        status = daemon_client._build_status_dict(daemon, "/test/control")
        self.assertIs(status["available"], False)
        self.assertIsNone(status["running"])
        self.assertIsNone(status["attached"])
        self.assertEqual(status["health"], "unknown")

    def test_confirmed_standby_remains_distinct_from_unavailable(self):
        daemon = mock.Mock()
        daemon.ok.side_effect = [{"ok": True, "data": "running=yes attached=no health=standby"},
                                 {"ok": True, "data": "mode=observe pending_confirm=0"}]
        status = daemon_client._build_status_dict(daemon, "/test/control")
        self.assertIs(status["available"], True)
        self.assertIs(status["running"], True)
        self.assertIs(status["attached"], False)

    def test_telemetry_symlinks_require_explicit_configuration(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            history = root / "history.jsonl"
            history.write_text('{"ev":"verdict","t":1,"d_pass":2}\n')
            history_link = root / "lapis.jsonl"
            history_link.symlink_to(history)
            self.assertFalse(telemetry_log._read_history(history_link)["available"])
            explicit = telemetry_log._read_history(history_link, follow_symlinks=True)
            self.assertEqual(explicit["summary"]["total_pass"], "2")

            report = root / "report.json"
            report.write_text('{"benign":{"per_proto":{"tcp":{"requested":2,"success":1}}}}')
            report_link = root / "probe.json"
            report_link.symlink_to(report)
            self.assertFalse(telemetry_log._read_service_probe(report_link)["available"])
            explicit = telemetry_log._read_service_probe(report_link, follow_symlinks=True)
            self.assertEqual(explicit["overall_sr_pct"], 50.0)

    def test_probe_reader_caps_bytes_read_after_open(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = pathlib.Path(tmp) / "report.json"
            report.write_text('{"benign":{"per_proto":{"tcp":{"requested":2,"success":1}}}}')
            initial_info = mock.Mock(st_size=1, st_mode=report.stat().st_mode)
            with mock.patch.object(telemetry_log, "_MAX_PROBE_BYTES", 16), \
                 mock.patch.object(telemetry_log.os, "fstat", return_value=initial_info):
                self.assertFalse(telemetry_log._read_service_probe(report)["available"])

    def test_probe_freshness_boundary_future_clock_and_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = pathlib.Path(tmp) / "report.json"
            report.write_text('{"benign":{"per_proto":{"tcp":{"requested":2,"success":2}}}}')
            # A perfect historical result must never become current health merely
            # because it is readable. Use the real opened inode's timestamp.
            for age, expected in ((0, "fresh"), (60, "fresh"), (60.001, "stale"),
                                  (3600, "stale"), (-1, "unknown"), (1, "fresh")):
                os.utime(report, (1000, 1000))
                with self.subTest(age=age), mock.patch.object(telemetry_log.time, "time", return_value=1000 + age):
                    result = telemetry_log._read_service_probe(report)
                    self.assertTrue(result["available"])
                    self.assertEqual(result["freshness"], expected)
                    self.assertEqual(result["max_age_s"], 60)
                    self.assertEqual(result["overall_sr_pct"], 100)

    def test_telemetry_readers_skip_out_of_range_numbers(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            history = root / "history.jsonl"
            history.write_text(json.dumps({"ev": "verdict", "t": 10**350, "d_pass": 99}) +
                               '\n{"ev":"verdict","t":1,"d_pass":2}\n')
            self.assertEqual(telemetry_log._read_history(history)["summary"]["total_pass"], "2")

            report = root / "report.json"
            report.write_text(json.dumps({"benign": {"per_proto": {
                "invalid": {"requested": 2, "success": 3},
                "tcp": {"requested": 2, "success": 1, "p95_ms": 10**350},
            }}}))
            probe = telemetry_log._read_service_probe(report)
            self.assertEqual(probe["overall_sr_pct"], 50.0)
            self.assertIsNone(probe["max_p95_ms"])
            self.assertNotIn("invalid", probe["protocols"])

    def test_autodiscovery_rejects_untrusted_world_writable_files(self):
        # W4-06: auto-discovery in world-writable directories (/tmp) must reject
        # files not owned by root (uid=0) or the current effective UID.
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            os.chmod(root, 0o1777)
            log_file = root / "lapis.jsonl"
            log_file.write_text('{"ev":"verdict","t":1,"d_pass":1}\n')
            real_info = log_file.lstat()
            untrusted = mock.Mock(
                st_mode=real_info.st_mode,
                st_size=real_info.st_size,
                st_mtime_ns=real_info.st_mtime_ns,
                st_uid=os.geteuid() + 12345,
            )
            trusted_root = mock.Mock(
                st_mode=real_info.st_mode,
                st_size=real_info.st_size,
                st_mtime_ns=real_info.st_mtime_ns,
                st_uid=0,
            )
            self.assertFalse(telemetry_log._is_safe_autodiscovery_file(log_file, untrusted))
            self.assertTrue(telemetry_log._is_safe_autodiscovery_file(log_file, trusted_root))
            self.assertTrue(telemetry_log._is_safe_autodiscovery_file(log_file, real_info))


if __name__ == "__main__":
    unittest.main()

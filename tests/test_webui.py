#!/usr/bin/env python3
"""Automated regression & security test suite for ui/lapis_webui.py.

Zero external dependencies (Python 3 stdlib unittest only). Spins up an in-process
mock LAPIS Unix socket + ThreadingHTTPServer so tests run deterministically in CI
and on developer hosts without touching live XDP or requiring root privileges.
"""

import http.client
import http.server
import json
import os
import pathlib
import re
import socket
import sqlite3
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "ui"))
import lapis_webui  # noqa: E402
from lapis_ui import daemon_client, daemon_manager, telemetry_log, server as web_server  # noqa: E402
from lapis_ui import telemetry_hub  # noqa: E402


MOCK_RESPONSES = {
    "STATUS\n": "OK running=yes attached=yes out=ens18 in=ens20 pending_confirm=0 health=ready abi=8\n",
    "GET running\n": (
        "OK running_revision=15 running_parent_revision=13 running_tree_id=13a candidate_base_revision=15 mode=observe window_ms=1000 flags=56 "
        "pending_confirm=0 confirm_remaining_s=0.0 running_gen=99 confirm_probe=ready confirm_recovery=none\n"
    ),
    "GET config\n": (
        "OK revision=15 generation=900 parent_revision=13 tree_id=13a abi=8 mode=observe window_ms=1000 settle_ms=2 flags=56 "
        "ttl_ver=60 block0=10 blockmax=300 probation=30 flow_idle=3600 escalate=2 hh_mult=2 protected=192.168.20.3 gateway=192.168.10.2\n"
        "class=0 model=0 floor=200 hh_min=20 l3=20 l4=200 reserve=100 rule=4000,2000,-1,-1,900,600\n"
        "class=1 model=0 floor=200 hh_min=50 l3=200 l4=2000 reserve=500 rule=4000,2000,-1,-1,900,600\n"
        "class=2 model=6 floor=500 hh_min=50 l3=1000 l4=20000 reserve=5000 rule=4000,2000,300,600,-1,-1\n"
        "class=3 model=0 floor=300 hh_min=50 l3=1000 l4=50000 reserve=10000 rule=4000,2000,-1,-1,900,600\n"
        "class=4 model=0 floor=100 hh_min=50 l3=100 l4=2000 reserve=500 rule=-1,-1,500,800,-1,-1\n"
    ),
    "GET interfaces json\n": (
        'OK [{"name":"ens18","ifindex":2,"state":"UP","mtu":1500,"mac":"52:54:00:aa:bb:01",'
        '"ipv4":"192.168.10.2","prefix":24,"driver":"virtio_net","xdp_attached":true,'
        '"xdp_prog_id":5712,"default_route":false,"role":"attached_outside"}]\n'
    ),
    "GET blocked\n": "OK\nip=203.0.113.10 class=tcp ttl_rem_s=45 strikes=3\n",
    "GET blocked-count\n": "OK 1\n",
    "GET traffic\n": "OK attachment=123.000000000 sample_ns=123000000000 rx=512 pass=412 drop=100\n",
    "GET storage json\n": (
        'OK {"state":"ok","event":{"state":"ok","write_errors":0,"reopen_errors":0,"dropped_records":0,"rotations":1,'
        '"bytes":1000,"available_bytes":8000,"total_bytes":10000,"available_inodes":80,"total_inodes":100},'
        '"audit":{"state":"ok","write_errors":0,"available_bytes":8000,"total_bytes":10000},'
        '"config":{"state":"ok","available_bytes":8000,"total_bytes":10000}}\n'
    ),
    "GET services\n": "OK ip=192.168.20.3 port=53 proto=udp role=server\n",
    "REVISIONS\n": "OK revisions=15:1700000500:observe,14:1700000100:enforce,13:1699999000:observe\n",
    "GET revisions json\n": (
        'OK {"current_revision":15,"current_tree_id":"13a","candidate_base_revision":15,"candidate_base_tree_id":"13a","retention_limit":64,"revisions":['
        '{"rev":15,"parent_rev":13,"mtime":1700000500,"tree_id":"13a","mode":"observe","label":"Tighten UDP"},'
        '{"rev":14,"parent_rev":13,"mtime":1700000100,"tree_id":"14","mode":"enforce","label":"Enforce trunk","deletable":true},'
        '{"rev":13,"parent_rev":0,"mtime":1699999000,"tree_id":"13","mode":"observe","label":"Baseline"}'
        ']}\n'
    ),
    "GET revision 13\n": (
        "OK revision=13 generation=900 parent_revision=0 tree_id=13 abi=8 mode=observe window_ms=1000 settle_ms=2 flags=56 "
        "ttl_ver=60 block0=10 blockmax=300 probation=30 flow_idle=3600 escalate=2 hh_mult=2 protected=192.168.20.3 gateway=192.168.10.2\n"
        "class=0 model=0 floor=200 hh_min=20 l3=20 l4=200 reserve=100 rule=4000,2000,-1,-1,900,600\n"
        "class=1 model=0 floor=200 hh_min=50 l3=200 l4=2000 reserve=500 rule=4000,2000,-1,-1,900,600\n"
        "class=2 model=6 floor=500 hh_min=50 l3=1000 l4=20000 reserve=5000 rule=4000,2000,300,600,-1,-1\n"
        "class=3 model=0 floor=300 hh_min=50 l3=1000 l4=50000 reserve=10000 rule=4000,2000,-1,-1,900,600\n"
        "class=4 model=0 floor=100 hh_min=50 l3=100 l4=2000 reserve=500 rule=-1,-1,500,800,-1,-1\n"
    ),
    "GET revision-services 13\n": "OK ip=192.168.20.3 port=53 proto=udp role=server\n",
    "GET revision 999\n": "ERR saved revision not found\n",
    "GET mode\n": (
        "OK\n"
        "class=arp mode=NORMAL baseline_pps=12 streak_atk=0 stable=1 since_epoch=1\n"
        "class=tcp mode=ATTACK baseline_pps=5400 streak_atk=4 stable=0 since_epoch=12\n"
    ),
    "VALIDATE\n": "OK valid\n",
}


MOCK_RESPONSES["GET running-config\n"] = MOCK_RESPONSES["GET config\n"]
MOCK_RESPONSES["GET candidate-services\n"] = MOCK_RESPONSES["GET services\n"]


def _proc_stat_line(name, start_ticks, state="S"):
    return f"42 ({name}) {state} {'0 ' * 18}{start_ticks} 0\n"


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

        def send(payload, status):
            with daemon_manager.attachment_operation() as available:
                self.assertTrue(available)
                self.assertEqual((payload, status), ({"ok": True}, 200))

        handler._send_json = mock.Mock(side_effect=send)
        for path in ("/api/mode", "/api/attach", "/api/detach"):
            handler._dispatch_mutation(path, {}, lapis, "operator")
        self.assertEqual(handler._send_json.call_count, 3)

    def test_lifecycle_worker_keeps_the_process_captured_at_submission(self):
        import concurrent.futures

        process_a = mock.Mock(pid=101)
        process_b = mock.Mock(pid=102)
        process_a.poll.return_value = process_b.poll.return_value = None
        with (mock.patch.object(daemon_manager, "_MANAGED_PROC", process_a),
              mock.patch.object(daemon_manager, "_ACTION", None),
              mock.patch.object(daemon_manager, "_ERROR", ""),
              mock.patch.object(daemon_manager, "_matches_managed_instance", return_value=True),
              mock.patch.object(daemon_manager.threading, "Thread") as worker):
            status, code = daemon_manager._schedule("stop", "/fixture/lapisd.sock", {}, "a" * 32)
            self.assertEqual(code, 202)
            target = worker.call_args.kwargs["target"]
            arguments = worker.call_args.kwargs["args"]
            self.assertIs(arguments[-1], process_a)
            self.assertIsInstance(arguments[-2], concurrent.futures.Future)
            daemon_manager._MANAGED_PROC = process_b
            target(*arguments)
            self.assertIn("changed before shutdown", daemon_manager._ERROR)
        process_a.terminate.assert_not_called()
        process_b.terminate.assert_not_called()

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
                handler._read_v2_status(client)
        first.sendall.assert_called_once_with(b"STATUS\n")
        replacement.sendall.assert_not_called()

    def test_launch_rejects_ready_status_from_a_different_process(self):
        from concurrent.futures import Future

        owned = mock.Mock(pid=101)
        owned.poll.return_value = None
        unready, foreign = mock.Mock(), mock.Mock(status_peer_pid=102)
        unready.send.return_value = "ERR socket not found"
        foreign.send.return_value = "OK running=yes attached=no health=standby"
        with tempfile.TemporaryDirectory() as root:
            directory = pathlib.Path(root)
            with (mock.patch.object(daemon_manager, "_LOG_DIR", directory),
                  mock.patch.object(daemon_manager, "_DAEMON_LOG", directory / "fixture.log"),
                  mock.patch.object(daemon_manager, "_MANAGED_PROC", None),
                  mock.patch.object(daemon_manager, "_scan_lapis_pids", return_value=[]),
                  mock.patch.object(daemon_manager.subprocess, "Popen", return_value=owned),
                  mock.patch.object(daemon_manager, "LapisSocket", side_effect=[unready, foreign])):
                with self.assertRaisesRegex(RuntimeError, "belongs to a different process"):
                    daemon_manager._launch("/fixture/lapisd.sock", ["fixture-daemon"], {"topology": "standby"}, Future())
        owned.terminate.assert_called_once_with()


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
            self.assertEqual(explicit["summary"]["total_pass"], 2)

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
            self.assertEqual(telemetry_log._read_history(history)["summary"]["total_pass"], 2)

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


class _MockDaemon:
    def __init__(self, sock_path: str):
        self.sock_path = sock_path
        self._stop = threading.Event()
        self.seen_cmds = []
        self._thread = None

    def start(self):
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(self.sock_path)
        self._srv.listen(16)
        self._srv.settimeout(0.1)
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                buf = b""
                while True:
                    chunk = conn.recv(1024)
                    if not chunk:
                        break
                    buf += chunk
                    if b"\n" in buf:
                        break
                cmd = buf.decode("utf-8", errors="replace")
                self.seen_cmds.append(cmd.strip())
                resp = MOCK_RESPONSES.get(cmd, "OK candidate changed\n")
                if callable(resp):
                    resp = resp()
                # Split into 2 chunks to verify EOF multi-line framing
                mid = max(1, len(resp) // 2)
                conn.sendall(resp[:mid].encode("utf-8"))
                conn.sendall(resp[mid:].encode("utf-8"))

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)
        self._srv.close()
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)


class _QuietHandler(lapis_webui.LapisHandler):
    log_lines = []

    def log_message(self, fmt, *args):
        msg = fmt % args
        msg = re.sub(r"([?&]token=)[^&\s\"']+", r"\1[REDACTED]", msg)
        self.log_lines.append(msg)


class TestLapisWebUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.sock_path = os.path.join(cls._tmp.name, "lapisd.sock")
        cls.missing_sock = os.path.join(cls._tmp.name, "missing.sock")
        cls.token = "a1b2c3d4" * 8
        cls.daemon = _MockDaemon(cls.sock_path)
        cls.daemon.start()

        class _Handler(_QuietHandler):
            TOKEN = cls.token
            SOCK_PATH = cls.sock_path
            log_lines = []

        cls.handler_cls = _Handler
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.server.server_address[1]
        cls._srv_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls._srv_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.daemon.stop()
        cls._tmp.cleanup()

    def setUp(self):
        self.handler_cls.login_attempts.clear()

    def _req(self, method, path, headers=None, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        h = dict(headers or {})
        if body is not None and not isinstance(body, (bytes, bytearray)):
            body = json.dumps(body).encode("utf-8")
            h.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=body, headers=h)
        resp = conn.getresponse()
        data = resp.read()
        hdrs = dict(resp.getheaders())
        conn.close()
        return resp.status, hdrs, data

    def test_v2_operation_replay_does_not_resend_and_conflict_is_reported(self):
        from ui.lapis_ui.operations import OperationsStore

        auth = {"X-Lapis-Token": self.token}
        op, instance = "a" * 32, "b" * 32
        body = {"id": op, "instance": instance, "action": "stage",
                "arguments": {"generation": "900", "commands": ["SET mode observe"]}}
        journal = OperationsStore(pathlib.Path(self._tmp.name) / "test-v2-operations.sqlite3")
        with mock.patch.object(self.handler_cls, "OPERATIONS", journal):
            initial = len(self.daemon.seen_cmds)
            status, _, raw = self._req("POST", "/api/v2/operations", auth, body)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(raw)["operation"]["state"], "accepted")
            self.assertTrue(any(f"WITH {instance} {op} STAGE 900" in cmd for cmd in self.daemon.seen_cmds[initial:]))
            after = len(self.daemon.seen_cmds)
            status, _, raw = self._req("POST", "/api/v2/operations", auth, body)
            self.assertEqual(status, 200)
            self.assertTrue(json.loads(raw)["replayed"])
            self.assertEqual(len(self.daemon.seen_cmds), after)
            body["arguments"]["generation"] = "901"
            status, headers, raw = self._req("POST", "/api/v2/operations", auth, body)
            self.assertEqual(status, 409)
            self.assertIn("application/problem+json", headers["Content-Type"])
            self.assertEqual(json.loads(raw)["code"], "operation_conflict")

    def test_rejected_operation_replays_as_a_conflict_and_detail_remains_readable(self):
        from ui.lapis_ui.operations import OperationsStore

        auth = {"X-Lapis-Token": self.token}
        op, instance = "e" * 32, "b" * 32
        body = {"id": op, "instance": instance, "action": "rollback", "arguments": {"generation": "900"}}
        command = f"WITH {instance} {op} ROLLBACK IF 900\n"
        journal = OperationsStore(pathlib.Path(self._tmp.name) / "test-v2-rejected.sqlite3")
        with mock.patch.object(self.handler_cls, "OPERATIONS", journal), \
                mock.patch.dict(MOCK_RESPONSES, {command: "ERR no pending confirmed commit\n"}):
            _, _, raw = self._req("POST", "/api/v2/operations", auth, body)
            self.assertEqual(json.loads(raw)["operation"]["state"], "rejected")
            after = len(self.daemon.seen_cmds)
            status, _, raw = self._req("POST", "/api/v2/operations", auth, body)
            replay = json.loads(raw)
            self.assertEqual(status, 409)
            self.assertFalse(replay["ok"])
            self.assertEqual(replay["operation"]["state"], "rejected")
            self.assertEqual(len(self.daemon.seen_cmds), after)
            status, _, raw = self._req("GET", f"/api/v2/operations/{op}", auth)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(raw)["operation"]["state"], "rejected")

    def test_journal_failure_preserves_only_instance_guarded_recovery(self):
        auth = {"X-Lapis-Token": self.token}
        op, instance = "d" * 32, "b" * 32
        broken = mock.Mock()
        broken.reserve.side_effect = sqlite3.OperationalError("database or disk is full")
        for store in (None, broken):
            with self.subTest(store=store), mock.patch.object(self.handler_cls, "OPERATIONS", store):
                before = len(self.daemon.seen_cmds)
                body = {"id": op, "instance": instance, "action": "confirm", "arguments": {"generation": "900"}}
                status, _, raw = self._req("POST", "/api/v2/operations", auth, body)
                self.assertEqual(status, 503)
                self.assertEqual(json.loads(raw)["code"], "journal_unavailable")
                bad = {**body, "action": "rollback", "instance": ""}
                self.assertEqual(self._req("POST", "/api/v2/operations", auth, bad)[0], 409)
                bad = {**body, "action": "rollback", "arguments": {"generation": "invalid"}}
                self.assertEqual(self._req("POST", "/api/v2/operations", auth, bad)[0], 400)
                self.assertEqual(len(self.daemon.seen_cmds), before)
                for action in ("rollback", "cancel-commit"):
                    body["action"] = action
                    status, _, raw = self._req("POST", "/api/v2/operations", auth, body)
                    reply = json.loads(raw)
                    self.assertEqual(status, 200)
                    self.assertEqual(reply["operation"]["state"], "accepted")
                    self.assertFalse(reply["journal_available"])
                    self.assertTrue(self.daemon.seen_cmds[-1].endswith(f"WITH {instance} {op} {action.upper()} IF 900"))

    def test_confirm_reports_kernel_acceptance_while_persistence_is_pending(self):
        from ui.lapis_ui.operations import OperationsStore

        auth = {"X-Lapis-Token": self.token}
        instance = "b" * 32
        journal = OperationsStore(pathlib.Path(self._tmp.name) / "test-v2-confirm.sqlite3")
        with mock.patch.object(self.handler_cls, "OPERATIONS", journal):
            for i, daemon_reply in enumerate(("OK confirmed persistence=pending", "ERR kernel confirmed; persistence pending")):
                op = f"{i:032x}"
                command = f"WITH {instance} {op} CONFIRM IF 900\n"
                body = {"id": op, "instance": instance, "action": "confirm", "arguments": {"generation": "900"}}
                with mock.patch.dict(MOCK_RESPONSES, {command: daemon_reply + "\n"}):
                    status, _, raw = self._req("POST", "/api/v2/operations", auth, body)
                result = json.loads(raw)
                self.assertEqual(status, 200)
                self.assertEqual(result.get("persistence"), "pending")
                self.assertEqual(result["operation"]["state"], "accepted")
                self.assertEqual(journal.operation(op)["state"], "accepted")

    def test_manual_rollback_response_reports_remaining_recovery(self):
        from ui.lapis_ui.operations import OperationsStore

        auth = {"X-Lapis-Token": self.token}
        op, instance = "c" * 32, "b" * 32
        command = f"WITH {instance} {op} ROLLBACK IF 900\n"
        body = {"id": op, "instance": instance, "action": "rollback", "arguments": {"generation": "900"}}
        journal = OperationsStore(pathlib.Path(self._tmp.name) / "test-v2-rollback-recovery.sqlite3")
        with mock.patch.object(self.handler_cls, "OPERATIONS", journal), \
                mock.patch.dict(MOCK_RESPONSES, {command: "OK rolled-back recovery=pending\n"}):
            status, _, raw = self._req("POST", "/api/v2/operations", auth, body)
        result = json.loads(raw)
        self.assertEqual(status, 200)
        self.assertEqual((result["operation"]["state"], result["recovery"]), ("accepted", "pending"))

    def test_invalidation_discards_the_inflight_sample_and_its_dependency(self):
        handler = object.__new__(self.handler_cls)
        started, release = threading.Event(), threading.Event()
        old_result = []

        def previous_read():
            started.set()
            if not release.wait(3):
                raise TimeoutError("test did not release the sample")
            return "old"

        with mock.patch.multiple(self.handler_cls, sampler_cache={}, sampler_epoch={}):
            worker = threading.Thread(target=lambda: old_result.append(handler._sample("status", 10, previous_read)))
            worker.start()
            try:
                self.assertTrue(started.wait(1))
                handler._invalidate_samples()
                self.assertIsNone(handler._sample("live", 10, lambda: self.fail("stale dependency read"), epoch=0))
                self.assertEqual(handler._sample("status", 10, lambda: "fresh"), "fresh")
            finally:
                release.set()
                worker.join(4)
            self.assertEqual(old_result, [None])
            self.assertEqual(handler._sample("status", 10, lambda: self.fail("new sample was lost")), "fresh")

    def test_default_journal_uses_absolute_xdg_state_or_private_home(self):
        with mock.patch.dict(os.environ, {"XDG_STATE_HOME": "/tmp/lapis-state"}):
            self.assertEqual(web_server._default_operations_db(),
                             pathlib.Path("/tmp/lapis-state/lapis/operations.sqlite3"))
        with mock.patch.dict(os.environ, {"XDG_STATE_HOME": "relative"}):
            self.assertEqual(web_server._default_operations_db(),
                             pathlib.Path.home() / ".local/state/lapis/operations.sqlite3")

    def test_overview_live_does_not_fetch_full_threat_inventory(self):
        auth = {"X-Lapis-Token": self.token}
        instance = "c" * 32
        responses = {"GET identity\n": f"OK instance_id={instance} direction_counters=1\n"}
        with mock.patch.object(self.handler_cls, "sampler_cache", {}), mock.patch.dict(MOCK_RESPONSES, responses):
            baseline = len(self.daemon.seen_cmds)
            status, _, raw = self._req("GET", "/api/v2/live", auth)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(raw)["status"]["instance_id"], instance)
            self.assertNotIn("GET blocked", self.daemon.seen_cmds[baseline:])
            baseline = len(self.daemon.seen_cmds)
            status, _, raw = self._req("GET", "/api/v2/overview", auth)
            self.assertEqual(status, 200)
            self.assertIsNone(json.loads(raw)["blocked_count"])
            self.assertNotIn("GET blocked", self.daemon.seen_cmds[baseline:])
            self.assertNotIn("GET v5-sources", self.daemon.seen_cmds[baseline:])

    def test_health_and_rss(self):
        s, _, b = self._req("GET", "/api/health")
        self.assertEqual(s, 200)
        d = json.loads(b)
        self.assertTrue(d["ok"])
        self.assertGreater(d["rss_mb"], 0)
        self.assertLess(d["rss_mb"], 80)
        auth = {"X-Lapis-Token": self.token}
        self.assertEqual(self._req("GET", "/api/ready", headers=auth)[0], 200)

    def test_unauth_login_page_and_csp3_headers(self):
        s, h, b = self._req("GET", "/")
        html = b.decode("utf-8")
        self.assertEqual(s, 200)
        self.assertIn("login-form", html)
        self.assertNotIn(self.token, html)
        csp = h.get("Content-Security-Policy", "")
        m = re.search(r"script-src 'nonce-([^']+)'", csp)
        self.assertIsNotNone(m)
        self.assertIn(f'nonce="{m.group(1)}"', html)
        self.assertEqual(h.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(h.get("X-Frame-Options"), "DENY")
        self.assertEqual(h.get("Referrer-Policy"), "no-referrer")
        self.assertEqual(h.get("Cross-Origin-Opener-Policy"), "same-origin")
        self.assertEqual(h.get("Cross-Origin-Resource-Policy"), "same-origin")

    def test_query_token_does_not_log_in(self):
        s, h, b = self._req("GET", f"/?token={self.token}")
        self.assertEqual(s, 200)
        self.assertNotIn("Set-Cookie", h)
        self.assertIn(b"login-form", b)
        self.assertTrue(any("[REDACTED]" in line for line in self.handler_cls.log_lines))
        self.assertFalse(any(self.token in line for line in self.handler_cls.log_lines))

    def test_grafana_history_only_grants_frame_origin_to_authenticated_app(self):
        url = "https://grafana.example.net:8443/grafana/d/lapis-xdp-console?orgId=1&from=now-1h"
        origin = "https://grafana.example.net:8443"
        self.assertEqual(lapis_webui._parse_grafana_url(url), (url, origin))
        with mock.patch.multiple(self.handler_cls, GRAFANA_URL=url, GRAFANA_ORIGIN=origin):
            _, headers, page = self._req("GET", "/")
            self.assertNotIn("frame-src", headers["Content-Security-Policy"])
            self.assertNotIn(origin.encode(), page)
            auth = {"X-Lapis-Token": self.token}
            _, headers, page = self._req("GET", "/admin", headers=auth)
            self.assertTrue(headers["Content-Security-Policy"].endswith(f"; frame-src {origin}"))
            self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
            self.assertEqual(headers["X-Frame-Options"], "DENY")
            self.assertIn(f'data-grafana-url="{url.replace("&", "&amp;")}"'.encode(), page)

    def test_grafana_rejects_invalid_urls_and_credentials(self):
        for url in (
            "https://grafana.example.net",
            "file:///d/lapis-xdp-console",
            "https://user:password@grafana.example.net/d/lapis-xdp-console",
            "https://grafana.example.net/d/lapis-xdp-console?auth_token=sample",
            "https://grafana.example.net/d/lapis-xdp-console#session",
            "https://grafana.example.net:0/d/lapis-xdp-console",
            "https://grafana.example.net:invalid/d/lapis-xdp-console",
            "https://grafana.example.net;%20/d/lapis-xdp-console",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                lapis_webui._parse_grafana_url(url)

    def test_login_logout_flow(self):
        s, h, _ = self._req("POST", "/api/login", body={"username": "admin", "password": "admin"})
        self.assertEqual(s, 401)
        self.assertNotIn("Set-Cookie", h)
        s, _, _ = self._req("POST", "/api/login", body={"token": "bad"})
        self.assertEqual(s, 401)
        s, h, b = self._req("POST", "/api/login", body={"token": self.token})
        self.assertEqual(s, 200)
        self.assertTrue(json.loads(b)["ok"])
        cookie = h["Set-Cookie"].split(";")[0]
        self.assertTrue(cookie.startswith("lapis_session="))
        self.assertNotIn(self.token, h["Set-Cookie"])
        self.assertIn("HttpOnly", h["Set-Cookie"])
        self.assertIn("SameSite=Strict", h["Set-Cookie"])

        s, h, data = self._req("GET", "/admin", headers={"Cookie": cookie})
        self.assertEqual(s, 200)
        self.assertIn(b'<div id="app">', data)
        self.assertNotIn(b'id="login-form"', data)
        self.assertIn("script-src 'nonce-", h["Content-Security-Policy"])
        self.assertNotIn(self.token.encode(), data)

        self.assertEqual(self._req("POST", "/api/logout", headers={"Cookie": cookie}, body={})[0], 403)
        auth = {"Cookie": cookie, "X-Requested-With": "lapis-webui"}
        s, h, _ = self._req("POST", "/api/logout", headers=auth, body={})
        self.assertEqual(s, 200)
        self.assertIn("Max-Age=0", h.get("Set-Cookie", ""))
        self.assertEqual(self._req("GET", "/api/config", headers=auth)[0], 401)
        self.assertEqual(self._req("GET", "/api/config", headers={"Cookie": f"lapis_session={self.token}"})[0], 401)
        self.assertEqual(self._req("POST", "/api/login", body={"token": "\ud800"})[0], 401)

    def test_csrf_and_payload_cap(self):
        s, h, _ = self._req(
            "POST",
            "/api/validate",
            headers={"X-Lapis-Token": self.token, "Sec-Fetch-Site": "cross-site"},
            body={},
        )
        self.assertEqual(s, 403)
        self.assertEqual(h.get("Connection"), "close")

        s, h, _ = self._req(
            "POST",
            "/api/validate",
            headers={"X-Lapis-Token": self.token, "Origin": "http://evil.example", "Host": f"127.0.0.1:{self.port}"},
            body={},
        )
        self.assertEqual(s, 403)
        self.assertEqual(h.get("Connection"), "close")

        s, h, _ = self._req(
            "POST",
            "/api/set",
            headers={"X-Lapis-Token": self.token, "Content-Type": "application/json"},
            body=b"{" + b" " * 70000 + b"}",
        )
        self.assertEqual(s, 413)
        self.assertEqual(h.get("Connection"), "close")

    def test_incomplete_or_invalid_http_body_does_not_dispatch_command(self):
        auth = {"X-Lapis-Token": self.token, "Content-Type": "application/json"}
        count = len(self.daemon.seen_cmds)
        for declared in ("+2", "0_2"):
            with self.subTest(declared=declared):
                status, _, _ = self._req("POST", "/api/validate", {**auth, "Content-Length": declared}, b"{}")
                self.assertEqual(status, 400)
        request = (
            f"POST /api/validate HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
            f"X-Lapis-Token: {self.token}\r\nContent-Type: application/json\r\n"
            "Content-Length: 3\r\n\r\n{}"
        ).encode("ascii")
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as conn:
            conn.sendall(request)
            conn.shutdown(socket.SHUT_WR)
            response = http.client.HTTPResponse(conn)
            response.begin()
            self.assertEqual(response.status, 400)
            self.assertEqual(json.loads(response.read())["error"], "Incomplete request body")
            response.close()
        nested = b'{"value":' + b"[" * 1200 + b"0" + b"]" * 1200 + b"}"
        status, _, _ = self._req("POST", "/api/validate", auth, nested)
        self.assertEqual(status, 400)
        self.assertEqual(len(self.daemon.seen_cmds), count)

    def test_snapshot_config_and_set_commands(self):
        auth = {"X-Lapis-Token": self.token}
        before = len(self.daemon.seen_cmds)
        s, _, b = self._req("GET", "/api/snapshot", headers=auth)
        self.assertEqual(s, 200)
        snap = json.loads(b)
        self.assertTrue(snap["ok"])
        self.assertTrue(snap["status"]["running"])
        self.assertEqual(snap["status"]["revision"], "15")
        self.assertIs(snap["status"]["pending_confirm"], False)
        self.assertEqual(len(snap["modes"]), 2)
        self.assertEqual(snap["blocked_count"], 1)
        self.assertIn("GET blocked-count", self.daemon.seen_cmds[before:])
        self.assertNotIn("GET blocked", self.daemon.seen_cmds[before:])
        self.assertEqual(snap["traffic"]["rx"], "512")
        self.assertEqual(snap["traffic"]["drop"], "100")
        self.assertEqual(snap["storage"]["state"], "ok")

        s, _, b = self._req("GET", "/api/config", headers=auth)
        cfg = json.loads(b)
        self.assertEqual(s, 200)
        self.assertEqual(len(cfg["classes"]), 5)
        self.assertEqual(
            cfg["flags_parsed"],
            {"enforce": False, "challenge": True, "udp_default_drop": True, "unsupported_drop": True,
             "passive": False, "strict_sockets": False, "host_dnat": False, "ipv6_guard_l4": False,
             "ipv6_multicast": False},
        )

        self.assertEqual(len(daemon_client._parse_flags_bitmask(0x7f9)), 9)
        self.assertTrue(all(daemon_client._parse_flags_bitmask(0x7f9).values()))

        seen = len(self.daemon.seen_cmds)
        status, _, _ = self._req("POST", "/api/set", headers=auth, body={"cmd": "SET mode observe"})
        self.assertEqual(status, 400)
        self.assertEqual(len(self.daemon.seen_cmds), seen)
        with mock.patch.dict(MOCK_RESPONSES, {"STAGE 899 SET mode observe\n": "ERR draft changed\n"}):
            _, _, raw = self._req("POST", "/api/set", headers=auth,
                                 body={"cmd": "SET mode observe", "generation": "899"})
            self.assertEqual(json.loads(raw)["error"], "draft changed")

        # Newline injection & non-SET rejected
        s, _, _ = self._req("POST", "/api/set", headers=auth, body={"cmd": "SET mode observe\nBLOCK 1.2.3.4 tcp 60", "generation": "900"})
        self.assertEqual(s, 400)
        s, _, _ = self._req("POST", "/api/set", headers=auth, body={"cmd": "BLOCK 1.2.3.4 tcp 60", "generation": "900"})
        self.assertEqual(s, 400)

        # Valid SET commands accepted
        for cmd in (
            "SET l3-scale normal 1000",
            "SET gcra l1u tcp 500 1000",
            "SET rule tcp atk-ratio 4000",
        ):
            s, _, b = self._req("POST", "/api/set", headers=auth, body={"cmd": cmd, "generation": "900"})
            self.assertEqual(s, 200)
            self.assertTrue(json.loads(b)["ok"])

    def test_commit_preparation_status_and_scoped_cancellation(self):
        auth = {"X-Lapis-Token": self.token}
        for pending in ("0", "1"):
            response = MOCK_RESPONSES["GET running\n"].rstrip() + (
                f" commit_preparing={pending} commit_preparation=writing commit_generation=901\n"
            )
            with mock.patch.dict(MOCK_RESPONSES, {"GET running\n": response}):
                status, _, body = self._req("GET", "/api/status", headers=auth)
                self.assertEqual(status, 200)
                self.assertIs(json.loads(body)["commit_preparing"], pending == "1")
        self.assertEqual(self._req("POST", "/api/cancel-commit", body={"generation": "901"})[0], 401)
        self.assertEqual(self._req("POST", "/api/cancel-commit", headers=auth,
                                   body={"generation": "901\nDETACH"})[0], 400)
        with mock.patch.dict(MOCK_RESPONSES, {"CANCEL-COMMIT IF 901\n": "OK commit cancellation requested\n"}):
            status, _, body = self._req("POST", "/api/cancel-commit", headers=auth, body={"generation": "901"})
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)["data"], "commit cancellation requested")
            self.assertIn("CANCEL-COMMIT IF 901", self.daemon.seen_cmds)

    def test_commit_is_rejected_before_ipc_during_stop_or_restart(self):
        from ui.lapis_ui.operations import OperationsStore

        auth = {"X-Lapis-Token": self.token}
        body = {"seconds": 60, "generation": "900"}
        journal = OperationsStore(pathlib.Path(self._tmp.name) / "test-commit-lifecycle.sqlite3")
        with mock.patch.object(self.handler_cls, "OPERATIONS", journal):
            for index, action in enumerate(("stop", "restart")):
                operation = f"{index:032x}"
                seen = len(self.daemon.seen_cmds)
                with mock.patch.object(daemon_manager, "_ACTION", action):
                    status, _, payload = self._req("POST", "/api/commit", auth, body)
                    self.assertEqual((status, json.loads(payload)["code"]), (409, "engine_operation_pending"))
                    status, _, payload = self._req("POST", "/api/v2/operations", auth, {
                        "id": operation, "instance": "b" * 32, "action": "commit", "arguments": body,
                    })
                    self.assertEqual((status, json.loads(payload)["code"]), (409, "engine_operation_pending"))
                self.assertEqual(journal.operation(operation)["state"], "rejected")
                self.assertEqual(len(self.daemon.seen_cmds), seen)

    def test_lifecycle_journal_records_each_worker_result_after_later_actions(self):
        from ui.lapis_ui.operations import OperationsStore

        auth = {"X-Lapis-Token": self.token}
        journal = OperationsStore(pathlib.Path(self._tmp.name) / "test-lifecycle-results.sqlite3")
        callbacks = {}

        def submit(action):
            def schedule(*_args, on_complete):
                callbacks[action] = on_complete
                return {"ok": True}, 202
            return schedule

        with (mock.patch.object(self.handler_cls, "OPERATIONS", journal),
              mock.patch("lapis_ui.server.stop_daemon", side_effect=submit("stop")),
              mock.patch("lapis_ui.server.start_daemon", side_effect=submit("start")),
              mock.patch("lapis_ui.server.daemon_status") as global_status):
            operations = {"stop": "a" * 32, "start": "b" * 32}
            for action, op in operations.items():
                status, _, payload = self._req("POST", "/api/v2/operations", auth, {
                    "id": op, "instance": "c" * 32, "action": f"daemon/{action}", "arguments": {},
                })
                self.assertEqual(status, 202, payload)
            callbacks["start"]("failed")
            callbacks["stop"]("stopped")
            global_status.assert_not_called()
            self.assertEqual(journal.operation(operations["start"])["stage"], "engine:failed")
            self.assertEqual(journal.operation(operations["stop"])["stage"], "engine:stopped")

    def test_lifecycle_worker_schedule_failure_is_known_rejection(self):
        from ui.lapis_ui.operations import OperationsStore

        auth = {"X-Lapis-Token": self.token}
        journal = OperationsStore(pathlib.Path(self._tmp.name) / "test-lifecycle-rejection.sqlite3")
        failure = {"ok": False, "code": "engine_schedule_failed", "state": "failed", "error": "Could not schedule"}
        with (mock.patch.object(self.handler_cls, "OPERATIONS", journal),
              mock.patch("lapis_ui.server.start_daemon", return_value=(failure, 503))):
            status, _, payload = self._req("POST", "/api/v2/operations", auth, {
                "id": "a" * 32, "instance": "", "action": "daemon/start", "arguments": {},
            })
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(payload)["operation"]["state"], "rejected")

    def test_attach_with_unavailable_daemon_is_known_rejection(self):
        from ui.lapis_ui.operations import OperationsStore

        auth = {"X-Lapis-Token": self.token}
        journal = OperationsStore(pathlib.Path(self._tmp.name) / "test-attach-rejection.sqlite3")
        with mock.patch.multiple(self.handler_cls, OPERATIONS=journal, SOCK_PATH=self.missing_sock):
            status, _, payload = self._req("POST", "/api/v2/operations", auth, {
                "id": "a" * 32, "instance": "b" * 32, "action": "attach",
                "arguments": {"out": "ens18", "topology": "host"},
            })
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(payload)["operation"]["state"], "rejected")

    def test_storage_status_degrades_and_recovers_without_losing_counters(self):
        auth = {"X-Lapis-Token": self.token}
        self.assertEqual(self._req("GET", "/api/storage")[0], 401)
        status, _, payload = self._req("GET", "/api/storage", headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(payload)["event"]["available_bytes"], 8000)
        healthy = json.loads(MOCK_RESPONSES["GET storage json\n"][3:])
        failed = json.loads(json.dumps(healthy))
        failed["event"].update(state="error", write_errors=3, reopen_errors=1, dropped_records=5)
        for response, expected in (("ERR unknown command\n", "unknown"),
                                   ("OK " + json.dumps(failed), "error"),
                                   ("OK " + json.dumps(healthy), "ok")):
            with mock.patch.dict(MOCK_RESPONSES, {"GET storage json\n": response}):
                status, _, raw = self._req("GET", "/api/snapshot", headers=auth)
                snapshot = json.loads(raw)
                self.assertEqual(status, 200)
                self.assertTrue(snapshot["ok"])
                self.assertEqual(snapshot["storage"]["state"], expected)
                self.assertEqual(snapshot["traffic"]["rx"], "512")
                if expected == "error":
                    self.assertEqual(snapshot["storage"]["event"]["write_errors"], 3)
                    self.assertEqual(snapshot["storage"]["event"]["dropped_records"], 5)

    def test_storage_parser_rejects_invalid_metrics_and_strips_paths(self):
        from lapis_ui.daemon_client import _parse_storage_response
        valid = json.loads(MOCK_RESPONSES["GET storage json\n"][3:])
        valid["event"]["path"] = "/private/log"
        self.assertNotIn("path", _parse_storage_response("OK " + json.dumps(valid))["event"])
        for metric, value in (("write_errors", -1), ("available_bytes", True),
                              ("total_bytes", 2**64), ("write_errors", "2"),
                              ("available_bytes", 10001), ("dropped_records", -1), ("state", [])):
            invalid = json.loads(json.dumps(valid))
            invalid["event"][metric] = value
            with self.subTest(metric=metric, value=value):
                result = _parse_storage_response("OK " + json.dumps(invalid))
                self.assertFalse(result["ok"])
                self.assertEqual(result["state"], "unknown")
        invalid = json.loads(json.dumps(valid))
        invalid["event"]["state"] = "error"
        self.assertEqual(_parse_storage_response("OK " + json.dumps(invalid))["state"], "error")

    def test_storage_queue_metrics_are_bounded_and_preserved(self):
        valid = json.loads(MOCK_RESPONSES["GET storage json\n"][3:])
        valid["event"].update(queued_records=42, queue_capacity=256, worker_lag_ms=2500, sample_age_ms=3000)
        result = daemon_client._parse_storage_response("OK " + json.dumps(valid))
        self.assertTrue(result["ok"])
        self.assertEqual(result["event"]["queued_records"], 42)
        for metric, value in (("queued_records", 257), ("worker_lag_ms", -1), ("queue_capacity", True)):
            invalid = json.loads(json.dumps(valid))
            invalid["event"][metric] = value
            self.assertFalse(daemon_client._parse_storage_response("OK " + json.dumps(invalid))["ok"])

    def test_config_persistence_error_survives_free_capacity(self):
        valid = json.loads(MOCK_RESPONSES["GET storage json\n"][3:])
        valid["config"].update(persistence_errno=122, persistence_error="quota_exceeded")
        result = daemon_client._parse_storage_response("OK " + json.dumps(valid))
        self.assertTrue(result["ok"])
        self.assertEqual(result["state"], "error")
        self.assertEqual(result["config"]["persistence_errno"], 122)
        self.assertEqual(result["config"]["available_bytes"], 8000)
        auth = {"X-Lapis-Token": self.token}
        with mock.patch.dict(MOCK_RESPONSES, {"GET storage json\n": "OK " + json.dumps(valid)}):
            status, _, raw = self._req("GET", "/api/snapshot", headers=auth)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(raw)["storage"]["config"]["persistence_error"], "quota_exceeded")
        valid["config"].update(persistence_errno=0, persistence_error="none")
        self.assertEqual(daemon_client._parse_storage_response("OK " + json.dumps(valid))["state"], "ok")

    def test_config_persistence_error_rejects_malformed_diagnostics(self):
        for code, message in ((True, "permission_denied"), (-1, "write_failed"), (4096, "write_failed"),
                              (122, "none"), (0, "quota_exceeded"), (28, "/private/config"), (122, [])):
            valid = json.loads(MOCK_RESPONSES["GET storage json\n"][3:])
            valid["config"].update(persistence_errno=code, persistence_error=message)
            with self.subTest(code=code, message=message):
                self.assertFalse(daemon_client._parse_storage_response("OK " + json.dumps(valid))["ok"])

    def test_attach_mode_validation(self):
        auth = {"X-Lapis-Token": self.token}
        for mode in ("auto", "native", "generic"):
            status, _, payload = self._req(
                "POST", "/api/attach", headers=auth,
                body={"out": "ens18", "in": "ens20", "mode": mode},
            )
            self.assertEqual(status, 200)
            self.assertTrue(json.loads(payload)["ok"])
            suffix = "" if mode == "auto" else f" {mode}"
            self.assertIn(f"ATTACH ens18 ens20{suffix}", self.daemon.seen_cmds)
        status, _, _ = self._req(
            "POST", "/api/attach", headers=auth,
            body={"out": "ens18", "in": "ens20", "mode": "native\nDETACH"},
        )
        self.assertEqual(status, 400)
        # Inline topology requires inside interface
        self.assertEqual(self._req("POST", "/api/attach", headers=auth, body={"out": "ens18", "mode": "auto"})[0], 400)

    def test_topology_status_and_attach_requirements(self):
        auth = {"X-Lapis-Token": self.token}
        host = "OK running=yes attached=yes health=ready topology=host out=ens18 in=none\n"
        with mock.patch.dict(MOCK_RESPONSES, {"STATUS\n": host}):
            code, _, raw = self._req("GET", "/api/events", headers=auth)
            state = json.loads(raw)
            self.assertEqual((code, state["active_topology"], state["out_if"], state["in_if"]),
                             (200, "host", "ens18", ""))
            before = self.daemon.seen_cmds.count("ATTACH ens18 ens20")
            code, _, raw = self._req("POST", "/api/attach", headers=auth,
                                     body={"topology": "inline", "out": "ens18", "in": "ens20"})
            self.assertEqual(code, 409)
            self.assertIn("requires a daemon restart", json.loads(raw)["error"])
            self.assertEqual(self.daemon.seen_cmds.count("ATTACH ens18 ens20"), before)
        with mock.patch.dict(MOCK_RESPONSES, {"STATUS\n": "OK running=yes attached=no health=standby topology=host\n"}):
            _, _, raw = self._req("GET", "/api/events", headers=auth)
            state = json.loads(raw)
            self.assertEqual((state["active_topology"], state["topology"]), ("standby", "host"))
        with mock.patch.dict(MOCK_RESPONSES, {"STATUS\n": "OK running=yes attached=no health=degraded topology=host health_reason=Host_egress_detach_incomplete\n"}):
            _, _, raw = self._req("GET", "/api/events", headers=auth)
            state = json.loads(raw)
            self.assertEqual((state["active_topology"], state["health_reason"]), ("host", "Host_egress_detach_incomplete"))
        code, _, raw = self._req("POST", "/api/attach", headers=auth,
                                 body={"topology": "inline", "out": "ens18", "in": "ens18"})
        self.assertEqual(code, 400)
        self.assertIn("different Outside and Inside", json.loads(raw)["error"])

    def test_host_topology_attach_and_service_probe_snapshot(self):
        auth = {"X-Lapis-Token": self.token}
        host_status = MOCK_RESPONSES["STATUS\n"].replace("in=ens20 ", "in=none ").rstrip("\n") + " topology=host\n"
        with mock.patch.dict(MOCK_RESPONSES, {"STATUS\n": host_status}):
            s, _, payload = self._req("POST", "/api/attach", headers=auth, body={"out": "ens18", "mode": "native"})
            self.assertEqual(s, 200)
            self.assertTrue(json.loads(payload)["ok"])
            self.assertIn("ATTACH ens18 native", self.daemon.seen_cmds)
            self.assertEqual(
                self._req("POST", "/api/attach", headers=auth, body={"out": "ens18", "in": "ens20", "mode": "auto"})[0],
                400,
            )

        # Without a probe report, snapshot reports service_probe unavailable
        s, _, b = self._req("GET", "/api/snapshot", headers=auth)
        self.assertEqual(s, 200)
        self.assertFalse(json.loads(b)["service_probe"]["available"])

        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            json.dump({
                "protocols": {
                    "http": {"during": {"requested": 200, "outcomes": {"success": 200}, "p95_success_ms": 8.0, "p99_success_ms": 14.5}},
                    "dns": {"during": {"requested": 400, "outcomes": {"success": 398, "timeout": 2}, "p95_success_ms": 3.0, "p99_success_ms": 5.2}},
                }
            }, tf)
            probe_path = tf.name
        try:
            with mock.patch.object(self.handler_cls, "PROBE_REPORT", probe_path):
                s, _, b = self._req("GET", "/api/snapshot", headers=auth)
                self.assertEqual(s, 200)
                sp = json.loads(b)["service_probe"]
                self.assertTrue(sp["available"])
                self.assertEqual(sp["freshness"], "fresh")
                self.assertEqual(sp["worst_proto"], "dns")
                self.assertEqual(sp["min_sr_pct"], 99.5)
                self.assertEqual(sp["max_p99_ms"], 14.5)
                self.assertEqual((sp["total_success"], sp["total_requested"]), (598, 600))
        finally:
            os.unlink(probe_path)

    def test_destination_port_blocks_keep_scope(self):
        auth = {"X-Lapis-Token": self.token}
        scoped = {"ip": "203.0.113.10", "class": "tcp", "dst": "192.168.20.3", "dport": 443}
        for body in (
            {**scoped, "dport": 0}, {**scoped, "dport": 65536}, {**scoped, "dport": True},
            {**scoped, "class": "dns"}, {**scoped, "dst": "2001:db8::1"},
            {**scoped, "dst": None}, {**scoped, "ip": "0.0.0.0"},
            {"ip": "any", "class": "tcp", "ttl": 60},
        ):
            with self.subTest(body=body):
                self.assertEqual(self._req("POST", "/api/block", headers=auth, body=body)[0], 400)
        status, _, payload = self._req("POST", "/api/block", headers=auth, body={**scoped, "ttl": 300})
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(payload)["ok"])
        self.assertIn("BLOCK-PORT 203.0.113.10 tcp 192.168.20.3 443 300", self.daemon.seen_cmds)
        wildcard = {**scoped, "ip": "any", "class": "udp"}
        status, _, payload = self._req("POST", "/api/unblock", headers=auth, body=wildcard)
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(payload)["ok"])
        self.assertIn("UNBLOCK-PORT any udp 192.168.20.3 443", self.daemon.seen_cmds)
        with mock.patch.dict(MOCK_RESPONSES, {"GET blocked\n":
            "OK\nip=any class=udp dst=192.168.20.3 dport=443 ttl_rem_s=120\n"
            "ip=203.0.113.10 class=tcp ttl_rem_s=45 strikes=3\n"}):
            _, _, payload = self._req("GET", "/api/blocked", headers=auth)
        scoped_row, legacy_row = json.loads(payload)["blocked"]
        self.assertEqual((scoped_row["ip"], scoped_row["dport"]), ("any", "443"))
        self.assertNotIn("dport", legacy_row)

    def test_ingress_rules_make_the_match_explicit(self):
        auth = {"X-Lapis-Token": self.token}
        rule = {"ip": "any", "protocol": "tcp-udp", "dst": "192.168.30.9", "dport": 53, "ttl": 300}
        for changes in ({"dst": "2001:db8::1"}, {"dst": "224.0.0.5"}, {"protocol": "dns"},
                        {"protocol": "icmp-echo"}, {"dport": True}, {"class": "all"}):
            self.assertEqual(self._req("POST", "/api/block", headers=auth, body={**rule, **changes})[0], 400)
        for path, body, command in (
            ("block", rule, "BLOCK-IPV4 any tcp-udp 192.168.30.9 53 300"),
            ("block", {**rule, "dport": None, "protocol": "icmp-echo"},
             "BLOCK-IPV4 any icmp-echo 192.168.30.9 any 300"),
            ("unblock", {**rule, "dport": None}, "UNBLOCK-IPV4 any tcp-udp 192.168.30.9 any"),
        ):
            status, _, raw = self._req("POST", f"/api/{path}", headers=auth, body=body)
            self.assertEqual(status, 200)
            self.assertTrue(json.loads(raw)["ok"])
            self.assertIn(command, self.daemon.seen_cmds)

    def test_block_subnet_preview_normalizes_before_mutating(self):
        auth = {"X-Lapis-Token": self.token}
        rule = {"ip": "203.0.113.10/255.255.255.0", "dst": "192.168.30.9/24",
                "protocol": "tcp-udp", "dport": 53, "ttl": 300}
        count = len(self.daemon.seen_cmds)
        status, _, raw = self._req("POST", "/api/block-preview", headers=auth, body=rule)
        self.assertEqual(status, 200)
        preview = json.loads(raw)
        self.assertTrue(preview["uses_prefix"])
        canonical = {**rule, "ip": "203.0.113.0/24", "dst": "192.168.30.0/24"}
        self.assertEqual(preview["rule"], canonical)
        self.assertEqual(len(self.daemon.seen_cmds), count)
        for path, command in (
            ("block", "BLOCK-IPV4 203.0.113.0/24 tcp-udp 192.168.30.0/24 53 300"),
            ("unblock", "UNBLOCK-IPV4 203.0.113.0/24 tcp-udp 192.168.30.0/24 53"),
        ):
            status, _, raw = self._req("POST", f"/api/{path}", headers=auth, body=rule)
            self.assertEqual(status, 200)
            self.assertTrue(json.loads(raw)["ok"])
            self.assertIn(command, self.daemon.seen_cmds)
        for dst in ("192.168.30.1/33", "192.168.30.0/0.0.0.255", "192.168.30.0/255.0.255.0",
                    "0.0.0.0/0", "126.0.0.0/7", "2001:db8::/64"):
            status, _, _ = self._req("POST", "/api/block-preview", headers=auth, body={**rule, "dst": dst})
            self.assertEqual(status, 400, dst)

    def test_multi_port_intervals_normalize_before_applying(self):
        auth = {"X-Lapis-Token": self.token}
        rule = {"ip": "any", "dst": "192.168.20.3", "protocol": "tcp-udp",
                "ports": "8443, 8000-8100, 443, 8099-8200", "ttl": 300}
        count = len(self.daemon.seen_cmds)
        status, _, raw = self._req("POST", "/api/block-preview", headers=auth, body=rule)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["rule"]["ports"], "443,8000-8200,8443")
        self.assertEqual(len(self.daemon.seen_cmds), count)
        for path in ("block", "unblock"):
            status, _, raw = self._req("POST", f"/api/{path}", headers=auth, body=rule)
            self.assertEqual(status, 200)
            self.assertTrue(json.loads(raw)["ok"])
        self.assertIn("BLOCK-MULTI any tcp-udp 192.168.20.3 443,8000-8200,8443 300", self.daemon.seen_cmds)
        self.assertIn("UNBLOCK-MULTI any tcp-udp 192.168.20.3 443,8000-8200,8443", self.daemon.seen_cmds)
        for bad in ("0", "65536", "443,", "9000-8000", "1,2,3,4,5,6,7,8,9"):
            status, _, _ = self._req("POST", "/api/block-preview", headers=auth, body={**rule, "ports": bad})
            self.assertEqual(status, 400, bad)

    def test_config_advertises_production_model_limit(self):
        reply = MOCK_RESPONSES["GET config\n"].replace("abi=8", "abi=10 build_profile=production model_max=3")
        reply = reply.replace("class=2 model=6", "class=2 model=3")
        with mock.patch.dict(MOCK_RESPONSES, {"GET config\n": reply}):
            status, _, raw = self._req("GET", "/api/config", headers={"X-Lapis-Token": self.token})
        self.assertEqual(status, 200)
        cfg = json.loads(raw)
        self.assertEqual((cfg["build_profile"], cfg["model_max"]), ("production", "3"))

    def test_validate_is_bound_to_the_requested_candidate(self):
        auth = {"X-Lapis-Token": self.token}
        for response, expected_status, expected_key, expected_value in (
            ("OK valid generation=900\n", 200, "generation", "900"),
            ("ERR candidate_changed\n", 409, "code", "candidate_changed"),
            ("ERR unknown command\n", 503, "code", "guarded_validation_unavailable"),
            ("OK valid generation=901\n", 503, "code", "guarded_validation_unavailable"),
            ("ERR rate budget exceeds capacity\n", 422, "data", "rate budget exceeds capacity"),
        ):
            with self.subTest(response=response), mock.patch.dict(MOCK_RESPONSES, {"VALIDATE IF 900\n": response}):
                status, _, raw = self._req("POST", "/api/validate", headers=auth, body={"generation": "900"})
                self.assertEqual(status, expected_status)
                self.assertEqual(json.loads(raw)[expected_key], expected_value)
                self.assertIn("VALIDATE IF 900", self.daemon.seen_cmds)
        self.assertEqual(self._req("POST", "/api/validate", headers=auth, body={"generation": "x"})[0], 400)
        self.assertEqual(self._req("POST", "/api/validate", headers=auth, body={})[0], 200)

    def test_review_rejects_a_changed_effective_bundle(self):
        auth = {"X-Lapis-Token": self.token}
        send = daemon_client.LapisSocket.send
        reads = 0

        def moving_bundle(client, command, **kwargs):
            nonlocal reads
            reply = send(client, command, **kwargs)
            if command == "GET running":
                reads += 1
                if reads > 1:
                    return reply.replace("running_gen=99", "running_gen=100")
            return reply

        with mock.patch.object(daemon_client.LapisSocket, "send", moving_bundle):
            status, _, raw = self._req("GET", "/api/review", headers=auth)
        self.assertEqual(status, 409)
        self.assertEqual(json.loads(raw)["code"], "review_changed")

    def test_review_and_guarded_stage_commit(self):
        auth = {"X-Lapis-Token": self.token}
        s, _, raw = self._req("GET", "/api/review", headers=auth)
        self.assertEqual(s, 200)
        review_json = json.loads(raw)
        self.assertEqual(review_json["candidate"]["generation"], "900")
        self.assertEqual(len(review_json["revisions"]), 3)
        self.assertEqual(review_json["revisions"][0]["revision"], "15")
        self.assertEqual(review_json["revisions"][0]["tree_id"], "13a")
        self.assertEqual(review_json["revisions"][0]["parent_rev"], "13")
        self.assertEqual(review_json["revisions"][0]["label"], "Tighten UDP")
        self.assertEqual(review_json["current_tree_id"], "13a")
        self.assertEqual(review_json["candidate_base_revision"], "15")
        self.assertEqual(review_json["revision_retention_limit"], 64)
        self.assertFalse(review_json["revisions"][0]["deletable"])
        self.assertTrue(review_json["revisions"][1]["deletable"])
        s, _, raw = self._req("GET", "/api/revision?rev=13", headers=auth)
        self.assertEqual(s, 200)
        rev_detail = json.loads(raw)
        self.assertEqual(rev_detail["revision"], "13")
        self.assertEqual(rev_detail["meta"]["tree_id"], "13")
        self.assertEqual(rev_detail["config"]["window_ms"], "1000")
        self.assertEqual(len(rev_detail["services"]), 1)
        self.assertEqual(self._req("GET", "/api/revision?rev=abc", headers=auth)[0], 400)
        self.assertEqual(self._req("GET", "/api/revision?rev=999", headers=auth)[0], 404)
        for bad in ("SET mode observe|SET mode enforce", "SET mode observe\nCONFIRM", "COMMIT"):
            self.assertEqual(self._req("POST", "/api/stage", headers=auth,
                                       body={"generation": "900", "commands": [bad]})[0], 400)
        s, _, raw = self._req("POST", "/api/stage", headers=auth,
                              body={"generation": "900", "commands": ["SET mode enforce", "SET floor tcp 750"]})
        self.assertEqual(s, 200)
        self.assertTrue(json.loads(raw)["ok"])
        self.assertIn("STAGE 900 SET mode enforce|SET floor tcp 750", self.daemon.seen_cmds)
        s, _, raw = self._req("POST", "/api/stage", headers=auth,
                              body={"generation": "900", "commands": ["SET restore 13"]})
        self.assertEqual(s, 200)
        self.assertIn("STAGE 900 SET restore 13", self.daemon.seen_cmds)
        self.assertEqual(self._req("POST", "/api/commit", headers=auth, body={"seconds": 60})[0], 400)
        self.assertEqual(self._req("POST", "/api/commit", headers=auth,
                                   body={"seconds": 60, "generation": "900", "label": "bad|note"})[0], 400)
        self.assertEqual(self._req("POST", "/api/commit", headers=auth,
                                   body={"seconds": 60, "generation": "900", "label": "Branch A"})[0], 200)
        self.assertIn("COMMIT 60 IF 900 LABEL Branch A", self.daemon.seen_cmds)
        for verb in ("confirm", "rollback", "discard"):
            self.assertEqual(self._req("POST", f"/api/{verb}", headers=auth, body={})[0], 400)
            self.assertEqual(self._req("POST", f"/api/{verb}", headers=auth, body={"generation": "900"})[0], 200)
            self.assertIn(f"{verb.upper()} IF 900", self.daemon.seen_cmds)

    def test_delete_revision_requires_auth_and_guard(self):
        path = "/api/revision-delete"
        auth = {"X-Lapis-Token": self.token}
        body = {"revision": "14", "generation": "900"}
        self.assertEqual(self._req("POST", path, body=body)[0], 401)
        for invalid in ("0", "18446744073709551616", "14\n"):
            self.assertEqual(self._req("POST", path, headers=auth,
                                       body={**body, "revision": invalid})[0], 400)
        self.assertEqual(self._req("POST", path, headers=auth, body={"revision": "14"})[0], 400)
        self.assertEqual(self._req("POST", path, headers={**auth, "Origin": "http://elsewhere.invalid"},
                                   body=body)[0], 403)
        cmd = "DELETE-REVISION 14 IF 900"
        with mock.patch.dict(MOCK_RESPONSES, {cmd + "\n": "ERR protected\n"}):
            status, _, raw = self._req("POST", path, headers=auth, body=body)
            self.assertEqual(status, 409)
            self.assertEqual(json.loads(raw)["error"], "protected")
        status, _, raw = self._req("POST", path, headers=auth, body=body)
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)["ok"])
        self.assertEqual(self.daemon.seen_cmds.count(cmd), 2)

    def test_password_login_and_throttling(self):
        old_admin = self.handler_cls.ADMIN
        salt = "12" * 16
        password = "A long test password"
        self.handler_cls.ADMIN = {"username": "admin", "salt": salt,
                                  "hash": lapis_webui.password_hash(password, salt)}
        try:
            self.assertEqual(self._req("POST", "/api/login", body={"username":"admin", "password":"admin"})[0], 401)
            self.assertEqual(self._req("POST", "/api/login", body={"username":"admin", "password":"wrong"})[0], 401)
            s, headers, _ = self._req("POST", "/api/login", body={"username":"admin", "password":password})
            self.assertEqual(s, 200)
            cookie = headers["Set-Cookie"].split(";")[0]
            self.assertEqual(self._req("GET", "/api/config", headers={"Cookie":cookie})[0], 200)
            self.assertNotIn(password, headers["Set-Cookie"])
            self.handler_cls.login_attempts[("ip", "127.0.0.1")] = [lapis_webui.time.monotonic()] * 10
            self.assertEqual(self._req("POST", "/api/login", body={"username":"admin", "password":password})[0], 429)
        finally:
            self.handler_cls.ADMIN = old_admin

    def test_login_throttle_runs_before_worker_with_proxy_headers(self):
        body = {"token": self.token}
        forged = {"Tailscale-User-Login": "admin@example.com", "X-Forwarded-For": "203.0.113.12"}
        peer = ("ip", "127.0.0.1")
        worker = mock.Mock(wraps=threading.BoundedSemaphore(0))
        with mock.patch.object(self.handler_cls, "login_worker", worker), \
                mock.patch.object(self.handler_cls, "TRUST_TAILSCALE_SERVE", False):
            self.handler_cls.login_attempts[peer] = [lapis_webui.time.monotonic()] * 10
            self.assertEqual(self._req("POST", "/api/login", headers=forged, body=body)[0], 429)
            worker.acquire.assert_not_called()
            self.handler_cls.login_attempts.clear()
            status, headers, _ = self._req("POST", "/api/login", body=body)
            self.assertEqual((status, headers["Retry-After"]), (503, "1"))
            worker.acquire.assert_called_once_with(blocking=False)
            self.assertIn(peer, self.handler_cls.login_attempts)

    def test_trusted_serve_logins_use_separate_throttle_and_inflight_keys(self):
        body = {"token": self.token}
        alice = {"Tailscale-User-Login": "Alice@Example.COM"}
        bob = {"Tailscale-User-Login": "bob@example.com"}
        key = ("127.0.0.1", "alice@example.com")
        with mock.patch.object(self.handler_cls, "TRUST_TAILSCALE_SERVE", True), \
                mock.patch.object(self.handler_cls, "login_inflight", {key}):
            self.assertEqual(self._req("POST", "/api/login", headers=alice, body=body)[0], 503)
            self.assertEqual(self._req("POST", "/api/login", headers=bob, body=body)[0], 200)
            self.handler_cls.login_attempts[key] = [lapis_webui.time.monotonic()] * 10
            self.assertEqual(self._req("POST", "/api/login", headers=alice, body=body)[0], 429)
            self.assertEqual(self._req("POST", "/api/login", headers=bob, body=body)[0], 200)

    def test_detach_root_error_points_to_cli(self):
        with mock.patch.dict(MOCK_RESPONSES, {"DETACH\n": "ERR root privileges required\n"}):
            status, _, data = self._req("POST", "/api/detach", headers={"X-Lapis-Token": self.token}, body={})
        self.assertEqual(status, 403)
        self.assertIn("lapisctl DETACH", json.loads(data)["error"])

    def test_login_uses_one_scrypt_for_known_and_unknown_user(self):
        credentials = {"username": "operator", "salt": "ab" * 16, "hash": "ab" * 64,
                       "users": [{"username": "observer", "salt": "cd" * 16, "hash": "cd" * 64}]}
        path = pathlib.Path(self._tmp.name) / "accounts.json"
        path.write_text(json.dumps(credentials))
        with mock.patch.object(self.handler_cls, "ADMIN", credentials), \
                mock.patch.object(self.handler_cls, "AUTH_FILE", path, create=True), \
                mock.patch.object(web_server, "password_hash", return_value="ef" * 64) as scrypt:
            replies = []
            for username, salt in (("observer", "cd" * 16), ("unknown", web_server.DUMMY_SALT)):
                scrypt.reset_mock()
                status, _, raw = self._req("POST", "/api/login", body={"username": username, "password": "wrong"})
                self.assertEqual(status, 401)
                replies.append(json.loads(raw))
                scrypt.assert_called_once_with("wrong", salt)
            self.assertEqual(replies[0], replies[1])

    def test_session_quota_never_evicts_operator(self):
        observer_token = "cd" * 16
        with mock.patch.object(self.handler_cls, "sessions", {}), \
                mock.patch.object(self.handler_cls, "OBSERVER_TOKEN", observer_token), \
                mock.patch.object(web_server, "SESSION_ROLE_CAP", 2):
            status, headers, _ = self._req("POST", "/api/login", body={"token": self.token})
            self.assertEqual(status, 200)
            cookie = headers["Set-Cookie"].split(";")[0]
            for expected in (200, 200, 429):
                status, _, _ = self._req("POST", "/api/login", body={"token": observer_token})
                self.assertEqual(status, expected)
            self.assertEqual(self._req("GET", "/api/config", headers={"Cookie": cookie})[0], 200)

    def test_confirmation_probe_is_explicit_and_authenticated(self):
        auth = {"X-Lapis-Token": self.token}
        token = "c" * 32
        replies = {"GET confirm-probe\n": f"OK tx_id=99 address=192.0.2.10 port=9876 token={token} verified=0\n"}
        with mock.patch.dict(MOCK_RESPONSES, replies):
            self.assertEqual(self._req("GET", "/api/confirm-probe")[0], 401)
            status, headers, body = self._req("GET", "/api/confirm-probe", headers=auth)
            self.assertEqual((status, headers["Cache-Control"]), (200, "no-store"))
            self.assertEqual(json.loads(body)["probe"], {
                "tx_id": "99", "address": "192.0.2.10", "port": "9876", "token": token, "verified": "0"})
            status = json.loads(self._req("GET", "/api/status", headers=auth)[2])
            self.assertEqual((status["confirm_probe"], status["running_gen"]), ("ready", "99"))
            self.assertNotIn(token, str(status))

    def test_secure_cookie_and_origin(self):
        prev = self.handler_cls.SECURE_COOKIE
        self.handler_cls.SECURE_COOKIE = True
        try:
            host = f"127.0.0.1:{self.port}"
            body = {"token": self.token}
            self.assertEqual(self._req("POST", "/api/login", headers={"Origin": f"http://{host}"}, body=body)[0], 403)
            s, headers, _ = self._req("POST", "/api/login", headers={"Origin": f"https://{host}"}, body=body)
            self.assertEqual(s, 200)
            self.assertIn("; Secure", headers["Set-Cookie"])
        finally:
            self.handler_cls.SECURE_COOKIE = prev

    def test_offline_daemon_never_crashes(self):
        prev = self.handler_cls.SOCK_PATH
        self.handler_cls.SOCK_PATH = self.missing_sock
        try:
            auth = {"X-Lapis-Token": self.token}
            s, _, b = self._req("GET", "/api/snapshot", headers=auth)
            self.assertEqual(s, 200)
            snap = json.loads(b)
            self.assertTrue(snap["ok"])
            self.assertFalse(snap["status"]["running"])
            self.assertIsNone(snap["traffic"])
            self.assertIn("socket not found", snap["status"]["daemon_error"])

            self.assertEqual(self._req("GET", "/api/ready", headers=auth)[0], 503)
            for ep in ("/api/config", "/api/interfaces", "/api/blocked", "/api/services", "/api/mode"):
                s, _, b = self._req("GET", ep, headers=auth)
                self.assertEqual(s, 200)
                self.assertFalse(json.loads(b)["ok"])
        finally:
            self.handler_cls.SOCK_PATH = prev

    def test_dist_assets_require_auth_and_support_cache_validation(self):
        auth = {"X-Lapis-Token": self.token}
        status, headers, page = self._req("GET", "/", headers=auth)
        self.assertEqual(status, 200)
        csp = headers["Content-Security-Policy"]
        self.assertNotIn("'unsafe-inline'", csp)
        nonce = re.search(r"script-src 'nonce-([^']+)'", csp)
        self.assertIsNotNone(nonce)

        expected = {
            "/static/dist/assets/app.css": "text/css; charset=utf-8",
            "/static/dist/assets/app.js": "text/javascript; charset=utf-8",
            "/static/dist/assets/licenses.md": "text/plain; charset=utf-8",
        }
        self.assertIn(b'href="/static/dist/assets/app.css?', page)
        self.assertIn(
            f'<script type="module" nonce="{nonce.group(1)}" src="/static/dist/assets/app.js?'.encode(),
            page,
        )
        self.assertNotIn(b"/static/js/", page)
        self.assertEqual(self._req("GET", "/static/dist/assets/missing.js", headers=auth)[0], 404)
        self.assertEqual(self._req("GET", "/static/js/app.js", headers=auth)[0], 404)
        for url_path, content_type in expected.items():
            with self.subTest(asset=url_path):
                self.assertEqual(self._req("GET", url_path)[0], 401)
                status, headers, body = self._req("GET", url_path, headers=auth)
                self.assertEqual(status, 200)
                self.assertGreater(len(body), 0)
                self.assertEqual(headers["Content-Type"], content_type)
                self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
                etag = headers.get("ETag")
                self.assertTrue(etag)
                conditional = {"If-None-Match": etag}
                self.assertEqual(self._req("GET", url_path, headers=conditional)[0], 401)
                cached, _, cached_body = self._req("GET", url_path, headers={**auth, **conditional})
                self.assertEqual(cached, 304)
                self.assertEqual(cached_body, b"")

    def test_retired_webui_routes_are_not_served(self):
        auth = {"X-Lapis-Token": self.token}
        for path in ("/monitor", "/workbench", "/api/monitor/v1/snapshot", "/api/workbench/v1/snapshot"):
            self.assertEqual(self._req("GET", path, headers=auth)[0], 404, path)

    def test_native_history_endpoint(self):
        auth = {"X-Lapis-Token": self.token}
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as tf:
            tf.write(json.dumps({"t": 100.0, "ev": "verdict", "epoch": 1, "d_pass": 80, "d_drop": 20, "d_tx": 5, "d_redirect": 2}) + "\n")
            tf.write(json.dumps({"t": 100.8, "ev": "verdict", "epoch": 3, "d_pass": 8, "d_drop": 2}) + "\n")
            tf.write(json.dumps({"t": 101.0, "ev": "window", "cls": 2, "mode": 2, "epoch": 1, "off_pkts": 100, "would_drop": 20, "cb_ns": 15000}) + "\n")
            tf.write(json.dumps({"t": 102.0, "ev": "window", "cls": 3, "mode": 2, "valid": 0}) + "\n")
            tf.write('null\n{"t": 3000, "ev": "stop"}\n')
            log_path = tf.name
        try:
            with mock.patch.object(self.handler_cls, "TELEMETRY_LOG", log_path):
                s, _, b = self._req("GET", "/api/history?range=15m", headers=auth)
                self.assertEqual(s, 200)
                d = json.loads(b)
                self.assertTrue(d["ok"])
                self.assertTrue(d["available"])
                self.assertEqual(d["summary"]["total_pass"], 88)
                self.assertEqual(d["summary"]["total_drop"], 22)
                self.assertEqual(d["summary"]["total_rx"], 117)
                self.assertEqual(d["summary"]["peak_packets_per_sample"], 107)
                self.assertEqual(d["summary"]["attack_windows"], 1)
                self.assertEqual(d["series"][0]["t_rel"], -1.0)
                self.assertTrue(d["series"][1]["break_before"])
                self.assertEqual(len(d["vectors"]), 1)
                self.assertEqual(len(d["incidents"]), 1)
        finally:
            os.unlink(log_path)

    def test_rbac_observer_vs_operator_and_actor_propagation(self):
        old_admin = self.handler_cls.ADMIN
        old_obs_tok = self.handler_cls.OBSERVER_TOKEN
        old_ts_roles = self.handler_cls.TAILSCALE_ROLES
        salt = "34" * 16
        op_pass = "OperatorPassword123!"
        obs_pass = "ObserverPassword123!"
        self.handler_cls.ADMIN = {
            "username": "op_user",
            "salt": salt,
            "hash": lapis_webui.password_hash(op_pass, salt),
            "role": "operator",
            "users": [
                {
                    "username": "obs_user",
                    "salt": salt,
                    "hash": lapis_webui.password_hash(obs_pass, salt),
                    "role": "observer",
                }
            ],
            "observers": ["readonly@example.com"],
        }
        try:
            # Observer login succeeds and allows GET endpoints, but blocks all mutating POST endpoints with 403
            s, hdrs, body = self._req("POST", "/api/login", body={"username": "obs_user", "password": obs_pass})
            self.assertEqual(s, 200)
            login_data = json.loads(body)
            self.assertEqual((login_data["role"], login_data["user"]), ("observer", "obs_user"))
            obs_cookie = hdrs["Set-Cookie"].split(";")[0]
            obs_headers = {"Cookie": obs_cookie, "X-Requested-With": "lapis-webui"}

            s, _, snap_raw = self._req("GET", "/api/snapshot", headers=obs_headers)
            self.assertEqual(s, 200)
            snap = json.loads(snap_raw)
            self.assertEqual((snap["auth_role"], snap["auth_user"]), ("observer", "obs_user"))

            seen = len(self.daemon.seen_cmds)
            s, _, _ = self._req("GET", "/api/confirm-probe", headers=obs_headers)
            self.assertEqual(s, 403)
            self.assertEqual(len(self.daemon.seen_cmds), seen)

            for post_path, post_body in (
                ("/api/set", {"cmd": "SET mode observe"}),
                ("/api/stage", {"generation": "900", "commands": ["SET mode enforce"]}),
                ("/api/commit", {"seconds": 30, "generation": "900"}),
                ("/api/block", {"ip": "203.0.113.55", "class": "tcp", "ttl": 60}),
                ("/api/detach", {}),
                ("/api/daemon/start", {"topology": "standby"}),
                ("/api/daemon/stop", {}),
                ("/api/daemon/restart", {"topology": "standby"}),
                ("/api/mode", {"mode": "enforce"}),
            ):
                s, _, err_raw = self._req("POST", post_path, headers=obs_headers, body=post_body)
                self.assertEqual(s, 403, post_path)
                self.assertEqual(json.loads(err_raw)["role"], "observer")

            # Operator login succeeds and propagates @actor=<user> on mutating daemon commands
            s, hdrs, body = self._req("POST", "/api/login", body={"username": "op_user", "password": op_pass})
            self.assertEqual(s, 200)
            op_cookie = hdrs["Set-Cookie"].split(";")[0]
            op_headers = {"Cookie": op_cookie, "X-Requested-With": "lapis-webui"}
            with mock.patch.dict(MOCK_RESPONSES, {"@actor=op_user STAGE 900 SET mode observe\n": "OK generation=901\n"}):
                s, _, res_raw = self._req("POST", "/api/set", headers=op_headers, body={"cmd": "SET mode observe", "generation": "900"})
                self.assertEqual(s, 200)
                self.assertTrue(json.loads(res_raw)["ok"])
                self.assertIn("@actor=op_user STAGE 900 SET mode observe", self.daemon.seen_cmds)

            # Tailscale-User-Login RBAC separation when TRUST_TAILSCALE_SERVE is active
            with mock.patch.object(self.handler_cls, "TRUST_TAILSCALE_SERVE", True):
                ts_obs = {"X-Lapis-Token": self.token, "Tailscale-User-Login": "readonly@example.com"}
                self.assertEqual(self._req("GET", "/api/status", headers=ts_obs)[0], 200)
                self.assertEqual(self._req("POST", "/api/detach", headers=ts_obs, body={})[0], 403)

                ts_op = {"X-Lapis-Token": self.token, "Tailscale-User-Login": "netadmin@example.com"}
                with mock.patch.dict(MOCK_RESPONSES, {"@actor=netadmin@example.com VALIDATE\n": "OK valid\n"}):
                    s, _, v_raw = self._req("POST", "/api/validate", headers=ts_op, body={})
                    self.assertEqual(s, 200)
                    self.assertTrue(json.loads(v_raw)["ok"])
                    self.assertIn("@actor=netadmin@example.com VALIDATE", self.daemon.seen_cmds)
        finally:
            self.handler_cls.ADMIN = old_admin
            self.handler_cls.OBSERVER_TOKEN = old_obs_tok
            self.handler_cls.TAILSCALE_ROLES = old_ts_roles

    def test_daemon_lifecycle_endpoints(self):
        auth = {"X-Lapis-Token": self.token}
        s, _, raw = self._req("GET", "/api/daemon", headers=auth)
        self.assertEqual(s, 200)
        info = json.loads(raw)
        self.assertTrue(info["ok"])
        self.assertEqual(info["socket_path"], self.sock_path)
        self.assertIn("last_spec", info)

        # Validation rejects invalid topology / missing interface when running as root
        with mock.patch("lapis_ui.daemon_manager.os.geteuid", return_value=0):
            s_bad, _, raw_bad = self._req("POST", "/api/daemon/start", headers=auth, body={"topology": "bogus"})
            self.assertEqual(s_bad, 400)
            self.assertFalse(json.loads(raw_bad)["ok"])

            s_if, _, _ = self._req("POST", "/api/daemon/start", headers=auth, body={"topology": "host", "out_if": ""})
            self.assertEqual(s_if, 400)

        # Mocked start / restart / stop return 200 and forward spec
        with mock.patch("lapis_ui.server.start_daemon", return_value=({"ok": True, "pid": 4242}, 200)) as m_start, \
             mock.patch("lapis_ui.server.restart_daemon", return_value=({"ok": True, "pid": 4343}, 200)) as m_restart, \
             mock.patch("lapis_ui.server.stop_daemon", return_value=({"ok": True, "stopped_pids": [4343]}, 200)) as m_stop:
            s1, _, b1 = self._req("POST", "/api/daemon/start", headers=auth, body={"topology": "standby"})
            self.assertEqual(s1, 200)
            self.assertEqual(json.loads(b1)["pid"], 4242)
            m_start.assert_called_once()

            s2, _, b2 = self._req("POST", "/api/daemon/restart", headers=auth, body={"topology": "standby"})
            self.assertEqual(s2, 200)
            self.assertEqual(json.loads(b2)["pid"], 4343)
            m_restart.assert_called_once()

            s3, _, b3 = self._req("POST", "/api/daemon/stop", headers=auth, body={})
            self.assertEqual(s3, 200)
            self.assertEqual(json.loads(b3)["stopped_pids"], [4343])
            m_stop.assert_called_once()

    def test_header_mode_uses_guarded_direct_command_without_an_http_confirm(self):
        from ui.lapis_ui.operations import OperationsStore

        auth = {"X-Lapis-Token": self.token}
        operation, instance = "a" * 32, "b" * 32
        journal = OperationsStore(pathlib.Path(self._tmp.name) / "test-header-mode.sqlite3")
        command = f"WITH {instance} {operation} COMMIT MODE observe IF 901"
        replies = {command + "\n": "OK preparing-commit generation=903\n",
                   "GET running\n": "OK mode=observe pending_confirm=0 commit_preparing=0\n"}
        before = len(self.daemon.seen_cmds)
        with (mock.patch.object(self.handler_cls, "OPERATIONS", journal), mock.patch.dict(MOCK_RESPONSES, replies)):
            status, _, payload = self._req("POST", "/api/v2/operations", auth, {
                "id": operation, "instance": instance, "action": "mode",
                "arguments": {"mode": "observe", "generation": "901"},
            })
        self.assertEqual(status, 200, payload)
        self.assertEqual(json.loads(payload)["mode"], "observe")
        self.assertEqual(self.daemon.seen_cmds[before:], [command, "GET running"])
        self.assertEqual(journal.operation(operation)["state"], "accepted")

    def test_direct_mode_switch_requires_attachment_and_applies_immediately(self):
        with self.handler_cls.sessions_lock:
            session = "mode-switch-test"
            self.handler_cls.sessions[session] = {
                "user": "mode_operator", "role": "operator", "exp": time.monotonic() + 60,
            }
        cookie = {"Cookie": f"{daemon_client.COOKIE_NAME}={session}"}
        self.addCleanup(self.handler_cls.sessions.pop, session, None)
        self.assertEqual(self._req("POST", "/api/mode", headers=cookie, body={"mode": "enforce"})[0], 403)
        auth = {**cookie, "X-Requested-With": "lapis-webui"}
        s_bad, _, _ = self._req("POST", "/api/mode", headers=auth, body={"mode": "invalid"})
        self.assertEqual(s_bad, 400)

        with mock.patch.dict(MOCK_RESPONSES, {"STATUS\n": "OK running=yes attached=no health=standby\n"}):
            s_unattached, _, raw_unattached = self._req("POST", "/api/mode", headers=auth, body={"mode": "enforce"})
            self.assertEqual(s_unattached, 409)
            self.assertIn("Network → XDP Attachment", json.loads(raw_unattached)["error"])

        idle = "OK mode=observe pending_confirm=0 commit_preparing=0 confirm_probe=not_required mode_commit=1\n"
        for running, error, commit in (
            (idle.replace("mode_commit=1", ""), "Restart LAPIS", None),
            (idle.replace("not_required", "ready"), "TCP confirmation probe", None),
            (idle, "Staged changes", "ERR Staged changes exist in Commit. Apply or discard them first.\n"),
        ):
            replies = {"GET running\n": running}
            commands = ["STATUS", "GET running"]
            if commit:
                replies["@actor=mode_operator COMMIT MODE enforce\n"] = commit
                commands.append("@actor=mode_operator COMMIT MODE enforce")
            with self.subTest(error=error), mock.patch.dict(MOCK_RESPONSES, replies):
                offset = len(self.daemon.seen_cmds)
                status, _, raw = self._req("POST", "/api/mode", headers=auth, body={"mode": "enforce"})
                self.assertEqual(status, 409, raw)
                self.assertIn(error, json.loads(raw)["error"])
                self.assertEqual(self.daemon.seen_cmds[offset:], commands)

        running = iter((
            idle,
            "OK mode=observe pending_confirm=0 commit_preparing=1 commit_generation=902\n",
            "OK mode=enforce pending_confirm=1 commit_preparing=0\n",
            "OK mode=enforce pending_confirm=1 commit_preparing=0 persistence=writing\n",
            "OK mode=enforce pending_confirm=0 commit_preparing=0 persistence=idle\n",
        ))
        offset = len(self.daemon.seen_cmds)
        with mock.patch.dict(MOCK_RESPONSES, {
            "GET running\n": lambda: next(running, "ERR unexpected GET running\n"),
            "@actor=mode_operator COMMIT MODE enforce\n": "OK preparing-commit generation=903\n",
            "@actor=mode_operator CONFIRM IF 903\n": "OK confirmed persistence=pending\n",
        }):
            s_ok, _, raw_ok = self._req("POST", "/api/mode", headers=auth, body={"mode": "enforce"})
            self.assertEqual(s_ok, 200, raw_ok)
            res = json.loads(raw_ok)
            self.assertTrue(res["ok"])
            self.assertEqual(res["mode"], "enforce")
            self.assertEqual(res["generation"], "904")
            self.assertEqual(self.daemon.seen_cmds[offset:], [
                "STATUS", "GET running",
                "@actor=mode_operator COMMIT MODE enforce",
                "GET running", "GET running",
                "@actor=mode_operator CONFIRM IF 903",
                "GET running", "GET running",
            ])

    def test_daemon_lifecycle_with_delayed_control_socket(self):
        from ui.lapis_ui.operations import OperationsStore

        auth = {"X-Lapis-Token": self.token}
        runtime = pathlib.Path(self._tmp.name)
        journal = OperationsStore(runtime / "test-daemon-lifecycle.sqlite3")
        sock_path = str(runtime / "lifecycle.sock")
        output = runtime / "engine.log"
        binary = runtime / "fake-engine"
        permit_ready = runtime / "permit-ready"
        fail_start = runtime / "fail-start"
        binary.write_text(
            f"#!{sys.executable}\n"
            + r"""import pathlib
import signal
import socket
import sqlite3
import struct
import sys
import time

runtime = pathlib.Path(__file__).parent
path = pathlib.Path(sys.argv[sys.argv.index("--control-socket") + 1])
if (runtime / "fail-start").exists():
    print("startup fixture failed", flush=True)
    sys.exit(7)

def stop(*_):
    time.sleep(0.35)
    path.unlink(missing_ok=True)
    sys.exit(0)

signal.signal(signal.SIGTERM, stop)
while not (runtime / "permit-ready").exists():
    time.sleep(0.02)
path.unlink(missing_ok=True)
with socket.socket(socket.AF_UNIX) as server:
    server.bind(str(path))
    server.listen()
    while True:
        conn, _ = server.accept()
        with conn:
            if conn.recv(1024) == b"STATUS\n":
                conn.sendall(b"OK running=yes attached=no health=standby\n")
            elif (runtime / "busy-commit").exists():
                conn.sendall(b"OK pending_confirm=1 flags=0\n")
            else:
                conn.sendall(b"OK pending_confirm=0 flags=0\n")
""",
            encoding="utf-8",
        )
        binary.chmod(0o700)

        def submit(action, state, body=None):
            start = time.monotonic()
            code, _, data = self._req("POST", f"/api/daemon/{action}", headers=auth, body=body or {})
            self.assertLess(time.monotonic() - start, 2)
            self.assertEqual(code, 202, data)
            self.assertEqual(json.loads(data)["state"], state)

        def status():
            code, _, data = self._req("GET", "/api/daemon", headers=auth)
            self.assertEqual(code, 200)
            return json.loads(data)

        def wait_for(predicate):
            deadline = time.monotonic() + 6
            while time.monotonic() < deadline:
                current = status()
                if predicate(current):
                    return current
                time.sleep(0.025)
            self.fail(f"Engine did not reach expected state: {current}")

        with mock.patch.multiple(self.handler_cls, SOCK_PATH=sock_path, OPERATIONS=journal), mock.patch.multiple(
            daemon_manager, _LOG_DIR=runtime, _DAEMON_LOG=output, _STARTUP_TIMEOUT=5,
            _MANAGED_PROC=None, _ACTION=None, _ERROR="", _LAST_SPEC=dict(daemon_manager._LAST_SPEC),
        ), mock.patch.object(daemon_manager.os, "geteuid", return_value=0), mock.patch.object(
            daemon_manager, "_scan_lapis_pids", return_value=[],
        ), mock.patch.object(daemon_manager, "_discover_artifacts", return_value={
            "binaries": {"dev": str(binary)}, "bpf_objects": {"dev": str(runtime / "fake.o")},
        }):
            try:
                # A stale filesystem entry does not mean the engine is ready.
                with socket.socket(socket.AF_UNIX) as stale:
                    stale.bind(sock_path)
                submit("stop", "stopping")
                wait_for(lambda state: state["state"] == "stopped")

                # Restart from offline used to deadlock before it could launch a process.
                submit("restart", "starting")
                starting = wait_for(lambda state: state["pid"] is not None)
                self.assertEqual(starting["state"], "starting")
                self.assertTrue(starting["socket_exists"])
                self.assertFalse(starting["socket_ready"])
                self.assertEqual(self._req("POST", "/api/daemon/start", headers=auth, body={})[0], 409)

                permit_ready.touch()
                ready = wait_for(lambda state: state["state"] == "running")
                self.assertTrue(ready["socket_ready"])
                self.assertEqual(ready["pid"], starting["pid"])
                self.assertEqual(self._req("POST", "/api/daemon/restart", headers=auth,
                                           body={"topology": "inline"})[0], 400)
                self.assertEqual(status()["pid"], ready["pid"])

                (runtime / "busy-commit").touch()
                submit("restart", "starting")
                refused = wait_for(lambda state: state["state"] == "failed")
                self.assertIn("Resolve the policy commit", refused["error"])
                self.assertEqual(refused["pid"], ready["pid"])
                (runtime / "busy-commit").unlink()

                submit("restart", "starting")
                restarted = wait_for(lambda state: state["state"] == "running")
                self.assertNotEqual(restarted["pid"], ready["pid"])
                submit("stop", "stopping")
                self.assertIsNone(wait_for(lambda state: state["state"] == "stopped")["pid"])

                fail_start.touch()
                failed_operation = "d" * 32
                code, _, payload = self._req("POST", "/api/v2/operations", auth, {
                    "id": failed_operation, "instance": "", "action": "daemon/start", "arguments": {"topology": "standby"},
                })
                self.assertEqual(code, 202, payload)
                failed = wait_for(lambda state: state["state"] == "failed")
                self.assertIn("code 7", failed["error"])
                self.assertIn("startup fixture failed", failed["log_tail"])
                for worker in threading.enumerate():
                    if worker.name == "lapis-daemon-start":
                        worker.join(timeout=2)
                self.assertEqual(journal.operation(failed_operation)["stage"], "engine:failed")

                fail_start.unlink()
                submit("start", "starting")
                wait_for(lambda state: state["state"] == "running")
                submit("stop", "stopping")
                wait_for(lambda state: state["state"] == "stopped")
            finally:
                permit_ready.touch()
                for worker in threading.enumerate():
                    if worker.name.startswith("lapis-daemon-"):
                        worker.join(timeout=6)
                proc = daemon_manager._MANAGED_PROC
                if proc is not None:
                    proc.kill()
                    proc.wait(timeout=2)

    def test_live_events_endpoint_json_and_sse(self):
        auth = {"X-Lapis-Token": self.token}
        self.assertEqual(self._req("GET", "/api/events")[0], 401)
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as tf:
            tf.write(json.dumps({"t": 200.0, "ev": "verdict", "epoch": 10, "d_pass": 120, "d_drop": 15, "d_tx": 2}) + "\n")
            tf.write(json.dumps({"t": 200.5, "ev": "mode", "cls": 2, "mode": 2, "epoch": 10}) + "\n")
            log_path = tf.name
        try:
            with mock.patch.object(self.handler_cls, "TELEMETRY_LOG", log_path):
                # 1. Curated JSON ring-poll mode
                s, hdrs, raw = self._req("GET", "/api/events", headers=auth)
                self.assertEqual(s, 200)
                self.assertIn("application/json", hdrs.get("Content-Type", ""))
                ev_data = json.loads(raw)
                self.assertTrue(ev_data["ok"])
                self.assertTrue(ev_data["running"])
                self.assertEqual(ev_data["traffic"]["rx"], "512")
                self.assertEqual(len(ev_data["modes"]), 2)
                self.assertEqual(len(ev_data["recent_events"]), 2)
                self.assertEqual(ev_data["recent_events"][0]["ev"], "verdict")
                self.assertEqual(ev_data["recent_events"][1]["class"], "tcp")

                # 2. Server-Sent Events (SSE) stream mode
                s, hdrs, sse_raw = self._req("GET", "/api/events", headers={**auth, "Accept": "text/event-stream"})
                self.assertEqual(s, 200)
                self.assertIn("text/event-stream", hdrs.get("Content-Type", ""))
                sse_text = sse_raw.decode("utf-8")
                self.assertIn("event: telemetry\n", sse_text)
                data_line = next(line[6:] for line in sse_text.splitlines() if line.startswith("data: "))
                sse_payload = json.loads(data_line)
                self.assertTrue(sse_payload["ok"])
                self.assertEqual(sse_payload["traffic"]["drop"], "100")
        finally:
            os.unlink(log_path)

    def test_command_center_live_telemetry_and_service_inventory(self):
        auth = {"X-Lapis-Token": self.token}
        with tempfile.TemporaryDirectory() as directory:
            log = pathlib.Path(directory) / "live.jsonl"
            rows = [
                {"t": 121, "ev": "verdict", "pass": 100, "drop": 12, "tx": 1,
                 "policy_matches": {"blocklist": 10}},
                {"t": 122, "ev": "verdict", "pass": 130, "drop": 12, "tx": 1,
                 "policy_matches": {"blocklist": 15}},
                {"t": 122.01, "ev": "window", "cls": 2, "enforce": 0, "valid": 1,
                 "start_ns": 120000000000, "end_ns": 121000000000, "window_gen_id": 99,
                 "off_pkts": 7, "would_drop": 5},
            ]
            log.write_text("".join(json.dumps(row) + "\n" for row in rows))
            rates = {"ens18": {"state": "UP", "rx_bps": 8000, "tx_bps": 1600, "avg_rx_bytes": 500}}
            traffic = "OK attachment=120 sample_ns=123000000000 rx=143 pass=130 drop=12\n"
            status = "OK running=yes attached=yes out=ens18 in=ens20 health=ready abi=15 build_profile=v5\n"
            with (mock.patch.object(self.handler_cls, "TELEMETRY_LOG", str(log)),
                  mock.patch.object(telemetry_hub.INTERFACE_RATES, "sample", return_value=rates),
                  mock.patch.dict(MOCK_RESPONSES, {"GET traffic\n": traffic, "STATUS\n": status}),
                  mock.patch.object(telemetry_hub.platform, "node", return_value="lab-firewall"),
                  mock.patch.object(telemetry_hub, "HOST_RESOURCES", telemetry_hub.HostResourceSampler())):
                dash = json.loads(self._req("GET", "/api/dashboard", headers=auth)[2])
                events = json.loads(self._req("GET", "/api/events", headers=auth)[2])
                for payload in (dash, events):
                    self.assertEqual(payload["interface_rates"], rates)
                    self.assertEqual(payload["verdict_breakdown"], {
                        "elapsed_s": 1, "actions": {"pass": 30, "drop": 0, "tx": 0}, "reasons": {"blocklist": 5},
                    })
                    window = payload["recent_events"][-1]
                    self.assertEqual((window["enforce"], window["duration_s"], window["generation"]), (0, 1, "99"))
                self.assertEqual(dash["host"]["hostname"], "lab-firewall")
                self.assertEqual((dash["status"]["abi"], dash["status"]["build_profile"]), ("15", "v5"))
                services = json.loads(self._req("GET", "/api/services", headers=auth)[2])
                self.assertEqual(dash["services"], services)
                self.assertEqual(len(services["services"]), 1)
                self.assertEqual(events["running_gen"], "99")

            recent = telemetry_log._read_recent_events(log)
            self.assertIsNone(telemetry_log.verdict_breakdown(recent, {"attachment": "122", "sample_ns": "123000000000"}, "1000"))
            self.assertIsNone(telemetry_log.verdict_breakdown(recent, {"attachment": "120", "sample_ns": "140000000000"}, "1000"))
            recent[1]["policy_matches"] = {"blocklist": 1}
            self.assertEqual(telemetry_log.verdict_breakdown(recent, {"attachment": "120", "sample_ns": "123000000000"}, "1000")["reasons"], {})

    def test_timed_ipv6_unblock_preserves_prefix_and_validates_input(self):
        auth = {"X-Lapis-Token": self.token}
        with mock.patch.dict(MOCK_RESPONSES, {"UNBLOCK-IPV6 2001:db8:1::/64\n": "OK unblocked\n"}):
            state, _, raw = self._req("POST", "/api/unblock", headers=auth, body={"ipv6": "2001:db8:1::/64"})
            self.assertEqual(state, 200)
            self.assertTrue(json.loads(raw)["ok"])
            self.assertIn("UNBLOCK-IPV6 2001:db8:1::/64", self.daemon.seen_cmds)
        for body in ({"ipv6": "2001:db8::/32"}, {"ipv6": "fe80::1%eth0"}, {"ipv6": "ff02::1"},
                     {"ipv6": "2001:db8::1", "class": "all"}):
            with self.subTest(body=body):
                self.assertEqual(self._req("POST", "/api/unblock", headers=auth, body=body)[0], 400)

    def test_resource_payload_for_dashboard_and_snapshot(self):
        auth = {"X-Lapis-Token": self.token}
        memory = {"used_bytes": 2048, "total_bytes": 4096, "used_percent": 50}
        host = {"cpu_percent": 37.5, "memory": memory, "load_1m": 0.42, "webui_rss_mb": 20.2}
        daemon = {"rss_bytes": 4 * 1024**2, "uptime_s": 4321}
        with (mock.patch.object(telemetry_hub.HOST_RESOURCES, "sample", return_value=host),
              mock.patch.object(telemetry_hub, "_read_daemon_resources", return_value=daemon) as daemon_read):
            for endpoint in ("dashboard", "snapshot"):
                with self.subTest(endpoint=endpoint):
                    status, _, raw = self._req("GET", f"/api/{endpoint}", headers=auth)
                    self.assertEqual(status, 200)
                    data = json.loads(raw)
                    self.assertEqual(data["host"], {**host, "daemon": daemon})
                    self.assertEqual(data["storage"]["event"]["available_bytes"], 8000)
                    daemon_read.assert_called_with(os.getpid())
            with mock.patch.dict(MOCK_RESPONSES, {"STATUS\n": "ERR stopped\n"}):
                for endpoint in ("dashboard", "snapshot"):
                    status, _, raw = self._req("GET", f"/api/{endpoint}", headers=auth)
                    self.assertEqual(status, 200)
                    self.assertEqual(json.loads(raw)["host"], {**host, "daemon": None})
            self.assertEqual(daemon_read.call_count, 2)

    def test_dashboard_reports_truncated_and_unavailable_block_lists(self):
        auth = {"X-Lapis-Token": self.token}
        replies = {
            "GET blocked\n": "OK\nip=203.0.113.22 class=tcp kind=manual ttl_rem_s=45\n(truncated)\n",
            "GET v5-sources\n": "ERR map unavailable\n",
        }
        with mock.patch.dict(MOCK_RESPONSES, replies):
            status, _, raw = self._req("GET", "/api/dashboard", headers=auth)
            self.assertEqual(status, 200)
            data = json.loads(raw)
            self.assertTrue(data["blocks"]["truncated"])
            self.assertFalse(data["v5_sources"]["available"])
            self.assertEqual(data["blocked_count"], 1)

        with mock.patch.dict(MOCK_RESPONSES, {"GET blocked\n": "OK\n(truncated)\n", "GET v5-sources\n": "OK\n(none)\n"}):
            status, _, raw = self._req("GET", "/api/dashboard", headers=auth)
            self.assertEqual(status, 200)
            self.assertIsNone(json.loads(raw)["blocked_count"])

    def test_dashboard_and_v5_endpoints(self):
        auth = {"X-Lapis-Token": self.token}
        self.assertEqual(self._req("GET", "/api/dashboard")[0], 401)
        self.assertEqual(self._req("GET", "/api/v5")[0], 401)
        v5_replies = {
            "GET v5-status\n": (
                "OK v5_mode=two-tier macro_engine=loda macro_eval_mask=4 blind_egress=0 "
                "ml_ready=1 pop_ready_obs=120 pop_total_ref=256 micro_probation_cnt=2 "
                "micro_blocked_cnt=1 rebaseline_seq=3 override_triggered=0\n"
            ),
            "GET v5-sources\n": (
                "OK\n"
                "ip=203.0.113.44 action=block loda_score=9120 cusum=4200 ttl_rem_s=85\n"
                "ip=203.0.113.77 action=probation loda_score=6100 cusum=1400 ttl_rem_s=22\n"
            ),
            "GET blocked\n": (
                "OK\n"
                "ip=203.0.113.10 class=tcp ttl_rem_s=45 strikes=3\n"
                "ip=203.0.113.10 class=udp kind=manual ttl_rem_s=45\n"
                "ip=203.0.113.44 class=tcp kind=manual ttl_rem_s=45\n"
                "mac=11:22:33:44:55:66 class=arp ttl_rem_s=5 strikes=2\n"
            ),
            "GET tcp-observer\n": "OK active=yes sk_established_cnt=184\n",
            "STAGE 900 SET v5-mode two-tier|SET macro-engine hst\n": "OK generation=901\n",
        }
        with mock.patch.dict(MOCK_RESPONSES, v5_replies):
            before = len(self.daemon.seen_cmds)
            s, _, raw = self._req("GET", "/api/dashboard", headers=auth)
            self.assertEqual(s, 200)
            dash = json.loads(raw)
            self.assertTrue(dash["ok"])
            self.assertTrue(dash["v5"]["available"])
            self.assertEqual(dash["v5"]["v5_mode"], "two-tier")
            self.assertEqual(dash["v5"]["macro_engine"], "loda")
            self.assertEqual(dash["v5"]["micro_blocked_cnt"], 1)
            self.assertEqual(len(dash["v5_sources"]["sources"]), 2)
            self.assertEqual(dash["v5_sources"]["sources"][0]["ip"], "203.0.113.44")
            self.assertTrue(dash["blocks"]["available"])
            self.assertEqual(dash["blocked_count"], 2)
            self.assertEqual(len(dash["blocks"]["entries"]), 4)
            self.assertEqual(self.daemon.seen_cmds[before:].count("GET blocked"), 1)
            self.assertNotIn("GET blocked-count", self.daemon.seen_cmds[before:])
            self.assertEqual(dash["tcp_observer"]["sk_established_cnt"], 184)
            self.assertIsInstance(dash["series"], list)

            s, _, v5_raw = self._req("GET", "/api/v5", headers=auth)
            self.assertEqual(s, 200)
            self.assertEqual(json.loads(v5_raw)["v5"]["rebaseline_seq"], 3)

            self.assertEqual(
                self._req("POST", "/api/v5/config", headers=auth, body={"generation": "900", "v5_mode": "invalid"})[0],
                400,
            )
            s, _, cfg_raw = self._req(
                "POST",
                "/api/v5/config",
                headers=auth,
                body={"generation": "900", "v5_mode": "two-tier", "macro_engine": "hst"},
            )
            self.assertEqual(s, 200)
            self.assertTrue(json.loads(cfg_raw)["ok"])


if __name__ == "__main__":
    unittest.main()

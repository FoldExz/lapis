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
import sys
import tempfile
import threading
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "ui"))
import lapis_webui  # noqa: E402
from lapis_ui import daemon_client, telemetry_log, server as web_server  # noqa: E402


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


class TestTelemetryFiles(unittest.TestCase):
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
            _, headers, page = self._req("GET", "/", headers=auth)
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

        s, h, data = self._req("GET", "/", headers={"Cookie": cookie})
        self.assertEqual(s, 200)
        self.assertIn(b' id="palette-dialog"', data)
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

    def test_responsive_layout_and_mobile_invariants(self):
        combined = lapis_webui._LOGIN_HTML + "\n" + lapis_webui._APP_HTML
        self.assertNotIn("text-transform", combined)
        self.assertNotIn("gradient(", combined)
        self.assertNotIn("backdrop-filter", combined)
        self.assertNotIn("onclick=", combined)
        self.assertNotIn("onchange=", combined)
        self.assertNotRegex(combined, r"<[^>]+style=")
        self.assertNotRegex(combined, r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")
        self.assertIn("@layer responsive {", combined)
        self.assertIn("100dvh", combined)
        self.assertIn("viewport-fit=cover", combined)
        self.assertIn('class="nav-close"', combined)
        self.assertIn('id="side-drawer"', lapis_webui._APP_HTML)
        self.assertIn('id="top-commit"', lapis_webui._APP_HTML)
        self.assertIn('class="control-strip"', lapis_webui._APP_HTML)
        self.assertNotIn("pill-pos", lapis_webui._APP_HTML)
        self.assertIn('VECTOR_CATALOG', lapis_webui._APP_HTML)
        self.assertIn('renderGroupedDiffTable', lapis_webui._APP_HTML)
        self.assertNotIn('generation ${', lapis_webui._APP_HTML)
        self.assertNotIn('· gen ', lapis_webui._APP_HTML)
        self.assertNotIn('<th>Slot</th>', lapis_webui._APP_HTML)
        self.assertNotIn('slots</span>', lapis_webui._APP_HTML)
        self.assertIn('openExceptionsDrawer', lapis_webui._APP_HTML)
        self.assertIn('openReflectionDrawer', lapis_webui._APP_HTML)
        self.assertIn('openRevisionDrawer', lapis_webui._APP_HTML)
        self.assertIn('restore-revision', lapis_webui._APP_HTML)
        self.assertIn('dash-probe-card', lapis_webui._APP_HTML)
        self.assertIn('att-in-field', lapis_webui._APP_HTML)
        self.assertIn('--control-border', lapis_webui._APP_HTML)

    def test_static_es_modules_and_import_graph(self):
        auth = {"X-Lapis-Token": self.token}
        # Static assets must require authentication
        self.assertEqual(self._req("GET", "/static/js/app.js")[0], 401)
        self.assertEqual(self._req("GET", "/static/js/missing.js", headers=auth)[0], 404)

        js_dir = ROOT / "ui" / "static" / "js"
        for url_path in lapis_webui.STATIC_ASSETS:
            s, hdrs, body = self._req("GET", url_path, headers=auth)
            self.assertEqual(s, 200, url_path)
            self.assertGreater(len(body), 0, url_path)
            etag = hdrs.get("ETag")
            self.assertTrue(etag, url_path)
            s304, _, b304 = self._req("GET", url_path, headers={**auth, "If-None-Match": etag})
            self.assertEqual(s304, 304, url_path)
            self.assertEqual(b304, b"")

        exports_by_file = {}
        for fpath in js_dir.glob("*.js"):
            text = fpath.read_text(encoding="utf-8")
            exported = set(re.findall(r"^export\s+(?:async\s+)?(?:function|const|let|class)\s+([A-Za-z_$][\w$]*)", text, re.M))
            exports_by_file[fpath.name] = exported

        deps = {}
        for fpath in js_dir.glob("*.js"):
            text = fpath.read_text(encoding="utf-8")
            deps[fpath.name] = set()
            for sym_block, target in re.findall(r'import\s*\{([^}]+)\}\s*from\s*"\.\/([^"]+)"', text):
                self.assertIn(f"/static/js/{target}", lapis_webui.STATIC_ASSETS, f"{fpath.name} -> {target}")
                deps[fpath.name].add(target)
                for raw_sym in sym_block.split(","):
                    sym = raw_sym.strip().split(" as ")[0].strip()
                    if sym:
                        self.assertIn(sym, exports_by_file[target], f"{fpath.name} imports missing {sym} from {target}")

        # Verify acyclic ES module dependency graph (DAG)
        visiting, visited = set(), set()
        def dfs(node):
            self.assertNotIn(node, visiting, f"Cycle detected at {node}")
            if node in visited:
                return
            visiting.add(node)
            for nxt in deps.get(node, ()):
                dfs(nxt)
            visiting.remove(node)
            visited.add(node)
        for mod in deps:
            dfs(mod)

        # Verify no JS module references any top-level symbol defined in another module without importing it
        all_defs = set()
        local_by_file = {}
        imports_by_file = {}
        for fpath in js_dir.glob("*.js"):
            text = fpath.read_text(encoding="utf-8")
            local_by_file[fpath.name] = set(re.findall(r"^(?:export\s+)?(?:async\s+)?(?:function|const|let|class)\s+([A-Za-z_$][\w$]*)", text, re.M))
            all_defs |= local_by_file[fpath.name]
            imp = set()
            for blk in re.findall(r"import\s*\{([^}]+)\}\s*from", text):
                for sym in blk.split(","):
                    sym = sym.strip().split(" as ")[0].strip()
                    if sym:
                        imp.add(sym)
            imports_by_file[fpath.name] = imp
        for fpath in js_dir.glob("*.js"):
            text = fpath.read_text(encoding="utf-8")
            cleaned = re.sub(r'"[^"\\\n]*"|\'[^\'\\\n]*\'', '""', text)
            cleaned = re.sub(r"//.*", "", cleaned)
            other = all_defs - (local_by_file[fpath.name] | imports_by_file[fpath.name])
            missing = [sym for sym in sorted(other) if re.search(rf"(?<![.\w$]){re.escape(sym)}\b(?!\s*:)", cleaned)]
            self.assertEqual(missing, [], f"Missing import in {fpath.name}")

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


if __name__ == "__main__":
    unittest.main()

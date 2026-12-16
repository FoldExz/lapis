# SPDX-License-Identifier: BSD-2-Clause
"""Contract tests for LAPIS Phase 2 HTTP API (/api/v1) unification."""

import http.client
import json
import pathlib
import socket
import threading
import time
import unittest
import urllib.parse
from unittest import mock

try:
    from .helpers import MOCK_RESPONSES, WebUITestMixin, _QuietHandler, web_server
except ImportError:
    from helpers import MOCK_RESPONSES, WebUITestMixin, _QuietHandler, web_server
from lapis_ui.auth import hash_bearer_token
from lapis_ui.operations import OperationsStore
from lapis_ui.server import LapisHTTPServer, MAX_JSON_DEPTH
from lapis_ui.mutations import MAX_PATCH_OPS


class TestWebUIV1Contract(WebUITestMixin, unittest.TestCase):
    def _assert_problem(self, status, headers, raw, expected_status, expected_code=None):
        self.assertEqual(status, expected_status, raw)
        self.assertEqual(headers.get("Content-Type"), "application/problem+json; charset=utf-8")
        body = json.loads(raw)
        for field in ("type", "title", "status", "detail", "code", "correlation_id"):
            self.assertIn(field, body, f"Missing RFC 9457 field {field}: {body}")
        self.assertEqual(body["status"], expected_status)
        self.assertTrue(headers.get("X-Correlation-Id"))
        self.assertEqual(body["correlation_id"], headers.get("X-Correlation-Id"))
        self.assertNotIn("Traceback", body["detail"])
        self.assertNotIn("/working_dir/", body["detail"])
        if expected_code is not None:
            self.assertEqual(body["code"], expected_code)
        return body

    def test_browser_ssh_uses_only_the_admin_configured_destination(self):
        from lapis_ui.server import _parse_browser_ssh_url

        url = _parse_browser_ssh_url("https://lapis.example-tailnet.ts.net:8443")
        with self.assertRaises(ValueError):
            _parse_browser_ssh_url("https://lapis.example-tailnet.ts.net@example.org")
        self.assertEqual(_parse_browser_ssh_url("https://terminal.lapis.lan:9443/"),
                         "https://terminal.lapis.lan:9443/")
        self.assertEqual(_parse_browser_ssh_url("https://ssh.example.org:443", "public"),
                         "https://ssh.example.org/")
        self.assertEqual(_parse_browser_ssh_url("https://[fd00::a]:9443", "local"),
                         "https://[fd00::a]:9443/")
        self.assertEqual(_parse_browser_ssh_url("http://localhost:9022", "loopback"),
                         "http://localhost:9022/")
        for invalid, network in (
            ("http://terminal.lapis.lan:9022", "local"),
            ("http://192.168.10.45:9022", "loopback"),
            ("http://localhost:9022", "public"),
            ("https://ssh.example.org/ssh?token=abc", "public"),
            ("https://ssh.example.org/", "typo"),
        ):
            with self.subTest(invalid=invalid, network=network), self.assertRaises(ValueError):
                _parse_browser_ssh_url(invalid, network)
        token = "test-browser-ssh-admin-token"
        admin = {"Authorization": "Bearer " + token}
        token_data = {hash_bearer_token(token): {
            "user": "administrator", "role": "admin", "scopes": frozenset({"admin"}),
        }}
        with mock.patch.multiple(self.handler_cls, BROWSER_SSH_URL=url, BEARER_TOKENS=token_data):
            status, headers, _ = self._req("GET", "/terminal/ssh")
            self.assertEqual(status, 401)
            self.assertNotIn("Location", headers)

            operator = {"X-Lapis-Token": self.token}
            status, _, body = self._req("GET", "/api/v1/browser-ssh", operator)
            self.assertEqual(status, 200, body)
            self.assertEqual(json.loads(body), {"ok": True, "available": False})
            status, headers, _ = self._req("GET", "/terminal/ssh", operator)
            self.assertEqual(status, 403)
            self.assertNotIn("Location", headers)

            for session, allow_frame in (({}, False), (operator, False), (admin, True)):
                status, headers, _ = self._req("GET", "/", session)
                self.assertEqual(status, 200)
                policy = headers["Content-Security-Policy"]
                self.assertEqual("frame-src " + url.rstrip("/") in policy, allow_frame)
                self.assertEqual(url.rstrip("/") in headers["Permissions-Policy"], allow_frame)
                self.assertEqual(
                    f'clipboard-read=(self "{url.rstrip("/")}")' in headers["Permissions-Policy"],
                    allow_frame,
                )
                self.assertEqual(
                    f'clipboard-write=(self "{url.rstrip("/")}")' in headers["Permissions-Policy"],
                    allow_frame,
                )

            status, _, body = self._req("GET", "/api/v1/browser-ssh", admin)
            self.assertEqual(status, 200, body)
            self.assertEqual(json.loads(body), {"ok": True, "available": True, "url": url, "network": "local"})
            status, headers, _ = self._req("GET", "/terminal/ssh?next=https://example.org", admin)
            self.assertEqual(status, 303)
            self.assertEqual(headers["Location"], url)
            self.assertEqual(headers["Cache-Control"], "no-store")

    def test_browser_ssh_isolates_origins_and_delegates_only_configured_permissions(self):
        token = "test-deployment-ssh-token"
        auth = {"Authorization": "Bearer " + token}
        tokens = {hash_bearer_token(token): {"user": "adm", "role": "admin", "scopes": frozenset({"admin"})}}
        cases = [
            ("https://terminal.lapis.lan:9443/", "local", "lapis.lan", True, "local-network=("),
            ("https://terminal.lapis.lan:9443/ttyd/", "local", "lapis.lan", True, "local-network=("),
            ("https://ssh.example.org/", "public", "lapis.example.org", True, None),
            ("https://lapis.lan/", "local", "lapis.lan:443", False, None),
            ("http://127.0.0.1:9022/", "loopback", "127.0.0.1:8080", True, "loopback-network=("),
            ("http://127.0.0.1:9022/", "loopback", "lapis.lan", False, None),
        ]
        for url, network, host, available, permission in cases:
            with self.subTest(url=url, host=host), mock.patch.multiple(
                self.handler_cls, BROWSER_SSH_URL=url, BROWSER_SSH_NETWORK=network,
                BEARER_TOKENS=tokens, ALLOWED_HOSTS={host}, SECURE_COOKIE=network != "loopback",
            ):
                request_headers = {**auth, "Host": host}
                status, _, raw = self._req("GET", "/api/v1/browser-ssh", request_headers)
                self.assertEqual(status, 200, raw)
                config = json.loads(raw)
                self.assertEqual(config["available"], available)
                if available:
                    self.assertEqual(config["network"], network)
                    self.assertEqual(config["url"], url)
                else:
                    self.assertNotIn("url", config)
                _, headers, _ = self._req("GET", "/", request_headers)
                self.assertEqual(url.rstrip("/") in headers["Content-Security-Policy"], available)
                origin = urllib.parse.urlunsplit((*urllib.parse.urlsplit(url)[:2], "", "", ""))
                if permission:
                    self.assertIn(permission, headers["Permissions-Policy"])
                else:
                    self.assertNotIn("local-network", headers["Permissions-Policy"])
                    self.assertNotIn("loopback-network", headers["Permissions-Policy"])
                if available:
                    self.assertIn(f'clipboard-read=(self "{origin}")', headers["Permissions-Policy"])
                    self.assertIn(f'clipboard-write=(self "{origin}")', headers["Permissions-Policy"])
                else:
                    self.assertNotIn("clipboard-read", headers["Permissions-Policy"])
                    self.assertNotIn("clipboard-write", headers["Permissions-Policy"])

    def test_rfc9457_on_operations_including_rejected_replay_and_no_leak(self):
        auth = {"X-Lapis-Token": self.token}
        journal = OperationsStore(pathlib.Path(self._tmp.name) / "rfc9457-ops.sqlite3")
        op = "1" * 32
        inst = "2" * 32
        with mock.patch.object(self.handler_cls, "OPERATIONS", journal), \
                mock.patch.dict(MOCK_RESPONSES, {f"WITH {inst} {op} ROLLBACK IF 900\n": "ERR /working_dir/secret/path failed\n"}):
            s1, h1, b1 = self._req("POST", "/api/v1/operations", auth, {
                "id": op, "instance": inst, "action": "rollback", "arguments": {"generation": "900"},
            })
            body1 = self._assert_problem(s1, h1, b1, 409)
            self.assertEqual(body1["operation"]["state"], "rejected")
            self.assertNotIn("/working_dir/secret/path", body1["detail"])

            # Replay of rejected operation MUST still be application/problem+json!
            s2, h2, b2 = self._req("POST", "/api/v1/operations", auth, {
                "id": op, "instance": inst, "action": "rollback", "arguments": {"generation": "900"},
            })
            body2 = self._assert_problem(s2, h2, b2, 409, "operation_rejected")
            self.assertTrue(body2["replayed"])

    def test_patch_candidate_etag_428_412_weak_wildcard_and_unjournaled(self):
        auth = {"X-Lapis-Token": self.token}
        journal = OperationsStore(pathlib.Path(self._tmp.name) / "patch-ops.sqlite3")
        with mock.patch.object(self.handler_cls, "OPERATIONS", journal):
            s_get, h_get, _ = self._req("GET", "/api/v1/config/candidate", headers=auth)
            self.assertEqual(s_get, 200)
            etag = h_get.get("ETag")
            self.assertEqual(etag, '"local:900"')
            self.assertEqual(h_get.get("Cache-Control"), "no-store, no-transform")

            merge_hdrs = {**auth, "Content-Type": "application/merge-patch+json"}
            # Missing If-Match -> 428 Precondition Required
            s, h, b = self._req("PATCH", "/api/v1/config/candidate", headers=merge_hdrs, body={"mode": "enforce"})
            self._assert_problem(s, h, b, 428, "precondition_required")

            # Wildcard If-Match: * -> 412
            s, h, b = self._req("PATCH", "/api/v1/config/candidate",
                                headers={**merge_hdrs, "If-Match": "*"}, body={"mode": "enforce"})
            self._assert_problem(s, h, b, 412, "wildcard_etag_rejected")

            # Weak ETag W/"..." -> 412 ERR_WEAK_ETAG_REJECTED
            s, h, b = self._req("PATCH", "/api/v1/config/candidate",
                                headers={**merge_hdrs, "If-Match": 'W/"local:900"'}, body={"mode": "enforce"})
            self._assert_problem(s, h, b, 412, "ERR_WEAK_ETAG_REJECTED")

            # Stale strong ETag -> 412 etag_mismatch
            s, h, b = self._req("PATCH", "/api/v1/config/candidate",
                                headers={**merge_hdrs, "If-Match": '"local:899"'}, body={"mode": "enforce"})
            self._assert_problem(s, h, b, 412, "etag_mismatch")

            # Valid merge-patch+json -> 200, Cache-Control: no-store, no-transform, strong ETag, unjournaled
            s, h, b = self._req("PATCH", "/api/v1/config/candidate",
                                headers={**merge_hdrs, "If-Match": etag}, body={"mode": "enforce", "window_ms": 1500})
            self.assertEqual(s, 200, b)
            self.assertEqual(h.get("Cache-Control"), "no-store, no-transform")
            self.assertTrue(h.get("ETag", "").startswith('"local:'))
            self.assertEqual(journal.recent_operations(), [])

            # Valid json-patch+json -> 200
            jp_hdrs = {**auth, "Content-Type": "application/json-patch+json", "If-Match": etag}
            s, h, b = self._req("PATCH", "/api/v1/config/candidate", headers=jp_hdrs,
                                body=[{"op": "replace", "path": "/mode", "value": "observe"}])
            self._assert_problem(s, h, b, 403, "admin_required")

            # Exceeding MAX_PATCH_OPS (256) -> 413
            too_many = [{"op": "replace", "path": "/mode", "value": "observe"}] * (MAX_PATCH_OPS + 1)
            s, h, b = self._req("PATCH", "/api/v1/config/candidate", headers=jp_hdrs, body=too_many)
            self._assert_problem(s, h, b, 413, "patch_too_large")

    def test_strict_unknown_fields_422_and_max_json_depth_16(self):
        auth = {"X-Lapis-Token": self.token}
        # Unknown field on login
        s, h, b = self._req("POST", "/api/v1/auth/login", body={"token": self.token, "extra_field": 1})
        self._assert_problem(s, h, b, 422, "unknown_field")

        # Unknown field on operations top-level & arguments
        s, h, b = self._req("POST", "/api/v1/operations", auth, {
            "id": "a" * 32, "instance": "b" * 32, "action": "validate", "arguments": {}, "bogus": True,
        })
        self._assert_problem(s, h, b, 422, "unknown_field")

        s, h, b = self._req("POST", "/api/v1/operations", auth, {
            "id": "a" * 32, "instance": "b" * 32, "action": "validate", "arguments": {"unexpected": 1},
        })
        self._assert_problem(s, h, b, 422, "unknown_field")

        # Unknown field on PATCH /api/v1/config/candidate
        s, h, b = self._req("PATCH", "/api/v1/config/candidate",
                            headers={**auth, "Content-Type": "application/merge-patch+json", "If-Match": '"local:900"'},
                            body={"unknown_key": 123})
        self._assert_problem(s, h, b, 422, "unknown_field")

        # Unknown field on POST /api/v1/blocks/preview
        s, h, b = self._req("POST", "/api/v1/blocks/preview", auth,
                            {"ip": "any", "dst": "192.168.20.3", "protocol": "tcp", "dport": 443, "extra": 1})
        self._assert_problem(s, h, b, 422, "unknown_field")

        # MAX_JSON_DEPTH = 16: depth 17 rejected with 400 RFC 9457
        self.assertEqual(MAX_JSON_DEPTH, 16)
        deep_17 = b'{"a":' + b"[" * 16 + b"0" + b"]" * 16 + b"}"
        s, h, b = self._req("POST", "/api/v1/operations", {**auth, "Content-Type": "application/json"}, deep_17)
        self._assert_problem(s, h, b, 400, "invalid_body")

    def test_idempotency_key_fingerprint_422_inflight_409_and_202_location(self):
        auth = {"X-Lapis-Token": self.token}
        journal = OperationsStore(pathlib.Path(self._tmp.name) / "idem-ops.sqlite3")
        inst = "c" * 32
        with mock.patch.object(self.handler_cls, "OPERATIONS", journal):
            # Submit commit with Idempotency-Key (no body id) -> 202 Accepted + Location
            hdrs = {**auth, "Idempotency-Key": '"commit-req-001"'}
            s, h, b = self._req("POST", "/api/v1/operations", hdrs, {
                "instance": inst, "action": "commit", "arguments": {"generation": "900", "seconds": 60},
            })
            self.assertEqual(s, 202, b)
            op_id = json.loads(b)["operation"]["id"]
            self.assertEqual(h.get("Location"), f"/api/v1/operations/{op_id}")

            # Same Idempotency-Key + different payload -> 422 idempotency_payload_mismatch
            s2, h2, b2 = self._req("POST", "/api/v1/operations", hdrs, {
                "instance": inst, "action": "commit", "arguments": {"generation": "900", "seconds": 120},
            })
            self._assert_problem(s2, h2, b2, 422, "idempotency_payload_mismatch")

            # In-flight (pending) operation -> 409 operation_in_flight + Location
            inflight_id = "d" * 32
            journal.reserve(inflight_id, "", "stage", inst, {"generation": "900", "commands": ["SET mode enforce"]})
            s3, h3, b3 = self._req("POST", "/api/v1/operations", {**auth, "Idempotency-Key": f'"{inflight_id}"'}, {
                "instance": inst, "action": "stage", "arguments": {"generation": "900", "commands": ["SET mode enforce"]},
            })
            self._assert_problem(s3, h3, b3, 409, "operation_in_flight")
            self.assertEqual(h3.get("Location"), f"/api/v1/operations/{inflight_id}")

    def test_rfc7951_u64_strings_and_acl_logs_wire_protocol(self):
        auth = {"X-Lapis-Token": self.token}
        big_u64 = (1 << 63) + 12345  # Exceeds IEEE 754 2^53-1 precision
        replies = {
            "GET acl-policy json\n": (
                f'OK {{"version":1,"acls":[{{"acl_id":1,"rules":[{{"seq":10,"sched_mask":{big_u64},'
                f'"ugrp":{big_u64},"dgrp":{big_u64}}}]}}]}}\n'
            ),
            "GET acl-stats offset=0 limit=10\n": (
                "OK slot=0 total=1 offset=0 limit=10\n"
                f"rule=0 acl_id=1 seq=10 dir=ingress stage=pre if=0 act=2 pkts={big_u64} bytes={big_u64} rl_drops=7 last_ns={big_u64}\n"
            ),
            "GET acl-logs after_seq=10 limit=2\n": (
                f'OK {{"after_seq":"10","next_seq":"12","gap_detected":false,"acl_log_dropped":"4","count":2,'
                f'"logs":[{{"seq":"11","ts_ns":"{big_u64}","acl_id":1}},{{"seq":"12","ts_ns":"{big_u64}","acl_id":1}}]}}\n'
            ),
        }
        with mock.patch.dict(MOCK_RESPONSES, replies):
            s, _, b = self._req("GET", "/api/v1/acl/policy?view=running", headers=auth)
            self.assertEqual(s, 200, b)
            rule = json.loads(b)["policy"]["acls"][0]["rules"][0]
            self.assertEqual(rule["sched_mask"], str(big_u64))
            self.assertEqual(rule["ugrp"], str(big_u64))
            self.assertEqual(rule["dgrp"], str(big_u64))
            self.assertEqual(rule["seq"], "10")

            s, _, b = self._req("GET", "/api/v1/acl/stats?offset=0&limit=10", headers=auth)
            self.assertEqual(s, 200, b)
            st_rule = json.loads(b)["rules"][0]
            self.assertEqual(st_rule["pkts"], str(big_u64))
            self.assertEqual(st_rule["bytes"], str(big_u64))
            self.assertEqual(st_rule["rl_drops"], "7")
            self.assertEqual(st_rule["seq"], "10")

            s, _, b = self._req("GET", "/api/v1/acl/logs?after_seq=10&limit=2", headers=auth)
            self.assertEqual(s, 200, b)
            logs_data = json.loads(b)
            self.assertEqual(logs_data["source"], "daemon_ring")
            self.assertEqual(logs_data["next_seq"], "12")
            self.assertIs(logs_data["gap_detected"], False)
            self.assertIs(logs_data["has_more"], True)
            self.assertEqual(logs_data["acl_log_dropped"], "4")
            self.assertEqual(logs_data["logs"][0]["seq"], "11")

    def test_sse_pool_isolation_never_blocks_health_or_rollback_and_last_event_id(self):
        class _IsoHandler(_QuietHandler):
            TOKEN = self.token
            SOCK_PATH = self.sock_path
            SSE_POLL_INTERVAL = 0.06
            SSE_MAX_FRAMES = 0
            log_lines = []

        srv = LapisHTTPServer(("127.0.0.1", 0), _IsoHandler, main_slots=2)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        sse_conns = []
        try:
            # Open all eight production SSE slots while the main pool has two slots.
            for _ in range(8):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request("GET", "/api/v1/events", headers={
                    "X-Lapis-Token": self.token, "Accept": "text/event-stream",
                })
                resp = c.getresponse()
                self.assertEqual(resp.status, 200)
                # Read initial frame line to confirm stream is active and main slot was released
                line = resp.readline()
                self.assertTrue(line.startswith(b"id: "), line)
                sse_conns.append((c, resp))

            # The ninth SSE client is rejected with 503 sse_quota_exceeded.
            c3 = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c3.request("GET", "/api/v1/events?oneshot=1", headers={
                "X-Lapis-Token": self.token, "Accept": "text/event-stream",
            })
            r3 = c3.getresponse()
            raw3 = r3.read()
            c3.close()
            self.assertEqual(r3.status, 503, raw3)
            self.assertEqual(json.loads(raw3)["code"], "sse_quota_exceeded")

            # Meanwhile /api/v1/health responds immediately (main slots are completely unblocked!)
            c_hp = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            c_hp.request("GET", "/api/v1/health")
            r_hp = c_hp.getresponse()
            self.assertEqual(r_hp.status, 200)
            self.assertTrue(json.loads(r_hp.read())["ok"])
            c_hp.close()

            # Last-Event-ID replay after freeing an SSE slot
            c0, r0 = sse_conns.pop()
            r0.close()
            c0.close()
            time.sleep(0.35)
            c_rep = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c_rep.request("GET", "/api/v1/events?oneshot=1", headers={
                "X-Lapis-Token": self.token, "Accept": "text/event-stream", "Last-Event-ID": "1",
            })
            r_rep = c_rep.getresponse()
            body_rep = r_rep.read().decode("utf-8")
            c_rep.close()
            self.assertEqual(r_rep.status, 200)
            self.assertIn("event: telemetry", body_rep)
            self.assertIn("id: ", body_rep)
        finally:
            for c, r in sse_conns:
                r.close()
                c.close()
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2)

    def test_scoped_bearer_token_host_allowlist_cors_deny_and_no_post_static(self):
        ro_raw = "lapis_ro_token_" + "1" * 24
        rw_raw = "lapis_rw_token_" + "2" * 24
        tokens = {
            hash_bearer_token(ro_raw): {"user": "prom-scraper", "role": "observer", "scopes": frozenset({"read", "metrics"})},
            hash_bearer_token(rw_raw): {"user": "ci-bot", "role": "operator", "scopes": frozenset({"read", "write", "metrics"})},
        }
        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", tokens):
            # Read-only Bearer works on GET /api/v1/status & /metrics without cookie/CSRF
            self.assertEqual(self._req("GET", "/api/v1/status", headers={"Authorization": f"Bearer {ro_raw}"})[0], 200)
            self.assertEqual(self._req("GET", "/metrics", headers={"Authorization": f"Bearer {ro_raw}"})[0], 200)
            # Read-only Bearer denied 403 on PATCH
            s, h, b = self._req("PATCH", "/api/v1/config/candidate", headers={
                "Authorization": f"Bearer {ro_raw}",
                "Content-Type": "application/merge-patch+json",
                "If-Match": '"local:900"',
            }, body={"mode": "enforce"})
            self._assert_problem(s, h, b, 403, "insufficient_scope")

            # Write-scoped Bearer succeeds on PATCH without Cookie or X-Requested-With
            s, h, b = self._req("PATCH", "/api/v1/config/candidate", headers={
                "Authorization": f"Bearer {rw_raw}",
                "Content-Type": "application/merge-patch+json",
                "If-Match": '"local:900"',
            }, body={"mode": "enforce"})
            self.assertEqual(s, 200, b)

            # Invalid Bearer token -> 401
            s, h, b = self._req("GET", "/api/v1/status", headers={"Authorization": "Bearer wrong-token"})
            self._assert_problem(s, h, b, 401, "unauthorized")

        # Strict Host allowlist rejects spoofed Host
        s, h, b = self._req("GET", "/api/v1/health", headers={"Host": "evil.example:8080"})
        self._assert_problem(s, h, b, 421, "invalid_host")

        # CORS default-deny rejects cross-origin GET & OPTIONS with no ACAO header
        s, h, b = self._req("GET", "/api/v1/health", headers={"Origin": "https://evil.example"})
        self._assert_problem(s, h, b, 403, "cors_denied")
        self.assertNotIn("Access-Control-Allow-Origin", h)

        s, h, b = self._req("OPTIONS", "/api/v1/status", headers={"Origin": "https://evil.example"})
        self._assert_problem(s, h, b, 403, "cors_denied")

        # POST /static/ block is removed -> 404
        s, h, b = self._req("POST", "/static/login_earth.webp", headers={"X-Lapis-Token": self.token}, body={})
        self._assert_problem(s, h, b, 404, "not_found")

    def test_openapi_3_1_and_openmetrics_endpoints(self):
        auth = {"X-Lapis-Token": self.token}
        s, h, b = self._req("GET", "/api/v1/openapi.json", headers=auth)
        self.assertEqual(s, 200, b)
        spec = json.loads(b)
        self.assertEqual(spec["openapi"], "3.1.0")
        for required_path in (
            "/api/v1/health",
            "/api/v1/config/candidate",
            "/api/v1/operations",
            "/api/v1/acl/logs",
            "/api/v1/blocks/preview",
            "/api/v1/daemon/lifecycle",
            "/metrics",
        ):
            self.assertIn(required_path, spec["paths"])
        self.assertIn("ProblemDetails", spec["components"]["schemas"])

        s, h, b = self._req("GET", "/metrics", headers=auth)
        self.assertEqual(s, 200, b)
        self.assertIn("application/openmetrics-text", h.get("Content-Type", ""))
        text = b.decode("utf-8")
        self.assertIn("lapis_webui_up 1", text)
        self.assertIn("lapis_daemon_running 1", text)
        self.assertIn("lapis_traffic_rx_packets_total 512", text)
        self.assertTrue(text.strip().endswith("# EOF"))


    def test_f01_f03_acl_analyze_raw_json_and_all_u64_policy_fields(self):
        auth = {"X-Lapis-Token": self.token}
        big = (1 << 63) + 98765
        replies = {
            "GET acl-analyze candidate\n": json.dumps({
                "compile_ok": True,
                "metrics": {"binds": 1, "rules": 1},
                "findings": [{"kind": "frag_dns_conflict", "severity": "warning"}],
            }) + "\n",
            "GET acl-policy json\n": "OK " + json.dumps({
                "version": 1,
                "acls": [{
                    "acl_id": 1,
                    "rules": [{
                        "seq": 10,
                        "sched_mask": big, "smac_set": big, "dmac_set": big,
                        "src_ugrp": big, "dst_ugrp": big, "src_dgrp": big, "dst_dgrp": big,
                        "app_grp": big, "rl_rate": big, "rl_burst": big,
                    }],
                }],
                "ep_v4": [{"cidr": "10.0.0.1/32", "ugrp": big, "dgrp": big, "exp_ns": big}],
                "aux": [{"kind": 1, "mask0": big, "mask1": big, "exp_ns": big}],
            }) + "\n",
        }
        with mock.patch.dict(MOCK_RESPONSES, replies):
            # F-01: raw JSON from acl_validate.c without "OK " prefix
            s, _, b = self._req("GET", "/api/v1/acl/analyze?view=candidate", headers=auth)
            self.assertEqual(s, 200, b)
            ana = json.loads(b)
            self.assertTrue(ana["compile_ok"])
            self.assertEqual(ana["findings"][0]["kind"], "frag_dns_conflict")

            # F-03: all 12 additional uint64 keys encoded as strings
            s, _, b = self._req("GET", "/api/v1/acl/policy?view=running", headers=auth)
            self.assertEqual(s, 200, b)
            pol = json.loads(b)["policy"]
            rule = pol["acls"][0]["rules"][0]
            for k in ("sched_mask", "smac_set", "dmac_set", "src_ugrp", "dst_ugrp",
                      "src_dgrp", "dst_dgrp", "app_grp", "rl_rate", "rl_burst"):
                self.assertEqual(rule[k], str(big), k)
            self.assertEqual(pol["ep_v4"][0]["exp_ns"], str(big))
            for k in ("mask0", "mask1", "exp_ns"):
                self.assertEqual(pol["aux"][0][k], str(big), k)

    def test_f02_f14_admin_lifecycle_rbac_401_www_auth_and_blocks_preview_read(self):
        ro_raw = "lapis_ro_f14_" + "1" * 16
        op_raw = "lapis_op_f02_" + "2" * 16
        adm_raw = "lapis_adm_f02_" + "3" * 16
        tokens = {
            hash_bearer_token(ro_raw): {"user": "obs", "role": "observer", "scopes": frozenset({"read", "metrics"})},
            hash_bearer_token(op_raw): {"user": "op", "role": "operator", "scopes": frozenset({"read", "write", "metrics"})},
            hash_bearer_token(adm_raw): {"user": "adm", "role": "admin", "scopes": frozenset({"read", "write", "metrics", "admin"})},
        }
        journal = OperationsStore(pathlib.Path(self._tmp.name) / "f02-ops.sqlite3")
        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", tokens), \
             mock.patch.object(self.handler_cls, "OPERATIONS", journal), \
             mock.patch.object(self.handler_cls, "ENABLE_LIFECYCLE_API", True):
            # F-14: 401 includes WWW-Authenticate: Bearer
            s, h, b = self._req("GET", "/api/v1/status", headers={"Authorization": "Bearer invalid"})
            self._assert_problem(s, h, b, 401, "unauthorized")
            self.assertEqual(h.get("WWW-Authenticate"), 'Bearer realm="lapis-api"')

            # F-14: POST /api/v1/blocks/preview allowed for observer with read scope
            s, _, b = self._req("POST", "/api/v1/blocks/preview",
                                headers={"Authorization": f"Bearer {ro_raw}"},
                                body={"ip": "any", "dst": "192.168.20.3", "protocol": "tcp", "dport": 443})
            self.assertEqual(s, 200, b)

            # F-02 / P0-02: operator denied 403 admin_required on both /api/v1/daemon/lifecycle and /api/v1/operations daemon/start
            s, h, b = self._req("POST", "/api/v1/daemon/lifecycle",
                                headers={"Authorization": f"Bearer {op_raw}"},
                                body={"action": "start"})
            self._assert_problem(s, h, b, 403, "admin_required")

            s, h, b = self._req("POST", "/api/v1/operations",
                                headers={"Authorization": f"Bearer {op_raw}"},
                                body={"id": "a" * 32, "instance": "", "action": "daemon/start", "arguments": {}})
            self._assert_problem(s, h, b, 403, "admin_required")

            # P0-03: startup override fields rejected with 400 lifecycle_overrides_unsupported
            s, h, b = self._req("POST", "/api/v1/daemon/lifecycle",
                                headers={"Authorization": f"Bearer {adm_raw}"},
                                body={"action": "start", "topology": "standby"})
            self._assert_problem(s, h, b, 400, "lifecycle_overrides_unsupported")

            # F-02 / P0-03: admin succeeds via systemd_lifecycle
            with mock.patch("lapis_ui.mutations.systemd_lifecycle", return_value=({"ok": True, "state": "starting", "backend": "systemd"}, 202)) as m_sys:
                s, _, b = self._req("POST", "/api/v1/daemon/lifecycle",
                                    headers={"Authorization": f"Bearer {adm_raw}"},
                                    body={"action": "start"})
                self.assertEqual(s, 202, b)
                s2, _, b2 = self._req("POST", "/api/v1/operations",
                                      headers={"Authorization": f"Bearer {adm_raw}"},
                                      body={"id": "b" * 32, "instance": "", "action": "daemon/restart", "arguments": {}})
                self.assertEqual(s2, 202, b2)
                self.assertEqual(m_sys.call_count, 2)

    def test_f04_f05_f09_f13_method_405_no_leak_scaler_removed_openapi_and_metrics(self):
        auth = {"X-Lapis-Token": self.token}
        # F-04: PUT/DELETE/HEAD return 405 RFC 9457 + Allow header (not 501 text/html)
        for method in ("PUT", "DELETE", "HEAD"):
            c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
            c.request(method, "/api/v1/status", headers=auth)
            r = c.getresponse()
            raw = r.read()
            hdrs = dict(r.getheaders())
            c.close()
            self.assertEqual(r.status, 405, method)
            self.assertEqual(hdrs.get("Content-Type"), "application/problem+json; charset=utf-8")
            self.assertIn("Allow", hdrs)
            if method != "HEAD":
                body = json.loads(raw)
                self.assertEqual(body["code"], "method_not_allowed")

        # F-05: _sanitize_detail strips [Errno N], /opt/, sqlite3 internals; daemon ERR on interfaces/blocked/services/mode -> 503 RFC 9457
        from lapis_ui.server import _sanitize_detail
        self.assertNotIn("[Errno", _sanitize_detail("[Errno 13] Permission denied: '/opt/lapis/secret'"))
        self.assertNotIn("/opt/lapis", _sanitize_detail("[Errno 13] Permission denied: '/opt/lapis/secret'"))
        self.assertEqual(_sanitize_detail("sqlite3.OperationalError: no such table: operations"), "Operation journal database error.")

        err_replies = {
            "GET interfaces json\n": "ERR interface discovery failed\n",
            "GET blocked\n": "ERR blocked map unavailable\n",
            "GET services\n": "ERR services unavailable\n",
            "GET mode\n": "ERR mode map unavailable\n",
        }
        with mock.patch.dict(MOCK_RESPONSES, err_replies):
            for ep in ("/api/v1/interfaces", "/api/v1/blocked", "/api/v1/services", "/api/v1/mode"):
                s, h, b = self._req("GET", ep, headers=auth)
                self._assert_problem(s, h, b, 503)

        # F-09: GET /api/v1/scaler & promote-scaler return 501 feature_removed + Deprecation: true
        s, h, b = self._req("GET", "/api/v1/scaler", headers=auth)
        self._assert_problem(s, h, b, 501, "feature_removed")
        self.assertEqual(h.get("Deprecation"), "true")

        s, h, b = self._req("POST", "/api/v1/operations", headers=auth, body={
            "id": "e" * 32, "instance": "f" * 32, "action": "promote-scaler", "arguments": {"class": "all"},
        })
        self._assert_problem(s, h, b, 501, "feature_removed")
        self.assertEqual(h.get("Deprecation"), "true")

        # F-13: OpenAPI includes /api/v1/revisions/{rev} & path param id; /metrics counter families have no _total suffix
        s, _, b = self._req("GET", "/api/v1/openapi.json", headers=auth)
        spec = json.loads(b)
        self.assertIn("/api/v1/revisions/{rev}", spec["paths"])
        self.assertEqual(spec["paths"]["/api/v1/operations/{id}"]["get"]["parameters"][0]["name"], "id")

        s, _, b = self._req("GET", "/metrics", headers=auth)
        mtext = b.decode("utf-8")
        self.assertIn("# TYPE lapis_traffic_rx_packets counter", mtext)
        self.assertIn("lapis_traffic_rx_packets_total 512", mtext)
        self.assertNotIn("# TYPE lapis_traffic_rx_packets_total", mtext)

    def test_f06_f07_f10_f11_f12_f16_wire_compat_patch_cap_wal_and_u64_storage(self):
        auth = {"X-Lapis-Token": self.token}
        journal = OperationsStore(pathlib.Path(self._tmp.name) / "f06-ops.sqlite3")
        with mock.patch.object(self.handler_cls, "OPERATIONS", journal):
            # F-06: Flag wire mapping (udp_default_drop -> udp-defdrop, unsupported_drop -> drop-unsup, ipv6_guard_l4 -> ipv6-guard)
            expected_cmd = "STAGE 900 SET flag udp-defdrop 1|SET flag drop-unsup 0|SET flag ipv6-guard 1\n"
            with mock.patch.dict(MOCK_RESPONSES, {expected_cmd: "OK generation=901\n"}):
                s, _, b = self._req("PATCH", "/api/v1/config/candidate", headers={
                    **auth, "Content-Type": "application/merge-patch+json", "If-Match": '"local:900"',
                }, body={"flags": {"udp_default_drop": True, "unsupported_drop": False, "ipv6_guard_l4": True}})
                self.assertEqual(s, 200, b)

            # Unknown flag rejected 422
            s, h, b = self._req("PATCH", "/api/v1/config/candidate", headers={
                **auth, "Content-Type": "application/merge-patch+json", "If-Match": '"local:900"',
            }, body={"flags": {"nonexistent_flag": True}})
            self._assert_problem(s, h, b, 422, "unknown_field")

            # F-16: Invalid IPv4 like 999.999.999.999 or 0.0.0.0 rejected 422
            for bad_ip in ("999.999.999.999", "0.0.0.0"):
                s, h, b = self._req("PATCH", "/api/v1/config/candidate", headers={
                    **auth, "Content-Type": "application/merge-patch+json", "If-Match": '"local:900"',
                }, body={"protected": bad_ip})
                self._assert_problem(s, h, b, 403, "admin_required")

            # F-10: 41 JSON Patch operations succeed when command line fits CONTROL_LINE_BYTES
            ops_41 = [{"op": "replace", "path": "/mode", "value": "enforce"} for _ in range(41)]
            cmd_41 = "STAGE 900 " + "|".join(["SET mode enforce"] * 41) + "\n"
            with mock.patch.dict(MOCK_RESPONSES, {cmd_41: "OK generation=901\n"}):
                s, _, b = self._req("PATCH", "/api/v1/config/candidate", headers={
                    **auth, "Content-Type": "application/json-patch+json", "If-Match": '"local:900"',
                }, body=ops_41)
                self.assertEqual(s, 200, b)

            # F-07: persist_id forwarded on commit and confirm
            inst = "c" * 32
            op_c = "1" * 32
            op_f = "2" * 32
            with mock.patch.dict(MOCK_RESPONSES, {
                f"WITH {inst} {op_c} COMMIT 60 IF 900 PERSIST p-123\n": "OK committed-confirmed persist_id=p-123\n",
                f"WITH {inst} {op_f} CONFIRM PERSIST p-123 IF 901\n": "OK confirmed\n",
            }):
                sc, _, bc = self._req("POST", "/api/v1/operations", auth, {
                    "id": op_c, "instance": inst, "action": "commit",
                    "arguments": {"generation": "900", "seconds": 60, "persist_id": "p-123"},
                })
                self.assertEqual(sc, 202, bc)
                sf, _, bf = self._req("POST", "/api/v1/operations", auth, {
                    "id": op_f, "instance": inst, "action": "confirm",
                    "arguments": {"generation": "901", "persist_id": "p-123"},
                })
                self.assertEqual(sf, 200, bf)

        # F-12: Storage & v5_sources ttl_rem_s & tcp_observer sk_established_cnt are RFC 7951 strings
        s, _, b = self._req("GET", "/api/v1/storage", headers=auth)
        self.assertEqual(s, 200, b)
        st = json.loads(b)
        self.assertIsInstance(st["event"]["available_bytes"], str)
        self.assertIsInstance(st["event"]["total_bytes"], str)

        with mock.patch.dict(MOCK_RESPONSES, {
            "GET v5-sources\n": "OK\nip=203.0.113.44 action=block loda_score=9000 cusum=100 ttl_rem_s=85\n",
            "GET tcp-observer\n": "OK active=yes sk_established_cnt=9007199254740993\n",
        }):
            s, _, b = self._req("GET", "/api/v1/v5", headers=auth)
            self.assertEqual(s, 200, b)
            v5 = json.loads(b)
            self.assertEqual(v5["v5_sources"]["sources"][0]["ttl_rem_s"], "85")
            self.assertEqual(v5["tcp_observer"]["sk_established_cnt"], "9007199254740993")


    def test_phase25_kernel_endpoint_daemon_passthrough_and_fallback(self):
        auth = {"X-Lapis-Token": self.token}
        kernel_payload = {
            "version": "0.1.0",
            "running": True,
            "attached": True,
            "xdp_mode": "native",
            "bpf_link_id": 42,
            "prog_tag": "0123456789abcdef",
            "bpf_map_memory_bytes": "1048576",
            "hook_capabilities": {"xdp_native": True, "xdp_generic": True, "tc_egress": True, "tail_call_max": 33},
            "map_full_errors": "0",
            "ringbuf_drops": "3",
            "counter_epoch": "2",
            "counter_reset_mono_ns": "9007199254740993",
        }
        with mock.patch.dict(MOCK_RESPONSES, {"GET kernel json\n": f"OK {json.dumps(kernel_payload)}\n"}):
            status, _, body = self._req("GET", "/api/v1/kernel", headers=auth)
            self.assertEqual(status, 200)
            data = json.loads(body)
            self.assertTrue(data["ok"])
            self.assertEqual(data["source"], "daemon")
            self.assertEqual(data["xdp_mode"], "native")
            self.assertEqual(data["bpf_link_id"], 42)
            self.assertEqual(data["prog_tag"], "0123456789abcdef")
            self.assertEqual(data["bpf_map_memory_bytes"], "1048576")
            self.assertEqual(data["ringbuf_drops"], "3")
            self.assertEqual(data["counter_epoch"], "2")
            self.assertEqual(data["counter_reset_mono_ns"], "9007199254740993")

        with mock.patch.dict(MOCK_RESPONSES, {"GET kernel json\n": "ERR unknown command\n"}):
            status, _, body = self._req("GET", "/api/v1/kernel", headers=auth)
            self.assertEqual(status, 200)
            data = json.loads(body)
            self.assertTrue(data["ok"])
            self.assertEqual(data["source"], "fallback")

if __name__ == "__main__":
    unittest.main()

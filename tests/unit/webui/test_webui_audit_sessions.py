# SPDX-License-Identifier: BSD-2-Clause
"""Exercise audit ingestion, exports, and session revocation over HTTP."""

import csv
import io
import json
from pathlib import Path
import unittest
from unittest import mock

from tests.unit.webui.helpers import WebUITestMixin, web_server
from lapis_ui.auth import hash_bearer_token
from lapis_ui.daemon_client import password_hash
from lapis_ui.operations import OperationsStore, now_ms


class WebUIAuditSessionTests(WebUITestMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.admin = {"Authorization": "Bearer fixture-admin"}
        self.observer = {"Authorization": "Bearer fixture-observer"}
        self.restricted = {"Authorization": "Bearer fixture-admin-read"}
        tokens = {
            hash_bearer_token("fixture-admin"): {"role": "admin", "scopes": ["admin"], "user": "auditor"},
            hash_bearer_token("fixture-observer"): {"role": "observer", "scopes": ["read"], "user": "observer"},
            hash_bearer_token("fixture-admin-read"): {"role": "admin", "scopes": ["read"], "user": "reader"},
        }
        patch = mock.patch.multiple(self.handler_cls, BEARER_TOKENS=tokens, sessions={})
        patch.start()
        self.addCleanup(patch.stop)

    def _assert_problem(self, response, expected_status, code):
        status, headers, body = response
        self.assertEqual(status, expected_status, body)
        self.assertEqual(headers["Content-Type"], "application/problem+json; charset=utf-8")
        problem = json.loads(body)
        self.assertEqual((problem["status"], problem["code"]), (status, code))
        self.assertEqual(problem["type"], f"urn:lapis:problem:{code}")
        self.assertEqual(problem["correlation_id"], headers["X-Correlation-Id"])
        return problem

    def test_audit_ingest_filters_keyset_and_json_csv_exports(self):
        root = Path(self._tmp.name)
        telemetry = root / "audit-test-events.jsonl"
        audit = root / "audit-test-daemon.jsonl"
        self.handler_cls.OPERATIONS = store = OperationsStore(root / "audit-test.sqlite")
        stamp = now_ms() - 1000
        operation_id = "a" * 32
        audit.write_text("\n".join(map(json.dumps, [
            {"t": 1, "wall_ms": stamp, "action": "stage", "result": "accepted", "detail": "private detail"},
            {"t": 2, "wall_ms": stamp, "action": "stage", "result": "accepted", "operation_id": operation_id},
            {"t": 3, "wall_ms": stamp + 1, "action": "commit", "result": "rejected"},
            {"t": 4, "action": "=42", "result": "<b>audit marker</b>", "token": "private token"},
        ])) + "\n")
        telemetry.write_text(json.dumps({"t": 6, "wall_ms": stamp, "ev": "start", "action": "stage"}) + "\n")
        store.ingest(str(telemetry), str(audit))
        store.ingest(str(telemetry), str(audit))

        status, headers, raw = self._req("GET", "/api/v1/audit?limit=1&action=stage", self.admin)
        self.assertEqual(status, 200, raw)
        page = json.loads(raw)
        self.assertEqual(len(page["items"]), 1)
        self.assertTrue(page["next_cursor"])
        next_url = headers["Link"].split(">;", 1)[0][1:]
        status, _, raw = self._req("GET", next_url, self.admin)
        self.assertEqual(status, 200, raw)
        second = json.loads(raw)
        self.assertIsNone(second["next_cursor"])
        self.assertNotEqual(page["items"][0]["id"], second["items"][0]["id"])
        self.assertEqual(second["items"][0]["action"], "stage")

        url = f"/api/v1/audit?format=json&operation_id={operation_id}&since_ms={stamp}&until_ms={stamp}&result=accepted"
        status, headers, raw = self._req("GET", url, self.admin)
        self.assertEqual(status, 200, raw)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(headers["Content-Disposition"], 'attachment; filename="lapis-audit.json"')
        self.assertEqual([item["operation_id"] for item in json.loads(raw)["items"]], [operation_id])

        status, headers, raw = self._req("GET", "/api/v1/audit?format=csv&limit=1", self.admin)
        self.assertEqual(status, 200, raw)
        self.assertIn("format=csv", headers["Link"])
        self.assertEqual(headers["Content-Type"], "text/csv; charset=utf-8")
        self.assertEqual(headers["Content-Disposition"], 'attachment; filename="lapis-audit.csv"')
        csv_row, = csv.DictReader(io.StringIO(raw.decode()))
        self.assertEqual((csv_row["action"], csv_row["result"], csv_row["wall_ms"]), ("'=42", "<b>audit marker</b>", ""))

        _, _, raw = self._req("GET", "/api/v1/audit", self.admin)
        self.assertEqual(len(json.loads(raw)["items"]), 4)
        self.assertNotIn(b"private", raw)
        self.assertEqual(self._req("POST", "/api/v1/audit", self.admin, {})[0], 404)

    def test_audit_rbac_validation_and_unavailable_index(self):
        self._assert_problem(self._req("GET", "/api/v1/audit"), 401, "unauthorized")
        for headers in (self.observer, self.restricted, {"X-Lapis-Token": self.token}):
            self._assert_problem(self._req("GET", "/api/v1/audit?format=csv", headers), 403, "admin_required")
        for query in ("limit=0", "limit=501", "limit=1&limit=2", "cursor=bad", "action=",
                      "since_ms=3&until_ms=2", "operation_id=bad", "format=html", "unknown=marker"):
            with self.subTest(query=query):
                response = self._req("GET", "/api/v1/audit?" + query, self.admin)
                self._assert_problem(response, 400, "invalid_query")
                self.assertNotIn(b"marker", response[2])
        self._assert_problem(self._req("GET", "/api/v1/audit", self.admin), 503, "audit_unavailable")
        missing_path = Path(self._tmp.name) / "missing-audit-db" / "gone.sqlite"
        missing_store = OperationsStore(missing_path)
        missing_path.unlink()
        with mock.patch.object(self.handler_cls, "OPERATIONS", missing_store):
            self._assert_problem(self._req("GET", "/api/v1/audit", self.admin), 503, "audit_unavailable")

    def test_admin_revokes_a_real_session_and_next_request_is_denied(self):
        salt = "ab" * 16
        password = "fixture-only-password"
        credential = {"username": "admin", "role": "admin", "salt": salt, "hash": password_hash(password, salt)}
        credentials = {**credential, "users": [{**credential, "username": "operator", "role": "operator"}]}
        with mock.patch.object(self.handler_cls, "ADMIN", credentials):
            def login(user, cookie=None):
                headers = {"X-Requested-With": "lapis-webui", **({"Cookie": cookie} if cookie else {})}
                status, response, body = self._req(
                    "POST", "/api/v1/auth/login", headers, {"username": user, "password": password},
                )
                self.assertEqual(status, 200, body)
                return response["Set-Cookie"].split(";")[0]

            fixed = "lapis_session=preexisting-browser-value"
            first = login("operator", fixed)
            operator = login("operator", first)
            admin_cookie = login("admin")
        self.assertNotEqual(first, fixed)
        self.assertNotEqual(operator, first)
        for invalid in (fixed, first):
            self._assert_problem(self._req("GET", "/api/v1/status", {"Cookie": invalid}), 401, "unauthorized")
        self.assertEqual(self._req("GET", "/api/v1/status", {"Cookie": operator})[0], 200)

        path = "/api/v1/auth/sessions"
        status, _, raw = self._req("GET", path, {"Cookie": admin_cookie})
        self.assertEqual(status, 200)
        sessions = {item["user"]: item for item in json.loads(raw)["sessions"]}
        session_id = sessions["operator"]["id"]
        self.assertNotIn(operator.split("=", 1)[1].encode(), raw)
        self.assertTrue(sessions["admin"]["current"])
        self.assertFalse(sessions["operator"]["current"])
        self._assert_problem(self._req("GET", "/api/v1/status", {"Cookie": f"lapis_session={session_id}"}), 401, "unauthorized")
        for headers in (self.observer, self.restricted):
            self._assert_problem(self._req("GET", path, headers), 403, "admin_required")
            self._assert_problem(self._req("POST", path + "/revoke", headers, {"id": session_id}),
                                 403, "admin_required")
        self._assert_problem(self._req("POST", path + "/revoke", {"Cookie": admin_cookie}, {"id": session_id}),
                             403, "csrf_failed")
        headers = {"Cookie": admin_cookie, "X-Requested-With": "lapis-webui"}
        self.assertEqual(self._req("POST", path + "/revoke", headers, {"id": session_id})[0], 200)
        self._assert_problem(self._req("GET", "/api/v1/status", {"Cookie": operator}), 401, "unauthorized")
        self._assert_problem(self._req("POST", path + "/revoke", self.admin, {"id": session_id}),
                             404, "session_not_found")
        self.assertEqual(self._req("GET", "/api/v1/status", headers)[0], 200)

    def test_login_brute_force_is_rate_limited(self):
        with mock.patch.object(web_server, "LOGIN_ATTEMPTS", 3):
            for _ in range(3):
                self._assert_problem(self._req("POST", "/api/v1/auth/login", body={"token": "incorrect"}),
                                     401, "invalid_credentials")
            response = self._req("POST", "/api/v1/auth/login", body={"token": self.token})
            self._assert_problem(response, 429, "rate_limited")
            self.assertGreaterEqual(int(response[1]["Retry-After"]), 1)
            self.assertNotIn("Set-Cookie", response[1])

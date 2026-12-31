# SPDX-License-Identifier: BSD-2-Clause
"""Authentication, session, RBAC, CSRF, Tailscale header trust, and security tests for WebUI."""

import http.client
import json
import pathlib
import re
import socket
import threading
import unittest
from unittest import mock

try:
    from .helpers import MOCK_RESPONSES, WebUITestMixin, lapis_webui, web_server
except ImportError:
    from helpers import MOCK_RESPONSES, WebUITestMixin, lapis_webui, web_server


class TestWebUIAuth(WebUITestMixin, unittest.TestCase):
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
        s, h, _ = self._req("POST", "/api/v1/auth/login", body={"username": "admin", "password": "admin"})
        self.assertEqual(s, 401)
        self.assertNotIn("Set-Cookie", h)
        s, _, _ = self._req("POST", "/api/v1/auth/login", body={"token": "bad"})
        self.assertEqual(s, 401)
        s, h, b = self._req("POST", "/api/v1/auth/login", body={"token": self.token})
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

        self.assertEqual(self._req("POST", "/api/v1/auth/logout", headers={"Cookie": cookie}, body={})[0], 403)
        auth = {"Cookie": cookie, "X-Requested-With": "lapis-webui"}
        s, h, _ = self._req("POST", "/api/v1/auth/logout", headers=auth, body={})
        self.assertEqual(s, 200)
        self.assertIn("Max-Age=0", h.get("Set-Cookie", ""))
        self.assertEqual(self._req("GET", "/api/v1/config", headers=auth)[0], 401)
        self.assertEqual(self._req("GET", "/api/v1/config", headers={"Cookie": f"lapis_session={self.token}"})[0], 401)
        self.assertEqual(self._req("POST", "/api/v1/auth/login", body={"token": "\ud800"})[0], 401)

    def test_csrf_and_payload_cap(self):
        s, h, _ = self._req(
            "POST",
            "/api/v1/operations",
            headers={"X-Lapis-Token": self.token, "Sec-Fetch-Site": "cross-site"},
            body={},
        )
        self.assertEqual(s, 403)
        self.assertEqual(h.get("Connection"), "close")

        s, h, _ = self._req(
            "POST",
            "/api/v1/operations",
            headers={"X-Lapis-Token": self.token, "Origin": "http://evil.example", "Host": f"127.0.0.1:{self.port}"},
            body={},
        )
        self.assertEqual(s, 403)
        self.assertEqual(h.get("Connection"), "close")

        s, h, _ = self._req(
            "POST",
            "/api/v1/operations",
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
                status, _, _ = self._req("POST", "/api/v1/operations", {**auth, "Content-Length": declared}, b"{}")
                self.assertEqual(status, 400)
        request = (
            f"POST /api/v1/operations HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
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
        status, _, _ = self._req("POST", "/api/v1/operations", auth, nested)
        self.assertEqual(status, 400)
        self.assertEqual(len(self.daemon.seen_cmds), count)

    def test_password_login_and_throttling(self):
        old_admin = self.handler_cls.ADMIN
        salt = "12" * 16
        password = "A long test password"
        self.handler_cls.ADMIN = {"username": "admin", "salt": salt,
                                  "hash": lapis_webui.password_hash(password, salt)}
        try:
            self.assertEqual(self._req("POST", "/api/v1/auth/login", body={"username":"admin", "password":"admin"})[0], 401)
            self.assertEqual(self._req("POST", "/api/v1/auth/login", body={"username":"admin", "password":"wrong"})[0], 401)
            s, headers, _ = self._req("POST", "/api/v1/auth/login", body={"username":"admin", "password":password})
            self.assertEqual(s, 200)
            cookie = headers["Set-Cookie"].split(";")[0]
            self.assertEqual(self._req("GET", "/api/v1/config", headers={"Cookie":cookie})[0], 200)
            self.assertNotIn(password, headers["Set-Cookie"])
            self.handler_cls.login_attempts[("ip", "127.0.0.1")] = [lapis_webui.time.monotonic()] * 10
            self.assertEqual(self._req("POST", "/api/v1/auth/login", body={"username":"admin", "password":password})[0], 429)
        finally:
            self.handler_cls.ADMIN = old_admin

    def test_busy_login_does_not_reserve_an_attempt_with_proxy_headers(self):
        body = {"token": self.token}
        forged = {"Tailscale-User-Login": "admin@example.com", "X-Forwarded-For": "203.0.113.12"}
        peer = ("ip", "127.0.0.1")
        worker = mock.Mock(wraps=threading.BoundedSemaphore(0))
        with mock.patch.object(self.handler_cls, "login_worker", worker), \
                mock.patch.object(self.handler_cls, "TRUST_TAILSCALE_SERVE", False):
            self.handler_cls.login_attempts[peer] = [lapis_webui.time.monotonic()] * 10
            self.assertEqual(self._req("POST", "/api/v1/auth/login", headers=forged, body=body)[0], 503)
            worker.acquire.assert_called_once_with(blocking=False)
            self.assertEqual(len(self.handler_cls.login_attempts[peer]), 10)
            self.handler_cls.login_attempts.clear()
            worker.reset_mock()
            status, headers, _ = self._req("POST", "/api/v1/auth/login", body=body)
            self.assertEqual((status, headers["Retry-After"]), (503, "1"))
            worker.acquire.assert_called_once_with(blocking=False)
            self.assertNotIn(peer, self.handler_cls.login_attempts)

    def test_trusted_serve_logins_use_separate_throttle_and_inflight_keys(self):
        body = {"token": self.token}
        alice = {"Tailscale-User-Login": "Alice@Example.COM"}
        bob = {"Tailscale-User-Login": "bob@example.com"}
        key = ("127.0.0.1", "alice@example.com")
        with mock.patch.object(self.handler_cls, "TRUST_TAILSCALE_SERVE", True), \
                mock.patch.object(self.handler_cls, "login_inflight", {key}):
            self.assertEqual(self._req("POST", "/api/v1/auth/login", headers=alice, body=body)[0], 503)
            self.assertEqual(self._req("POST", "/api/v1/auth/login", headers=bob, body=body)[0], 200)
            self.handler_cls.login_inflight.remove(key)
            self.handler_cls.login_attempts[key] = [lapis_webui.time.monotonic()] * 10
            total = len(self.handler_cls.login_attempts[("ip_total", "127.0.0.1")])
            self.assertEqual(self._req("POST", "/api/v1/auth/login", headers=alice, body=body)[0], 429)
            self.assertEqual(len(self.handler_cls.login_attempts[("ip_total", "127.0.0.1")]), total)
            self.assertEqual(self._req("POST", "/api/v1/auth/login", headers=bob, body=body)[0], 200)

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
                status, _, raw = self._req("POST", "/api/v1/auth/login", body={"username": username, "password": "wrong"})
                self.assertEqual(status, 401)
                replies.append(json.loads(raw))
                scrypt.assert_called_once_with("wrong", salt)
            self.assertEqual({k: v for k, v in replies[0].items() if k != "correlation_id"}, {k: v for k, v in replies[1].items() if k != "correlation_id"})

    def test_session_quota_never_evicts_operator(self):
        observer_token = "cd" * 16
        with mock.patch.object(self.handler_cls, "sessions", {}), \
                mock.patch.object(self.handler_cls, "OBSERVER_TOKEN", observer_token), \
                mock.patch.object(web_server, "SESSION_ROLE_CAP", 2):
            status, headers, _ = self._req("POST", "/api/v1/auth/login", body={"token": self.token})
            self.assertEqual(status, 200)
            cookie = headers["Set-Cookie"].split(";")[0]
            for expected in (200, 200, 429):
                status, _, _ = self._req("POST", "/api/v1/auth/login", body={"token": observer_token})
                self.assertEqual(status, expected)
            self.assertEqual(self._req("GET", "/api/v1/config", headers={"Cookie": cookie})[0], 200)

    def test_confirmation_probe_is_explicit_and_authenticated(self):
        auth = {"X-Lapis-Token": self.token}
        token = "c" * 32
        replies = {"GET confirm-probe\n": f"OK tx_id=99 address=192.0.2.10 port=9876 token={token} verified=0\n"}
        with mock.patch.dict(MOCK_RESPONSES, replies):
            self.assertEqual(self._req("GET", "/api/v1/confirm-probe")[0], 401)
            status, headers, body = self._req("GET", "/api/v1/confirm-probe", headers=auth)
            self.assertEqual((status, headers["Cache-Control"]), (200, "no-store"))
            self.assertEqual(json.loads(body)["probe"], {
                "tx_id": "99", "address": "192.0.2.10", "port": "9876", "token": token, "verified": "0"})
            status = json.loads(self._req("GET", "/api/v1/status", headers=auth)[2])["status"]
            self.assertEqual((status["confirm_probe"], status["running_gen"]), ("ready", "99"))
            self.assertNotIn(token, str(status))

    def test_secure_cookie_and_origin(self):
        prev = self.handler_cls.SECURE_COOKIE
        self.handler_cls.SECURE_COOKIE = True
        try:
            host = f"127.0.0.1:{self.port}"
            body = {"token": self.token}
            self.assertEqual(self._req("POST", "/api/v1/auth/login", headers={"Origin": f"http://{host}"}, body=body)[0], 403)
            s, headers, _ = self._req("POST", "/api/v1/auth/login", headers={"Origin": f"https://{host}"}, body=body)
            self.assertEqual(s, 200)
            self.assertIn("; Secure", headers["Set-Cookie"])
        finally:
            self.handler_cls.SECURE_COOKIE = prev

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
            s, hdrs, body = self._req("POST", "/api/v1/auth/login", body={"username": "obs_user", "password": obs_pass})
            self.assertEqual(s, 200)
            login_data = json.loads(body)
            self.assertEqual((login_data["role"], login_data["user"]), ("observer", "obs_user"))
            obs_cookie = hdrs["Set-Cookie"].split(";")[0]
            obs_headers = {"Cookie": obs_cookie, "X-Requested-With": "lapis-webui"}

            s, _, snap_raw = self._req("GET", "/api/v1/status", headers=obs_headers)
            self.assertEqual(s, 200)
            snap = json.loads(snap_raw)
            self.assertEqual((snap["auth_role"], snap["auth_user"]), ("observer", "obs_user"))

            seen = len(self.daemon.seen_cmds)
            s, _, _ = self._req("GET", "/api/v1/confirm-probe", headers=obs_headers)
            self.assertEqual(s, 403)
            self.assertEqual(len(self.daemon.seen_cmds), seen)

            inst = "a" * 32
            for idx, (action, args) in enumerate((
                ("stage", {"generation": "900", "commands": ["SET mode enforce"]}),
                ("commit", {"seconds": 30, "generation": "900"}),
                ("block", {"ip": "203.0.113.55", "class": "tcp", "ttl": 60}),
                ("detach", {}),
                ("daemon/start", {"topology": "standby"}),
                ("daemon/stop", {}),
                ("daemon/restart", {"topology": "standby"}),
                ("mode", {"mode": "enforce"}),
            )):
                post_body = {"id": f"{idx + 1:032x}", "action": action, "instance": inst, "arguments": args}
                s, _, err_raw = self._req("POST", "/api/v1/operations", headers=obs_headers, body=post_body)
                self.assertEqual(s, 403, action)
                self.assertEqual(json.loads(err_raw)["role"], "observer")

            # Operator login succeeds and propagates @actor=<user> on mutating daemon commands
            s, hdrs, body = self._req("POST", "/api/v1/auth/login", body={"username": "op_user", "password": op_pass})
            self.assertEqual(s, 200)
            op_cookie = hdrs["Set-Cookie"].split(";")[0]
            op_headers = {"Cookie": op_cookie, "X-Requested-With": "lapis-webui",
                          "Content-Type": "application/merge-patch+json", "If-Match": '"local:900"'}
            with mock.patch.dict(MOCK_RESPONSES, {"@actor=op_user STAGE 900 SET mode enforce\n": "OK generation=901\n"}):
                s, _, res_raw = self._req("PATCH", "/api/v1/config/candidate", headers=op_headers, body={"mode": "enforce"})
                self.assertEqual(s, 200)
                self.assertTrue(json.loads(res_raw)["ok"])
                self.assertIn("@actor=op_user STAGE 900 SET mode enforce", self.daemon.seen_cmds)

            denied, _, _ = self._req("PATCH", "/api/v1/config/candidate", headers=op_headers,
                                     body={"mode": "observe"})
            self.assertEqual(denied, 403)

            # Tailscale-User-Login RBAC separation when TRUST_TAILSCALE_SERVE is active
            with mock.patch.object(self.handler_cls, "TRUST_TAILSCALE_SERVE", True):
                ts_obs = {"X-Lapis-Token": self.token, "Tailscale-User-Login": "readonly@example.com"}
                self.assertEqual(self._req("GET", "/api/v1/status", headers=ts_obs)[0], 200)
                self.assertEqual(self._req("POST", "/api/v1/operations", headers=ts_obs,
                                           body={"id": "b" * 32, "action": "detach", "instance": inst, "arguments": {}})[0], 403)

                ts_op = {"X-Lapis-Token": self.token, "Tailscale-User-Login": "netadmin@example.com",
                         "Content-Type": "application/merge-patch+json", "If-Match": '"local:900"'}
                with mock.patch.dict(MOCK_RESPONSES, {"@actor=netadmin@example.com STAGE 900 SET mode enforce\n": "OK generation=901\n"}):
                    s, _, v_raw = self._req("PATCH", "/api/v1/config/candidate", headers=ts_op, body={"mode": "enforce"})
                    self.assertEqual(s, 200)
                    self.assertTrue(json.loads(v_raw)["ok"])
                    self.assertIn("@actor=netadmin@example.com STAGE 900 SET mode enforce", self.daemon.seen_cmds)
        finally:
            self.handler_cls.ADMIN = old_admin
            self.handler_cls.OBSERVER_TOKEN = old_obs_tok
            self.handler_cls.TAILSCALE_ROLES = old_ts_roles

    def test_named_user_relogin_does_not_exhaust_role_cap_for_other_users(self):
        credentials = {
            "username": "alice", "salt": "ab" * 16, "hash": "ab" * 64,
            "users": [{"username": "bob", "salt": "cd" * 16, "hash": "cd" * 64}],
        }
        with mock.patch.object(self.handler_cls, "sessions", {}), \
                mock.patch.object(self.handler_cls, "ADMIN", credentials), \
                mock.patch.object(self.handler_cls, "AUTH_FILE", None, create=True), \
                mock.patch.object(web_server, "SESSION_ROLE_CAP", 12), \
                mock.patch.object(web_server, "LOGIN_ATTEMPTS", 100), \
                mock.patch.object(web_server, "password_hash", side_effect=lambda pw, s: s[:2] * 64):
            for _ in range(15):
                s, _, _ = self._req("POST", "/api/v1/auth/login", body={"username": "alice", "password": "pw"})
                self.assertEqual(s, 200)
            s_bob, h_bob, _ = self._req("POST", "/api/v1/auth/login", body={"username": "bob", "password": "pw"})
            self.assertEqual(s_bob, 200)
            self.assertIn("Set-Cookie", h_bob)

    def test_trusted_tailscale_header_cannot_override_password_actor_or_bypass_ip_cap(self):
        import collections
        credentials = {"username": "alice", "salt": "ab" * 16, "hash": "ab" * 64}
        with mock.patch.object(self.handler_cls, "TRUST_TAILSCALE_SERVE", True), \
                mock.patch.object(self.handler_cls, "ADMIN", credentials), \
                mock.patch.object(self.handler_cls, "AUTH_FILE", None, create=True), \
                mock.patch.object(self.handler_cls, "sessions", {}), \
                mock.patch.object(self.handler_cls, "login_attempts", collections.OrderedDict()), \
                mock.patch.object(web_server, "LOGIN_ATTEMPTS", 2), \
                mock.patch.object(web_server, "password_hash", return_value="ab" * 64):
            s, hdrs, _ = self._req(
                "POST", "/api/v1/auth/login",
                headers={"Tailscale-User-Login": "spoofed@example.com"},
                body={"username": "alice", "password": "pw"},
            )
            self.assertEqual(s, 200)
            cookie = hdrs["Set-Cookie"].split(";")[0]
            self.assertEqual(self.handler_cls.sessions[cookie.split("=", 1)[1]]["user"], "alice")
            offset = len(self.daemon.seen_cmds)
            self.assertEqual(
                self._req("PATCH", "/api/v1/config/candidate",
                          headers={"Cookie": cookie, "X-Requested-With": "lapis-webui",
                                   "Tailscale-User-Login": "spoofed@example.com",
                                   "Content-Type": "application/merge-patch+json",
                                   "If-Match": '"local:900"'}, body={"mode": "observe"})[0],
                200,
            )
            self.assertIn("@actor=alice STAGE 900 SET mode observe", self.daemon.seen_cmds[offset:])
            # Total per-IP cap blocks unlimited Tailscale-User-Login rotation (2 * 4 = 8 total).
            for idx in range(7):
                self.assertEqual(
                    self._req("POST", "/api/v1/auth/login",
                              headers={"Tailscale-User-Login": f"rot{idx}@example.com"},
                              body={"username": "alice", "password": "pw"})[0],
                    200,
                )
            self.assertEqual(
                self._req("POST", "/api/v1/auth/login",
                          headers={"Tailscale-User-Login": "rot99@example.com"},
                          body={"username": "alice", "password": "pw"})[0],
                429,
            )


if __name__ == "__main__":
    unittest.main()

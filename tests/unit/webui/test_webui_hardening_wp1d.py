# SPDX-License-Identifier: BSD-2-Clause
"""Regression tests for WP-1D: mutation rate limiting, trusted proxy XFF/XFP hardening, and OpenAPI 3.1 parity."""

import json
import pathlib
import unittest
from unittest import mock

from tests.unit.webui.helpers import (
    WebUITestMixin,
)
from lapis_ui.auth import ApiRateLimiter, hash_bearer_token
from lapis_ui.operations import OperationsStore


class WebUIHardeningWP1DTests(WebUITestMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self._orig_mut_limiter = self.handler_cls.MUTATION_RATE_LIMITER
        self._orig_trusted_proxies = self.handler_cls.TRUSTED_PROXIES
        self._orig_secure_cookie = self.handler_cls.SECURE_COOKIE
        self._orig_bearer = self.handler_cls.BEARER_TOKENS
        self._orig_lifecycle = self.handler_cls.ENABLE_LIFECYCLE_API
        self.handler_cls.MUTATION_RATE_LIMITER = ApiRateLimiter(max_requests=120, window_seconds=60.0)
        self.handler_cls.TRUSTED_PROXIES = ()
        self.handler_cls.SECURE_COOKIE = False
        self.handler_cls.OPERATIONS = OperationsStore(pathlib.Path(self._tmp.name) / "wp1d-ops.sqlite3")

        self.admin_token = "wp1d-admin-token-0123456789abcdef"
        self.handler_cls.BEARER_TOKENS = {
            hash_bearer_token(self.admin_token): {
                "user": "wp1d-admin",
                "role": "admin",
                "scopes": frozenset({"read", "write", "metrics", "admin"}),
            },
        }
        self.admin_hdrs = {"Authorization": f"Bearer {self.admin_token}"}

    def tearDown(self):
        self.handler_cls.MUTATION_RATE_LIMITER = self._orig_mut_limiter
        self.handler_cls.TRUSTED_PROXIES = self._orig_trusted_proxies
        self.handler_cls.SECURE_COOKIE = self._orig_secure_cookie
        self.handler_cls.BEARER_TOKENS = self._orig_bearer
        self.handler_cls.ENABLE_LIFECYCLE_API = self._orig_lifecycle
        super().tearDown()

    def _assert_rate_limited(self, status, headers, body):
        self.assertEqual(status, 429, body)
        self.assertIn("application/problem+json", headers.get("Content-Type", ""))
        retry_after = headers.get("Retry-After")
        self.assertIsNotNone(retry_after)
        self.assertGreaterEqual(int(retry_after), 1)
        data = json.loads(body)
        self.assertEqual(data["code"], "rate_limited")
        self.assertEqual(data["status"], 429)
        self.assertGreaterEqual(int(data.get("retry_after", 0)), 1)

    def test_post_mutation_endpoints_enforce_rate_limit_429_and_retry_after(self):
        endpoints = (
            ("/api/v1/operations", {"action": "validate", "id": "a" * 32, "instance": "a" * 32, "arguments": {}}),
            ("/api/v1/daemon/lifecycle", {"action": "restart"}),
            ("/api/v1/daemon/startup-config", {"topology": "host", "out_if": "ens18", "in_if": "", "xdp_mode": "auto", "restart": False}),
        )
        for path, payload in endpoints:
            with self.subTest(endpoint=path):
                limiter = ApiRateLimiter(max_requests=2, window_seconds=60.0)
                with mock.patch.object(self.handler_cls, "MUTATION_RATE_LIMITER", limiter), \
                        mock.patch.object(self.handler_cls, "ENABLE_LIFECYCLE_API", True), \
                        mock.patch("lapis_ui.mutations.systemd_lifecycle", return_value=({"ok": True, "action": "restart"}, 202)), \
                        mock.patch("lapis_ui.mutations.write_startup_config", return_value=({"ok": True, "restarting": False}, 200)):
                    s1, _, b1 = self._req("POST", path, headers=self.admin_hdrs, body=payload)
                    self.assertIn(s1, (200, 202), b1)
                    s2, _, b2 = self._req("POST", path, headers=self.admin_hdrs, body=payload)
                    self.assertIn(s2, (200, 202), b2)
                    s3, h3, b3 = self._req("POST", path, headers=self.admin_hdrs, body=payload)
                    self._assert_rate_limited(s3, h3, b3)

    def test_patch_mutation_endpoints_enforce_rate_limit_429(self):
        limiter = ApiRateLimiter(max_requests=1, window_seconds=60.0)
        hdrs = {
            **self.admin_hdrs,
            "Content-Type": "application/merge-patch+json",
            "If-Match": '"local:900"',
        }
        with mock.patch.object(self.handler_cls, "MUTATION_RATE_LIMITER", limiter):
            s1, _, _ = self._req("PATCH", "/api/v1/config/candidate", headers=hdrs, body={"mode": "observe"})
            self.assertNotEqual(s1, 429)
            s2, h2, b2 = self._req("PATCH", "/api/v1/v5/config", headers=hdrs, body={})
            self._assert_rate_limited(s2, h2, b2)

    def test_xff_ignored_from_untrusted_peer_and_honored_from_trusted_proxy(self):
        payload = {"action": "validate", "id": "b" * 32, "instance": "a" * 32, "arguments": {}}

        # 1. Untrusted peer (TRUSTED_PROXIES empty): spoofing X-Forwarded-For cannot evade rate limit.
        limiter_untrusted = ApiRateLimiter(max_requests=1, window_seconds=60.0)
        with mock.patch.object(self.handler_cls, "MUTATION_RATE_LIMITER", limiter_untrusted), \
                mock.patch.object(self.handler_cls, "TRUSTED_PROXIES", ()):
            s1, _, b1 = self._req("POST", "/api/v1/operations",
                                  headers={**self.admin_hdrs, "X-Forwarded-For": "203.0.113.10"}, body=payload)
            self.assertIn(s1, (200, 202), b1)
            s2, h2, b2 = self._req("POST", "/api/v1/operations",
                                   headers={**self.admin_hdrs, "X-Forwarded-For": "203.0.113.11"}, body=payload)
            self._assert_rate_limited(s2, h2, b2)

        # 2. Trusted proxy (127.0.0.1/32): distinct clients get isolated buckets, right-most untrusted IP wins.
        limiter_trusted = ApiRateLimiter(max_requests=1, window_seconds=60.0)
        with mock.patch.object(self.handler_cls, "MUTATION_RATE_LIMITER", limiter_trusted), \
                mock.patch.object(self.handler_cls, "TRUSTED_PROXIES", ("127.0.0.1/32",)):
            s1, _, b1 = self._req("POST", "/api/v1/operations",
                                  headers={**self.admin_hdrs, "X-Forwarded-For": "198.51.100.1, 203.0.113.20"}, body=payload)
            self.assertIn(s1, (200, 202), b1)
            # Different right-most client IP gets its own bucket -> allowed.
            s2, _, b2 = self._req("POST", "/api/v1/operations",
                                  headers={**self.admin_hdrs, "X-Forwarded-For": "203.0.113.21"}, body=payload)
            self.assertIn(s2, (200, 202), b2)
            # Same right-most client IP (203.0.113.20) with spoofed left-hand IP -> still rate-limited!
            s3, h3, b3 = self._req("POST", "/api/v1/operations",
                                   headers={**self.admin_hdrs, "X-Forwarded-For": "198.51.100.99, 203.0.113.20"}, body=payload)
            self._assert_rate_limited(s3, h3, b3)

    def test_cors_ok_rejects_untrusted_x_forwarded_proto_and_accepts_trusted_proxy(self):
        host = f"127.0.0.1:{self.port}"
        https_origin = f"https://{host}"
        http_origin = f"http://{host}"

        # 1. Direct non-proxy connection (TRUSTED_PROXIES empty, SECURE_COOKIE=False):
        #    X-Forwarded-Proto: https MUST be ignored and https:// Origin rejected.
        with mock.patch.object(self.handler_cls, "TRUSTED_PROXIES", ()), \
                mock.patch.object(self.handler_cls, "SECURE_COOKIE", False):
            s_forged, _, b_forged = self._req(
                "GET", "/api/v1/health",
                headers={"Origin": https_origin, "X-Forwarded-Proto": "https"},
            )
            self.assertEqual(s_forged, 403, b_forged)
            self.assertEqual(json.loads(b_forged)["code"], "cors_denied")

            s_http, _, _ = self._req("GET", "/api/v1/health", headers={"Origin": http_origin})
            self.assertEqual(s_http, 200)

        # 2. Non-matching TRUSTED_PROXIES CIDR (10.0.0.0/24 does not include 127.0.0.1):
        #    X-Forwarded-Proto: https MUST still be rejected.
        with mock.patch.object(self.handler_cls, "TRUSTED_PROXIES", ("10.0.0.0/24",)), \
                mock.patch.object(self.handler_cls, "SECURE_COOKIE", False):
            s_other, _, b_other = self._req(
                "GET", "/api/v1/health",
                headers={"Origin": https_origin, "X-Forwarded-Proto": "https"},
            )
            self.assertEqual(s_other, 403, b_other)

        # 3. Matching TRUSTED_PROXIES (127.0.0.1/32, SECURE_COOKIE=False):
        #    X-Forwarded-Proto: https allows https:// Origin, absent XFP rejects https:// Origin.
        with mock.patch.object(self.handler_cls, "TRUSTED_PROXIES", ("127.0.0.1/32",)), \
                mock.patch.object(self.handler_cls, "SECURE_COOKIE", False):
            s_ok, _, b_ok = self._req(
                "GET", "/api/v1/health",
                headers={"Origin": https_origin, "X-Forwarded-Proto": "https"},
            )
            self.assertEqual(s_ok, 200, b_ok)

            s_no_xfp, _, _ = self._req("GET", "/api/v1/health", headers={"Origin": https_origin})
            self.assertEqual(s_no_xfp, 403)

        # 4. SECURE_COOKIE=True never downgrades to http:// even from a trusted proxy with XFP: http.
        with mock.patch.object(self.handler_cls, "TRUSTED_PROXIES", ("127.0.0.1/32",)), \
                mock.patch.object(self.handler_cls, "SECURE_COOKIE", True):
            s_down, _, _ = self._req(
                "GET", "/api/v1/health",
                headers={"Origin": http_origin, "X-Forwarded-Proto": "http"},
            )
            self.assertEqual(s_down, 403)
            s_https, _, _ = self._req("GET", "/api/v1/health", headers={"Origin": https_origin})
            self.assertEqual(s_https, 200)

    def test_openapi_3_1_paths_methods_request_bodies_and_problem_schemas_match_backend(self):
        s, _, b = self._req("GET", "/api/v1/openapi.json", headers=self.admin_hdrs)
        self.assertEqual(s, 200, b)
        spec = json.loads(b)
        self.assertEqual(spec["openapi"], "3.1.0")
        paths = spec["paths"]

        expected_methods = {
            "/api/v1/health": {"get"},
            "/api/v1/ready": {"get"},
            "/api/v1/openapi.json": {"get"},
            "/metrics": {"get"},
            "/api/v1/auth/login": {"post"},
            "/api/v1/auth/logout": {"post"},
            "/api/v1/blocks/preview": {"post"},
            "/api/v1/cli/catalog": {"get"},
            "/api/v1/cli/banner": {"get"},
            "/api/v1/cli/stream": {"get"},
            "/api/v1/cli/execute": {"post"},
            "/api/v1/operations": {"get", "post"},
            "/api/v1/operations/{id}": {"get"},
            "/api/v1/daemon": {"get"},
            "/api/v1/daemon/lifecycle": {"post"},
            "/api/v1/daemon/startup-config": {"get", "post"},
            "/api/v1/config/candidate": {"get", "patch"},
            "/api/v1/v5/config": {"patch"},
        }
        for route, methods in expected_methods.items():
            with self.subTest(route=route):
                self.assertIn(route, paths)
                self.assertEqual(set(paths[route].keys()), methods)

        # Every POST and PATCH mutation/action endpoint has requestBody and RFC 9457 error responses.
        rate_limited_ops = {
            ("/api/v1/auth/login", "post"),
            ("/api/v1/cli/execute", "post"),
            ("/api/v1/operations", "post"),
            ("/api/v1/daemon/lifecycle", "post"),
            ("/api/v1/daemon/startup-config", "post"),
            ("/api/v1/config/candidate", "patch"),
            ("/api/v1/v5/config", "patch"),
        }
        for route, methods in expected_methods.items():
            for method in methods:
                if method in ("post", "patch"):
                    op = paths[route][method]
                    self.assertIn("requestBody", op, f"{method.upper()} {route} missing requestBody")
                    self.assertIn("content", op["requestBody"])
                    responses = op["responses"]
                    if (route, method) in rate_limited_ops:
                        self.assertIn("429", responses, f"{method.upper()} {route} missing 429 response")
                        self.assertIn("application/problem+json", responses["429"]["content"])
                        self.assertIn("Retry-After", responses["429"].get("headers", {}))
                    for code, resp in responses.items():
                        if code.startswith(("4", "5")):
                            self.assertIn(
                                "application/problem+json",
                                resp.get("content", {}),
                                f"{method.upper()} {route} status {code} missing application/problem+json",
                            )

        self.assertIn("ProblemDetails", spec["components"]["schemas"])
        self.assertIn("OperationRequest", spec["components"]["schemas"])


if __name__ == "__main__":
    unittest.main()

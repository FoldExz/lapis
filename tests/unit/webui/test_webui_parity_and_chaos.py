# SPDX-License-Identifier: BSD-2-Clause
"""Unit tests for LAPIS v5 (ABI 15) CLI parity, RFC 9457/9110, OpenAPI 3.1, and chaos/resilience."""

import http.client
import json
import pathlib
import re
import threading
import time
import unittest
from unittest import mock

try:
    from .helpers import MOCK_RESPONSES, WebUITestMixin, _QuietHandler
except ImportError:
    from helpers import MOCK_RESPONSES, WebUITestMixin, _QuietHandler

from lapis_ui.auth import SESSION_IDLE_SECONDS, hash_bearer_token
from lapis_ui.operations import OperationsStore
from lapis_ui.server import LapisHTTPServer
from lapis_ui.templates import _LOGIN_HTML


class TestWebUIParityAndChaos(WebUITestMixin, unittest.TestCase):
    def _make_role_tokens(self):
        obs_raw = "lapis_obs_parity_" + "1" * 16
        op_raw = "lapis_op_parity_" + "2" * 16
        adm_raw = "lapis_adm_parity_" + "3" * 16
        tokens = {
            hash_bearer_token(obs_raw): {
                "user": "obs-user",
                "role": "observer",
                "scopes": frozenset({"read", "metrics"}),
            },
            hash_bearer_token(op_raw): {
                "user": "op-user",
                "role": "operator",
                "scopes": frozenset({"read", "write", "metrics"}),
            },
            hash_bearer_token(adm_raw): {
                "user": "adm-user",
                "role": "admin",
                "scopes": frozenset({"read", "write", "metrics", "admin"}),
            },
        }
        return (
            tokens,
            {"Authorization": f"Bearer {obs_raw}"},
            {"Authorization": f"Bearer {op_raw}"},
            {"Authorization": f"Bearer {adm_raw}"},
        )

    def _assert_problem(self, status, headers, raw, expected_status, expected_code=None, expected_instance=None):
        self.assertEqual(status, expected_status, raw)
        self.assertEqual(headers.get("Content-Type"), "application/problem+json; charset=utf-8")
        body = json.loads(raw)
        for field in ("type", "title", "status", "detail", "code", "correlation_id", "instance"):
            self.assertIn(field, body, f"Missing RFC 9457 field {field}: {body}")
        self.assertEqual(body["status"], expected_status)
        self.assertTrue(headers.get("X-Correlation-Id"))
        self.assertEqual(body["correlation_id"], headers.get("X-Correlation-Id"))
        self.assertNotIn("Traceback", body["detail"])
        self.assertNotIn("/working_dir/", body["detail"])
        if expected_code is not None:
            self.assertEqual(body["code"], expected_code)
        if expected_instance is not None:
            self.assertEqual(body["instance"], expected_instance)
        return body

    # 1. All new CLI parity read endpoints
    def test_cli_parity_read_endpoints(self):
        auth = {"X-Lapis-Token": self.token}
        replies = {
            "GET latency\n": (
                "OK passive_samples=420 passive_p50_ms=0.42 passive_p95_ms=1.15 "
                "passive_p99_ms=2.30 passive_max_ms=4.80 active_enabled=1 "
                "active_interval_ms=5000 active_timeout_ms=1500 active_samples=60 "
                "active_sr_pct=99.5 active_p50_ms=0.80 active_p95_ms=1.90 "
                "active_p99_ms=3.10 active_max_ms=5.20\n"
                "svc=192.168.20.3:443/tcp status=ok sr_pct=100.0 p50_ms=0.75 "
                "p95_ms=1.50 p99_ms=2.20 max_ms=3.10 samples=60\n"
            ),
            "GET latency-history\n": (
                "OK source=combined\n"
                "t=1700000001 b=10,20,5,1\n"
                "t=1700000002 b=12,18,4,0\n"
            ),
            "GET latency-history combined\n": (
                "OK source=combined\n"
                "t=1700000001 b=10,20,5,1\n"
            ),
            "GET latency-history passive\n": (
                "OK source=passive\n"
                "t=1700000003 b=7,9,2\n"
            ),
            "GET latency-history active\n": (
                "OK source=active\n"
                "t=1700000004 b=3,4,1\n"
            ),
            "GET traffic-history\n": (
                "OK count=2\n"
                "t=1700000001 rx=1000 pass=950 drop=50\n"
                "t=1700000002 rx=1200 pass=1100 drop=100\n"
            ),
            "GET class-traffic\n": (
                "OK sample_ns=9007199254740993 "
                "arp_pass=10 arp_drop=1 icmp_pass=20 icmp_drop=2 "
                "tcp_pass=300 tcp_drop=30 udp_pass=400 udp_drop=40 "
                "dns_pass=500 dns_drop=50 other_pass=60 other_drop=6\n"
            ),
            "PROBE status\n": "OK active_probe=enabled interval_ms=5000 timeout_ms=1500 services=3\n",
            "GET identity\n": (
                "OK instance_id=0123456789abcdef0123456789abcdef "
                "boot_id=11111111-2222-3333-4444-555555555555 direction_counters=1\n"
            ),
        }
        with mock.patch.dict(MOCK_RESPONSES, replies):
            # /api/v1/latency
            s, _, b = self._req("GET", "/api/v1/latency", headers=auth)
            self.assertEqual(s, 200, b)
            lat = json.loads(b)
            self.assertTrue(lat["ok"])
            self.assertEqual(lat["passive_samples"], "420")
            self.assertAlmostEqual(lat["passive_p95_ms"], 1.15)
            self.assertIs(lat["active_enabled"], True)
            self.assertEqual(lat["active_interval_ms"], 5000)
            self.assertEqual(lat["active_timeout_ms"], 1500)
            self.assertEqual(lat["active_samples"], "60")
            self.assertEqual(len(lat["services"]), 1)
            self.assertEqual(lat["services"][0]["svc"], "192.168.20.3:443/tcp")
            self.assertEqual(lat["services"][0]["samples"], "60")

            # /api/v1/latency/history (default + combined/passive/active)
            s, _, b = self._req("GET", "/api/v1/latency/history", headers=auth)
            self.assertEqual(s, 200, b)
            lh_def = json.loads(b)
            self.assertEqual(lh_def["source"], "combined")
            self.assertEqual(lh_def["count"], 2)
            self.assertEqual(lh_def["slices"][0], {"t": "1700000001", "buckets": ["10", "20", "5", "1"]})

            for src in ("combined", "passive", "active"):
                s, _, b = self._req("GET", f"/api/v1/latency/history?source={src}", headers=auth)
                self.assertEqual(s, 200, (src, b))
                lh = json.loads(b)
                self.assertTrue(lh["ok"])
                self.assertEqual(lh["source"], src)
                self.assertEqual(lh["count"], 1)

            # Invalid latency/history source -> 400 RFC 9457
            s, h, b = self._req("GET", "/api/v1/latency/history?source=bogus", headers=auth)
            self._assert_problem(s, h, b, 400, "invalid_query", expected_instance="/api/v1/latency/history")

            # /api/v1/traffic/history
            s, _, b = self._req("GET", "/api/v1/traffic/history", headers=auth)
            self.assertEqual(s, 200, b)
            th = json.loads(b)
            self.assertTrue(th["ok"])
            self.assertEqual(th["count"], 2)
            self.assertEqual(th["samples"][1]["drop"], "100")

            # /api/v1/traffic/classes
            s, _, b = self._req("GET", "/api/v1/traffic/classes", headers=auth)
            self.assertEqual(s, 200, b)
            tc = json.loads(b)
            self.assertTrue(tc["ok"])
            self.assertEqual(tc["sample_ns"], "9007199254740993")
            self.assertEqual(tc["classes"]["tcp"], {"pass": "300", "drop": "30"})
            self.assertEqual(tc["classes"]["dns"], {"pass": "500", "drop": "50"})
            self.assertEqual(tc["classes"]["other"], {"pass": "60", "drop": "6"})

            # /api/v1/probe
            s, _, b = self._req("GET", "/api/v1/probe", headers=auth)
            self.assertEqual(s, 200, b)
            pr = json.loads(b)
            self.assertTrue(pr["ok"])
            self.assertIs(pr["enabled"], True)
            self.assertEqual(pr["active_probe"], "enabled")
            self.assertEqual(pr["interval_ms"], 5000)
            self.assertEqual(pr["timeout_ms"], 1500)
            self.assertEqual(pr["services"], 3)

            # /api/v1/identity
            s, _, b = self._req("GET", "/api/v1/identity", headers=auth)
            self.assertEqual(s, 200, b)
            ident = json.loads(b)
            self.assertTrue(ident["ok"])
            self.assertEqual(ident["instance_id"], "0123456789abcdef0123456789abcdef")
            self.assertEqual(ident["boot_id"], "11111111-2222-3333-4444-555555555555")
            self.assertIs(ident["direction_counters"], True)

    # 2. net/probe operation (enable, disable, validation, RBAC)
    def test_net_probe_operation_and_rbac(self):
        tokens, obs_auth, op_auth, _adm_auth = self._make_role_tokens()
        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", tokens), \
             mock.patch.dict(MOCK_RESPONSES, {
                 "PROBE enable interval_ms=2500 timeout_ms=750\n": "OK probe enabled\n",
                 "PROBE disable\n": "OK probe disabled\n",
             }):
            # Observer rejected with 403
            s_obs, h_obs, b_obs = self._op("net/probe", {"enabled": True}, headers=obs_auth)
            self._assert_problem(s_obs, h_obs, b_obs, 403, "insufficient_scope", expected_instance="/api/v1/operations")

            # Operator enables probe with interval_ms and timeout_ms -> 200
            s_en, _, b_en = self._op(
                "net/probe",
                {"enabled": True, "interval_ms": 2500, "timeout_ms": 750},
                headers=op_auth,
            )
            self.assertEqual(s_en, 200, b_en)
            self.assertTrue(json.loads(b_en)["ok"])
            self.assertTrue(
                any(c.endswith("PROBE enable interval_ms=2500 timeout_ms=750") for c in self.daemon.seen_cmds),
                self.daemon.seen_cmds[-5:],
            )

            # Operator disables probe -> 200
            s_dis, _, b_dis = self._op("net/probe", {"enabled": False}, headers=op_auth)
            self.assertEqual(s_dis, 200, b_dis)
            self.assertTrue(json.loads(b_dis)["ok"])
            self.assertTrue(any(c.endswith("PROBE disable") for c in self.daemon.seen_cmds))

            # Out-of-range bounds & invalid type -> 400 invalid_probe
            for bad_args in (
                {"enabled": "yes"},
                {"enabled": True, "interval_ms": 50},
                {"enabled": True, "timeout_ms": 10},
            ):
                s_bad, h_bad, b_bad = self._op("net/probe", bad_args, headers=op_auth)
                self._assert_problem(s_bad, h_bad, b_bad, 400, "invalid_probe")

    # 3. persist_id forwarding on rollback, acl/rollback, and cancel-commit
    def test_persist_id_forwarding_on_rollback_acl_rollback_and_cancel_commit(self):
        auth = {"X-Lapis-Token": self.token}
        inst = "a" * 32
        op_rb = "1" * 32
        op_acl_rb = "2" * 32
        op_cancel = "3" * 32
        replies = {
            f"WITH {inst} {op_rb} ROLLBACK PERSIST p-rb-1 IF 900\n": "OK rolled-back\n",
            f"WITH {inst} {op_acl_rb} ROLLBACK PERSIST p-acl-2 IF 900\n": "OK rolled-back\n",
            f"WITH {inst} {op_cancel} CANCEL-COMMIT PERSIST p-can-3 IF 900\n": "OK cancelled\n",
        }
        with mock.patch.dict(MOCK_RESPONSES, replies):
            s1, _, b1 = self._op(
                "rollback",
                {"generation": "900", "persist_id": "p-rb-1"},
                headers=auth,
                instance=inst,
                op_id=op_rb,
            )
            self.assertEqual(s1, 200, b1)
            self.assertTrue(any(c.endswith("ROLLBACK PERSIST p-rb-1 IF 900") for c in self.daemon.seen_cmds))

            s2, _, b2 = self._op(
                "acl/rollback",
                {"generation": "900", "persist_id": "p-acl-2"},
                headers=auth,
                instance=inst,
                op_id=op_acl_rb,
            )
            self.assertEqual(s2, 200, b2)
            self.assertTrue(any(c.endswith("ROLLBACK PERSIST p-acl-2 IF 900") for c in self.daemon.seen_cmds))

            s3, _, b3 = self._op(
                "cancel-commit",
                {"generation": "900", "persist_id": "p-can-3"},
                headers=auth,
                instance=inst,
                op_id=op_cancel,
            )
            self.assertEqual(s3, 200, b3)
            self.assertTrue(any(c.endswith("CANCEL-COMMIT PERSIST p-can-3 IF 900") for c in self.daemon.seen_cmds))

            # Malformed persist_id -> 400 invalid_persist_id
            s4, h4, b4 = self._op(
                "rollback",
                {"generation": "900", "persist_id": "bad id!"},
                headers=auth,
                instance=inst,
            )
            self._assert_problem(s4, h4, b4, 400, "invalid_persist_id")

    # 4. detection_mode and micro_probation/micro_block/micro_ver_host aliases in PATCH
    def test_patch_candidate_detection_mode_and_micro_ttl_aliases(self):
        auth = {"X-Lapis-Token": self.token}
        hdrs = {
            **auth,
            "Content-Type": "application/merge-patch+json",
            "If-Match": '"local:900"',
        }
        s, _, b = self._req(
            "PATCH",
            "/api/v1/config/candidate",
            headers=hdrs,
            body={
                "detection_mode": "two-tier",
                "micro_probation": 45,
                "micro_block": 180,
                "micro_ver_host": 90,
            },
        )
        self.assertEqual(s, 200, b)
        staged = [c for c in self.daemon.seen_cmds if c.startswith("STAGE 900 ")]
        self.assertTrue(staged)
        last_stage = staged[-1]
        for expected in (
            "SET v5-mode two-tier",
            "SET ttl v5-probation 45",
            "SET ttl v5-block 180",
            "SET ttl v5-ver-host 90",
        ):
            self.assertIn(expected, last_stage)

        # Nested ttl object with micro_* aliases
        s2, _, b2 = self._req(
            "PATCH",
            "/api/v1/config/candidate",
            headers=hdrs,
            body={"ttl": {"micro_probation": 25, "micro_block": 120, "micro_ver_host": 60}},
        )
        self.assertEqual(s2, 200, b2)

        # PATCH /api/v1/v5/config also accepts detection_mode
        s3, _, b3 = self._req(
            "PATCH",
            "/api/v1/v5/config",
            headers=hdrs,
            body={"detection_mode": "shadow"},
        )
        self.assertEqual(s3, 200, b3)

    # 5. ABI 15 bounds (allow 0..3, refl_port 0..7) and SET acl clear requiring admin
    def test_abi15_bounds_and_acl_clear_admin_rbac(self):
        tokens, _obs_auth, op_auth, adm_auth = self._make_role_tokens()
        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", tokens):
            op_patch_hdrs = {
                **op_auth,
                "Content-Type": "application/merge-patch+json",
                "If-Match": '"local:900"',
            }
            adm_patch_hdrs = {
                **adm_auth,
                "Content-Type": "application/merge-patch+json",
                "If-Match": '"local:900"',
            }

            # allow 0..3 valid, 4 rejected with 422
            s_ok, _, b_ok = self._req(
                "PATCH",
                "/api/v1/config/candidate",
                headers=op_patch_hdrs,
                body={"allow": [{"index": 0, "net": "10.0.0.0", "mask": "255.0.0.0"},
                                {"index": 3, "net": "192.168.0.0", "mask": "255.255.0.0"}]},
            )
            self.assertEqual(s_ok, 200, b_ok)

            s_bad, h_bad, b_bad = self._req(
                "PATCH",
                "/api/v1/config/candidate",
                headers=op_patch_hdrs,
                body={"allow": [{"index": 4, "net": "10.0.0.0", "mask": "255.0.0.0"}]},
            )
            self._assert_problem(s_bad, h_bad, b_bad, 422, "invalid_value")

            # refl_port 0..7 valid, 8 rejected with 422
            s_rp_ok, _, b_rp_ok = self._req(
                "PATCH",
                "/api/v1/config/candidate",
                headers=op_patch_hdrs,
                body={"refl_port": [{"index": 0, "port": 123}, {"index": 7, "port": 1900}]},
            )
            self.assertEqual(s_rp_ok, 200, b_rp_ok)

            s_rp_bad, h_rp_bad, b_rp_bad = self._req(
                "PATCH",
                "/api/v1/config/candidate",
                headers=op_patch_hdrs,
                body={"refl_port": [{"index": 8, "port": 5353}]},
            )
            self._assert_problem(s_rp_bad, h_rp_bad, b_rp_bad, 422, "invalid_value")

            # SET acl clear: operator denied 403 admin_required (PATCH and acl/stage), admin allowed 200
            s_clr_op, h_clr_op, b_clr_op = self._req(
                "PATCH",
                "/api/v1/config/candidate",
                headers=op_patch_hdrs,
                body={"commands": ["SET acl clear"]},
            )
            self._assert_problem(s_clr_op, h_clr_op, b_clr_op, 403, "admin_required")

            s_clr_st_op, h_clr_st_op, b_clr_st_op = self._op(
                "acl/stage",
                {"generation": "900", "commands": ["SET acl clear"]},
                headers=op_auth,
            )
            self._assert_problem(s_clr_st_op, h_clr_st_op, b_clr_st_op, 403, "admin_required")

            s_clr_adm, _, b_clr_adm = self._req(
                "PATCH",
                "/api/v1/config/candidate",
                headers=adm_patch_hdrs,
                body={"commands": ["SET acl clear"]},
            )
            self.assertEqual(s_clr_adm, 200, b_clr_adm)

            s_clr_st_adm, _, b_clr_st_adm = self._op(
                "acl/stage",
                {"generation": "900", "commands": ["SET acl clear"]},
                headers=adm_auth,
            )
            self.assertEqual(s_clr_st_adm, 200, b_clr_st_adm)

    # 6. RFC 9457 instance, Vary: Accept, If-None-Match 304, OpenAPI 3.1, HSTS, CSP3
    def test_rfc9457_instance_vary_conditional_get_openapi_hsts_and_csp3(self):
        auth = {"X-Lapis-Token": self.token}

        # RFC 9457 instance field on 404
        s404, h404, b404 = self._req("GET", "/api/v1/nonexistent-endpoint", headers=auth)
        self._assert_problem(s404, h404, b404, 404, "not_found", expected_instance="/api/v1/nonexistent-endpoint")

        # Vary: Accept on /api/v1/events (JSON and SSE oneshot)
        s_ev_j, h_ev_j, _ = self._req("GET", "/api/v1/events", headers=auth)
        self.assertEqual(s_ev_j, 200)
        self.assertIn("Accept", h_ev_j.get("Vary", ""))

        s_ev_s, h_ev_s, _ = self._req(
            "GET",
            "/api/v1/events?oneshot=1",
            headers={**auth, "Accept": "text/event-stream"},
        )
        self.assertEqual(s_ev_s, 200)
        self.assertIn("Accept", h_ev_s.get("Vary", ""))

        # If-None-Match -> 304 on /api/v1/openapi.json + OpenAPI 3.1 documents all new endpoints
        s_oa, h_oa, b_oa = self._req("GET", "/api/v1/openapi.json", headers=auth)
        self.assertEqual(s_oa, 200, b_oa)
        etag = h_oa.get("ETag")
        self.assertTrue(etag and etag.startswith('"') and etag.endswith('"'), etag)

        s_304, h_304, b_304 = self._req(
            "GET",
            "/api/v1/openapi.json",
            headers={**auth, "If-None-Match": etag},
        )
        self.assertEqual(s_304, 304)
        self.assertEqual(b_304, b"")
        self.assertEqual(h_304.get("ETag"), etag)

        spec = json.loads(b_oa)
        self.assertEqual(spec["openapi"], "3.1.0")
        for path in (
            "/api/v1/latency",
            "/api/v1/latency/history",
            "/api/v1/traffic/history",
            "/api/v1/traffic/classes",
            "/api/v1/probe",
            "/api/v1/identity",
            "/api/v1/cli/catalog",
            "/api/v1/cli/execute",
        ):
            self.assertIn(path, spec["paths"], f"OpenAPI 3.1 missing {path}")
        self.assertIn("instance", spec["components"]["schemas"]["ProblemDetails"]["properties"])

        # HSTS header emitted when SECURE_COOKIE=True and absent when False
        s_no_hsts, h_no_hsts, _ = self._req("GET", "/api/v1/health")
        self.assertEqual(s_no_hsts, 200)
        self.assertNotIn("Strict-Transport-Security", h_no_hsts)

        with mock.patch.object(self.handler_cls, "SECURE_COOKIE", True):
            s_hsts, h_hsts, _ = self._req("GET", "/api/v1/health")
            self.assertEqual(s_hsts, 200)
            self.assertEqual(
                h_hsts.get("Strict-Transport-Security"),
                "max-age=31536000; includeSubDomains",
            )

        # CSP3: zero inline style="..." attributes in _LOGIN_HTML (and rendered GET /)
        self.assertIsNone(re.search(r'\sstyle\s*=', _LOGIN_HTML, re.IGNORECASE))
        s_login, h_login, b_login = self._req("GET", "/")
        self.assertEqual(s_login, 200)
        login_html = b_login.decode("utf-8")
        self.assertIsNone(re.search(r'\sstyle\s*=', login_html, re.IGNORECASE))
        self.assertIn("style-src 'nonce-", h_login.get("Content-Security-Policy", ""))

    # 7a. Chaos: Session idle timeout expiry & session_expires_in_s in /api/v1/status
    def test_chaos_session_idle_timeout_and_status_remaining_seconds(self):
        s_log, h_log, b_log = self._req("POST", "/api/v1/auth/login", body={"token": self.token})
        self.assertEqual(s_log, 200, b_log)
        set_cookie = h_log.get("Set-Cookie", "")
        cookie_pair = set_cookie.split(";", 1)[0]
        self.assertTrue(cookie_pair.startswith("lapis_session="), set_cookie)
        sess_val = cookie_pair.split("=", 1)[1]

        # Fresh session reports positive session_expires_in_s <= SESSION_IDLE_SECONDS
        s_st, _, b_st = self._req("GET", "/api/v1/status", headers={"Cookie": cookie_pair})
        self.assertEqual(s_st, 200, b_st)
        st_data = json.loads(b_st)
        self.assertIn("session_expires_in_s", st_data)
        self.assertIsInstance(st_data["session_expires_in_s"], int)
        self.assertGreater(st_data["session_expires_in_s"], 0)
        self.assertLessEqual(st_data["session_expires_in_s"], SESSION_IDLE_SECONDS)

        # Backdate last_seen beyond SESSION_IDLE_SECONDS -> session rejected 401 and pruned
        with self.handler_cls.sessions_lock:
            self.handler_cls.sessions[sess_val]["last_seen"] = time.monotonic() - (SESSION_IDLE_SECONDS + 5)

        s_exp, h_exp, b_exp = self._req("GET", "/api/v1/status", headers={"Cookie": cookie_pair})
        self._assert_problem(s_exp, h_exp, b_exp, 401, "unauthorized", expected_instance="/api/v1/status")
        with self.handler_cls.sessions_lock:
            self.assertNotIn(sess_val, self.handler_cls.sessions)

    # 7b. Chaos: Daemon unreachable / missing socket returns sanitized RFC 9457 503 without path leaks
    def test_chaos_missing_daemon_socket_sanitized_503_no_path_leak(self):
        auth = {"X-Lapis-Token": self.token}
        secret_sock = f"/tmp/nonexistent-lapis-dir-{int(time.time())}/secret/lapisd.sock"
        with mock.patch.object(self.handler_cls, "SOCK_PATH", secret_sock):
            for endpoint in (
                "/api/v1/latency",
                "/api/v1/latency/history",
                "/api/v1/traffic/history",
                "/api/v1/traffic/classes",
                "/api/v1/probe",
                "/api/v1/identity",
                "/api/v1/config/candidate",
            ):
                s, h, b = self._req("GET", endpoint, headers=auth)
                body = self._assert_problem(s, h, b, 503, expected_instance=endpoint)
                self.assertNotIn(secret_sock, body["detail"])
                self.assertNotIn("/tmp/nonexistent-lapis-dir", body["detail"])
                self.assertNotIn("Traceback", body["detail"])

    # 7c. Chaos: Concurrent PATCH /api/v1/config/candidate race with stale ETag -> 412
    def test_chaos_concurrent_patch_candidate_race_stale_etag_412(self):
        auth = {"X-Lapis-Token": self.token}
        state_lock = threading.Lock()
        gen_state = {"gen": 900}
        entered_stage = threading.Event()
        release_stage = threading.Event()

        base_config = MOCK_RESPONSES["GET config\n"]

        def dynamic_config():
            with state_lock:
                g = gen_state["gen"]
            return base_config.replace("generation=900", f"generation={g}")

        def stage_900_winner():
            entered_stage.set()
            release_stage.wait(timeout=2.0)
            with state_lock:
                gen_state["gen"] = 901
            return "OK generation=901\n"

        class _RaceHandler(_QuietHandler):
            TOKEN = self.token
            SOCK_PATH = self.sock_path
            log_lines = []

        srv = LapisHTTPServer(("127.0.0.1", 0), _RaceHandler, main_slots=8, sse_slots=4)
        port = srv.server_address[1]
        t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
        t_srv.start()

        def send_patch(mode_val: str, results: dict, key: str):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                body = json.dumps({"mode": mode_val}).encode("utf-8")
                conn.request(
                    "PATCH",
                    "/api/v1/config/candidate",
                    body=body,
                    headers={
                        **auth,
                        "Content-Type": "application/merge-patch+json",
                        "If-Match": '"local:900"',
                    },
                )
                resp = conn.getresponse()
                results[key] = (resp.status, dict(resp.getheaders()), resp.read())
            finally:
                conn.close()

        results = {}
        try:
            with mock.patch.dict(MOCK_RESPONSES, {
                "GET config\n": dynamic_config,
                "STAGE 900 SET mode enforce\n": stage_900_winner,
            }):
                t1 = threading.Thread(target=send_patch, args=("enforce", results, "winner"), daemon=True)
                t1.start()
                self.assertTrue(entered_stage.wait(timeout=2.0))
                # Start concurrent stale-ETag PATCH while winner is still staging;
                # release winner so generation advances to 901 before loser completes.
                t2 = threading.Thread(target=send_patch, args=("observe", results, "loser"), daemon=True)
                t2.start()
                time.sleep(0.05)
                release_stage.set()
                t1.join(timeout=3.0)
                t2.join(timeout=3.0)

            s_win, h_win, b_win = results["winner"]
            self.assertEqual(s_win, 200, b_win)
            self.assertEqual(h_win.get("ETag"), '"local:901"')

            s_lose, h_lose, b_lose = results["loser"]
            lose_body = self._assert_problem(
                s_lose, h_lose, b_lose, 412, "etag_mismatch", expected_instance="/api/v1/config/candidate"
            )
            self.assertEqual(lose_body.get("current_etag"), '"local:901"')
        finally:
            srv.shutdown()
            srv.server_close()
            t_srv.join(timeout=2)


if __name__ == "__main__":
    unittest.main()

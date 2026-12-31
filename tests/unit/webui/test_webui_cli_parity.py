# SPDX-License-Identifier: GPL-2.0-only
"""Parity, streaming, OpenAPI, and static security tests for the LAPIS Web CLI overhaul."""

import ast
import json
import unittest
from unittest import mock

try:
    from .helpers import MOCK_RESPONSES, ROOT, WebUITestMixin
except ImportError:
    from helpers import MOCK_RESPONSES, ROOT, WebUITestMixin

from lapis_ui.auth import ApiRateLimiter, hash_bearer_token


_TUI_MOCK_REPLIES = {
    "GET traffic\n": (
        "OK attachment=123.000000000 sample_ns=123000000000 rx=512 pass=412 drop=100\n"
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
    "GET directional-traffic\n": (
        "OK sample_ns=9007199254740993 "
        "in_rx=800 in_pass=720 in_drop=80 out_rx=400 out_pass=380 out_drop=20\n"
    ),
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
        "t=1700000001 b=10,20,5,1,0,0,0,0\n"
        "t=1700000002 b=12,18,4,0,0,0,0,0\n"
    ),
    "GET latency-history combined\n": (
        "OK source=combined\n"
        "t=1700000001 b=10,20,5,1,0,0,0,0\n"
    ),
    "GET latency-history passive\n": (
        "OK source=passive\n"
        "t=1700000003 b=7,9,2,1,0,0,0,0\n"
    ),
    "GET latency-history active\n": (
        "OK source=active\n"
        "t=1700000004 b=3,4,1,0,0,0,0,0\n"
    ),
}


def _parse_sse_events(raw: bytes):
    """Parse SSE text into a list of (event_name, data_str) tuples."""
    text = raw.decode("utf-8", errors="replace")
    events = []
    event_name = None
    data_lines = []
    for line in text.splitlines():
        if line == "":
            if event_name is not None or data_lines:
                events.append((event_name, "\n".join(data_lines)))
                event_name = None
                data_lines = []
        elif line.startswith("event:"):
            event_name = line[len("event:"):].strip()
        elif line.startswith("data:"):
            data_lines.append(line[len("data:"):].strip())
    if event_name is not None or data_lines:
        events.append((event_name, "\n".join(data_lines)))
    return events


class TestWebUICliParity(WebUITestMixin, unittest.TestCase):
    """Verify native lapisctl parity, CLI banner, TUI live streaming, OpenAPI, and static safety."""

    def setUp(self):
        super().setUp()
        self.daemon.seen_cmds.clear()
        self._orig_limiter = self.handler_cls.CLI_RATE_LIMITER
        self.handler_cls.CLI_RATE_LIMITER = ApiRateLimiter(max_requests=120, window_seconds=60.0)

        self._obs_raw = "lapis_parity_obs_" + "1" * 20
        self._adm_raw = "lapis_parity_adm_" + "3" * 20
        self._tokens = {
            hash_bearer_token(self._obs_raw): {
                "user": "parity-observer",
                "role": "observer",
                "scopes": frozenset({"read"}),
            },
            hash_bearer_token(self._adm_raw): {
                "user": "parity-admin",
                "role": "admin",
                "scopes": frozenset({"read", "write", "admin"}),
            },
        }
        self._obs_hdrs = {"Authorization": f"Bearer {self._obs_raw}"}
        self._adm_hdrs = {"Authorization": f"Bearer {self._adm_raw}"}

    def tearDown(self):
        self.handler_cls.CLI_RATE_LIMITER = self._orig_limiter
        if hasattr(self.handler_cls.CLI_RATE_LIMITER, "_buckets"):
            self.handler_cls.CLI_RATE_LIMITER._buckets.clear()
        super().tearDown()

    # ------------------------------------------------------------------
    # 1. GET /api/v1/cli/banner (online and offline daemon states)
    # ------------------------------------------------------------------

    def test_cli_banner_online_and_offline_states(self):
        required_keys = (
            "version",
            "sock_path",
            "connected",
            "role",
            "running_revision",
            "candidate_state",
        )
        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", self._tokens):
            # Online daemon
            s, _, b = self._req("GET", "/api/v1/cli/banner", headers=self._obs_hdrs)
            self.assertEqual(s, 200, b)
            online = json.loads(b)
            for key in required_keys:
                self.assertIn(key, online, f"Missing banner field {key}: {online}")
            self.assertEqual(online["version"], "0.1.0")
            self.assertEqual(online["sock_path"], self.sock_path)
            self.assertTrue(online["connected"])
            self.assertEqual(online["role"], "observer")

            # Offline daemon
            with mock.patch.object(self.handler_cls, "SOCK_PATH", self.missing_sock):
                s_off, _, b_off = self._req("GET", "/api/v1/cli/banner", headers=self._adm_hdrs)
            self.assertEqual(s_off, 200, b_off)
            offline = json.loads(b_off)
            for key in required_keys:
                self.assertIn(key, offline, f"Missing offline banner field {key}: {offline}")
            self.assertEqual(offline["version"], "0.1.0")
            self.assertEqual(offline["sock_path"], self.missing_sock)
            self.assertFalse(offline["connected"])
            self.assertEqual(offline["role"], "admin")

    # ------------------------------------------------------------------
    # 2. Exact 1:1 parity of help / ? / help inspect / help inspect traffic
    # ------------------------------------------------------------------

    def test_help_parity_matches_lapisctl_and_has_no_legacy_branding(self):
        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", self._tokens):
            outputs = {}
            for cmd in ("help", "?", "help inspect", "help inspect traffic"):
                s, _, b = self._req(
                    "POST",
                    "/api/v1/cli/execute",
                    headers=self._obs_hdrs,
                    body={"command": cmd},
                )
                self.assertEqual(s, 200, f"{cmd}: {b}")
                body = json.loads(b)
                self.assertTrue(body["ok"], f"{cmd}: {body}")
                out = body["output"]
                outputs[cmd] = out
                self.assertNotIn(("LAPIS " + "v5"), out, f"Legacy branding in {cmd!r} output")
                self.assertNotIn(("Programmable " + "ACL"), out, f"Legacy branding in {cmd!r} output")

            # Global help and '?' match native lapisctl.c format
            for cmd in ("help", "?"):
                out = outputs[cmd]
                for marker in ("Usage: lapisctl", "Options:", "Groups:", "Exit codes:"):
                    self.assertIn(marker, out, f"Missing {marker!r} in {cmd!r} output")
            self.assertEqual(outputs["help"], outputs["?"])

            # Group help: help inspect
            self.assertIn("Group: inspect", outputs["help inspect"])
            self.assertIn("read-only", outputs["help inspect"])

            # Verb help: help inspect traffic
            self.assertIn("Wire op:", outputs["help inspect traffic"])
            self.assertIn("read-only", outputs["help inspect traffic"])

    # ------------------------------------------------------------------
    # 3. Real-time TUI commands: inspect traffic/latency detail (--interval & --once)
    # ------------------------------------------------------------------

    def test_execute_tui_detail_live_and_once_modes(self):
        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", self._tokens), \
                mock.patch.dict(MOCK_RESPONSES, _TUI_MOCK_REPLIES):
            for cmd in (
                "inspect traffic detail --interval 500",
                "inspect latency detail --interval 500",
            ):
                with self.subTest(live_cmd=cmd):
                    s, _, b = self._req(
                        "POST",
                        "/api/v1/cli/execute",
                        headers=self._obs_hdrs,
                        body={"command": cmd},
                    )
                    self.assertEqual(s, 200, b)
                    res = json.loads(b)
                    self.assertTrue(res["ok"], res)
                    tui = res.get("tui")
                    self.assertIsInstance(tui, dict, f"Expected tui object in {res}")
                    self.assertTrue(tui.get("live"), tui)
                    self.assertEqual(tui.get("interval_ms"), 500, tui)
                    stream_url = tui.get("stream_url", "")
                    self.assertIsInstance(stream_url, str)
                    self.assertIn("/api/v1/cli/stream", stream_url)
                    snapshot = res.get("data") if "data" in res else tui.get("data")
                    self.assertIsNotNone(snapshot, f"Expected initial snapshot data in {res}")

            for cmd in (
                "inspect traffic detail --once",
                "inspect latency detail --once",
            ):
                with self.subTest(once_cmd=cmd):
                    s, _, b = self._req(
                        "POST",
                        "/api/v1/cli/execute",
                        headers=self._obs_hdrs,
                        body={"command": cmd},
                    )
                    self.assertEqual(s, 200, b)
                    res = json.loads(b)
                    self.assertTrue(res["ok"], res)
                    self.assertEqual(res["executor"], "lapisctl")
                    self.assertEqual(res["exit_code"], 0)
                    self.assertTrue(res["output"])
                    self.assertNotIn("tui", res)

    # ------------------------------------------------------------------
    # 4. GET /api/v1/cli/stream SSE frame responses
    # ------------------------------------------------------------------

    def test_cli_stream_sse_traffic_and_latency_oneshot(self):
        endpoints = (
            "/api/v1/cli/stream?mode=traffic&interval_ms=500&oneshot=1",
            "/api/v1/cli/stream?mode=latency&source=passive&oneshot=1",
        )
        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", self._tokens), \
                mock.patch.dict(MOCK_RESPONSES, _TUI_MOCK_REPLIES):
            for path in endpoints:
                with self.subTest(path=path):
                    s, h, b = self._req(
                        "GET",
                        path,
                        headers={**self._obs_hdrs, "Accept": "text/event-stream"},
                    )
                    self.assertEqual(s, 200, b)
                    self.assertEqual(h.get("Content-Type"), "text/event-stream; charset=utf-8")
                    self.assertEqual(h.get("X-Accel-Buffering"), "no")
                    events = _parse_sse_events(b)
                    frame_events = [data for ev, data in events if ev == "frame"]
                    self.assertTrue(frame_events, f"Expected at least one 'event: frame' in {b!r}")
                    payload = json.loads(frame_events[0])
                    self.assertIsInstance(payload, dict)

    # ------------------------------------------------------------------
    # 5. Stream parameter validation (400) and unauthenticated rejection (401)
    # ------------------------------------------------------------------

    def test_cli_stream_validation_and_unauthenticated_rejections(self):
        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", self._tokens):
            bad_queries = (
                "/api/v1/cli/stream?mode=invalid&oneshot=1",
                "/api/v1/cli/stream?mode=traffic&interval_ms=10&oneshot=1",
                "/api/v1/cli/stream?mode=traffic&interval_ms=999999&oneshot=1",
                "/api/v1/cli/stream?mode=latency&source=invalid&oneshot=1",
            )
            for path in bad_queries:
                with self.subTest(bad_query=path):
                    s, _, b = self._req(
                        "GET",
                        path,
                        headers={**self._obs_hdrs, "Accept": "text/event-stream"},
                    )
                    self.assertEqual(s, 400, f"Expected 400 for {path}, got {s}: {b}")

            # Unauthenticated requests to banner and stream -> 401
            for path in (
                "/api/v1/cli/banner",
                "/api/v1/cli/stream?mode=traffic&interval_ms=500&oneshot=1",
            ):
                with self.subTest(unauth_path=path):
                    s, _, b = self._req("GET", path)
                    self.assertEqual(s, 401, f"Expected 401 for {path}, got {s}: {b}")

    # ------------------------------------------------------------------
    # 6. OpenAPI spec includes /api/v1/cli/banner and /api/v1/cli/stream
    # ------------------------------------------------------------------

    def test_openapi_spec_includes_cli_banner_and_stream(self):
        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", self._tokens):
            s, _, b = self._req("GET", "/api/v1/openapi.json", headers=self._obs_hdrs)
            self.assertEqual(s, 200, b)
            spec = json.loads(b)
            paths = spec.get("paths", {})
            self.assertIn("/api/v1/cli/banner", paths)
            self.assertIn("/api/v1/cli/stream", paths)

    # ------------------------------------------------------------------
    # 7. Static security & branding audit on cli_console.py
    # ------------------------------------------------------------------

    def test_static_cli_console_zero_shell_and_clean_help_branding(self):
        src_path = ROOT / "src" / "webui" / "backend" / "lapis_ui" / "cli_console.py"
        source = src_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(src_path))

        forbidden_modules = {"subprocess", "pty"}
        forbidden_os_prefixes = ("exec", "spawn")
        forbidden_os_names = {"system", "popen"}

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    self.assertNotIn(top, forbidden_modules, f"Forbidden import: {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                mod = (node.module or "").split(".")[0]
                self.assertNotIn(mod, forbidden_modules, f"Forbidden import-from: {node.module}")
                if mod == "os":
                    for alias in node.names:
                        self.assertFalse(
                            alias.name in forbidden_os_names
                            or alias.name.startswith(forbidden_os_prefixes),
                            f"Forbidden os import: {alias.name}",
                        )
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if isinstance(node.func.value, ast.Name) and node.func.value.id == "os":
                    attr = node.func.attr
                    self.assertFalse(
                        attr in forbidden_os_names or attr.startswith(forbidden_os_prefixes),
                        f"Forbidden os call: os.{attr}",
                    )
                if isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess":
                    self.fail(f"Forbidden subprocess call: subprocess.{node.func.attr}")

        # Verify cli_console help output contains ZERO legacy branding
        from lapis_ui import cli_console

        for help_cmd in ("help", "?", "help inspect", "help inspect traffic"):
            _st, res = cli_console.execute_cli_command(
                self.handler_cls,
                {"command": help_cmd},
                auth_info={"role": "observer", "user": "obs", "scopes": frozenset({"read"})},
            )
            out = res.get("output", "")
            self.assertNotIn(("LAPIS " + "v5"), out, f"Found legacy version string in {help_cmd!r} output")
            self.assertNotIn(
                ("Programmable " + "ACL"), out, f"Found legacy ACL string in {help_cmd!r} output"
            )


    def test_security_wave1_regressions(self):
        """Regression tests for Wave 1 security & logic audit fixes."""
        from lapis_ui.auth import hash_bearer_token

        op_auth = {"X-Lapis-Token": self.token}
        obs_tok = "lapis_wave1_obs_tok"
        obs_auth = {"Authorization": f"Bearer {obs_tok}"}
        admin_tok = "lapis_wave1_admin_tok"
        admin_auth = {"Authorization": f"Bearer {admin_tok}"}
        admin_tokens = {
            hash_bearer_token(obs_tok): {
                "user": "secobs",
                "role": "observer",
                "scopes": frozenset({"read"}),
            },
            hash_bearer_token(admin_tok): {
                "user": "secadmin",
                "role": "admin",
                "scopes": frozenset({"read", "write", "metrics", "admin"}),
            },
        }

        # 1. Quoted-whitespace IPC wire smuggling rejected in Web CLI
        s, _, raw = self._req("POST", "/api/v1/cli/execute", op_auth, {
            "command": 'ddos block add "1.2.3.4 --permanent" --ttl 60',
        })
        self.assertEqual(s, 400, raw)
        self.assertEqual(json.loads(raw)["code"], "invalid_cli_syntax")

        # 2. Veteran 'sudo lapis' / 'lapis' prefix stripped transparently
        s, _, raw = self._req("POST", "/api/v1/cli/execute", op_auth, {
            "command": "sudo lapis inspect status",
        })
        self.assertEqual(s, 200, raw)
        self.assertTrue(json.loads(raw)["ok"])

        # 3. inspect acl analyze parses raw JSON daemon reply without 'OK ' prefix
        acl_json = '{"ok":true,"summary":{"total_rules":2,"conflicts":0}}'
        with mock.patch.dict(MOCK_RESPONSES, {"GET acl-analyze\n": acl_json + "\n"}):
            s, _, raw = self._req("POST", "/api/v1/cli/execute", op_auth, {
                "command": "inspect acl analyze",
            })
            self.assertEqual(s, 200, raw)
            body = json.loads(raw)
            self.assertTrue(body["ok"])
            self.assertIn("total_rules", body["output"])

        # 4. Observer redaction on /api/v1/diff and Web CLI inspect diff
        diff_json = json.dumps({
            "running_gen": "900",
            "candidate_gen": "901",
            "dirty": True,
            "config_changes": [
                {"field": "mgmt_allow", "running": "10.0.0.1/32", "candidate": "10.0.0.2/32"},
                {"field": "window_ms", "running": "1000", "candidate": "2000"},
            ],
        })
        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", admin_tokens), mock.patch.dict(MOCK_RESPONSES, {"GET diff json\n": "OK " + diff_json + "\n"}):
            s, _, raw = self._req("GET", "/api/v1/diff", obs_auth)
            self.assertEqual(s, 200, raw)
            d = json.loads(raw)
            self.assertTrue(d.get("redacted"))
            self.assertEqual(d["config_changes"][0]["running"], "[REDACTED]")
            self.assertEqual(d["config_changes"][0]["candidate"], "[REDACTED]")
            self.assertEqual(d["config_changes"][1]["candidate"], "2000")

        # 5. Admin RBAC on ip.protected / ip.gateway via PATCH /api/v1/config/candidate
        s, _, raw = self._req(
            "PATCH",
            "/api/v1/config/candidate",
            {**op_auth, "Content-Type": "application/merge-patch+json", "If-Match": '"local:900"'},
            {"ip": {"protected": "198.51.100.10"}},
        )
        self.assertEqual(s, 403, raw)
        self.assertEqual(json.loads(raw)["code"], "admin_required")

        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", admin_tokens):
            s, _, raw = self._req(
                "PATCH",
                "/api/v1/config/candidate",
                {**admin_auth, "Content-Type": "application/merge-patch+json", "If-Match": '"local:900"'},
                {"ip": {"protected": "198.51.100.10"}},
            )
            self.assertEqual(s, 200, raw)

if __name__ == "__main__":
    unittest.main()

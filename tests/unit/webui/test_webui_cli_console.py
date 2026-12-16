# SPDX-License-Identifier: BSD-2-Clause
"""Unit and security tests for the LAPIS v5 (ABI 15) Web CLI Console backend and HTTP endpoints."""

import ast
import json
import pathlib
import unittest
from unittest import mock

try:
    from .helpers import MOCK_RESPONSES, ROOT, WebUITestMixin
except ImportError:
    from helpers import MOCK_RESPONSES, ROOT, WebUITestMixin

from lapis_ui.auth import ApiRateLimiter, hash_bearer_token
from lapis_ui.cli_console import CliError, get_cli_catalog, parse_cli_command


class TestWebUICliConsole(WebUITestMixin, unittest.TestCase):
    """Security, RBAC, catalog, and execution contract tests for /api/v1/cli/*."""

    def setUp(self):
        super().setUp()
        self.daemon.seen_cmds.clear()
        self._orig_limiter = self.handler_cls.CLI_RATE_LIMITER
        self.handler_cls.CLI_RATE_LIMITER = ApiRateLimiter(max_requests=60, window_seconds=60.0)

        self._obs_raw = "lapis_cli_obs_" + "1" * 20
        self._op_raw = "lapis_cli_op_" + "2" * 20
        self._adm_raw = "lapis_cli_adm_" + "3" * 20
        self._tokens = {
            hash_bearer_token(self._obs_raw): {
                "user": "cli-observer",
                "role": "observer",
                "scopes": frozenset({"read"}),
            },
            hash_bearer_token(self._op_raw): {
                "user": "cli-operator",
                "role": "operator",
                "scopes": frozenset({"read", "write"}),
            },
            hash_bearer_token(self._adm_raw): {
                "user": "cli-admin",
                "role": "admin",
                "scopes": frozenset({"read", "write", "admin"}),
            },
        }
        self._obs_hdrs = {"Authorization": f"Bearer {self._obs_raw}"}
        self._op_hdrs = {"Authorization": f"Bearer {self._op_raw}"}
        self._adm_hdrs = {"Authorization": f"Bearer {self._adm_raw}"}

    def tearDown(self):
        self.handler_cls.CLI_RATE_LIMITER = self._orig_limiter
        if hasattr(self.handler_cls.CLI_RATE_LIMITER, "_buckets"):
            self.handler_cls.CLI_RATE_LIMITER._buckets.clear()
        super().tearDown()

    def _assert_problem(self, status, headers, raw, expected_status, expected_code=None):
        self.assertEqual(status, expected_status, raw)
        self.assertEqual(headers.get("Content-Type"), "application/problem+json; charset=utf-8")
        body = json.loads(raw)
        for field in ("type", "title", "status", "detail", "code", "correlation_id"):
            self.assertIn(field, body, f"Missing RFC 9457 field {field}: {body}")
        self.assertEqual(body["status"], expected_status)
        self.assertNotIn("Traceback", body["detail"])
        if expected_code is not None:
            self.assertEqual(body["code"], expected_code)
        return body

    # ------------------------------------------------------------------
    # 1. Static AST security audit: ZERO OS shell / dynamic exec
    # ------------------------------------------------------------------

    def test_static_ast_zero_shell_execution_or_dynamic_eval(self):
        src_path = ROOT / "src" / "webui" / "backend" / "lapis_ui" / "cli_console.py"
        source = src_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(src_path))

        forbidden_modules = {"subprocess", "pty", "commands", "popen2"}
        forbidden_builtins = {"eval", "exec", "compile", "__import__"}
        forbidden_os_attrs = {"system", "popen", "execv", "execl", "execve", "spawnl", "spawnv"}

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    self.assertNotIn(top, forbidden_modules, f"Forbidden import: {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                mod = (node.module or "").split(".")[0]
                self.assertNotIn(mod, forbidden_modules, f"Forbidden import-from: {node.module}")
                for alias in node.names:
                    if mod == "os":
                        self.assertNotIn(alias.name, forbidden_os_attrs, f"Forbidden os import: {alias.name}")
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, forbidden_builtins, f"Forbidden call: {node.func.id}")
                elif isinstance(node.func, ast.Attribute):
                    if isinstance(node.func.value, ast.Name) and node.func.value.id == "os":
                        self.assertNotIn(node.func.attr, forbidden_os_attrs, f"Forbidden os call: os.{node.func.attr}")
                    if isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess":
                        self.fail(f"Forbidden subprocess call: subprocess.{node.func.attr}")
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                self.assertNotIn("/bin/sh", node.value)
                self.assertNotIn("/bin/bash", node.value)

    # ------------------------------------------------------------------
    # 2. Command injection, metacharacters, length/token caps, unsupported
    # ------------------------------------------------------------------

    def test_command_injection_metacharacters_and_unsupported_rejected(self):
        payloads = [
            "inspect status; id",
            "inspect status && id",
            "inspect status || id",
            "inspect status `id`",
            "inspect status $(whoami)",
            "inspect status > /tmp/out",
            "inspect status < /etc/hosts",
            "inspect status \\n",
            "inspect status\rid",
            "inspect status\nid",
            "inspect status\x00id",
            "a" * 1025,
            "inspect status " + " ".join(["arg"] * 64),
            "ACTOR root inspect status",
            "@actor=root inspect status",
            "WITH 0123456789abcdef0123456789abcdef inspect status",
            "inspect acl policy file=/etc/hosts",
            "shell",
            "lapisctl shell",
            "tx batch -",
            "lapisctl tx batch - --gen 900",
            "acl import-json /tmp/policy.json",
        ]
        for raw in payloads:
            with self.subTest(raw=raw[:60]):
                with self.assertRaises(CliError) as ctx:
                    parse_cli_command(raw, role="admin")
                self.assertEqual(ctx.exception.status, 400)

        # Also verify via HTTP endpoint that daemon is never touched
        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", self._tokens):
            for raw in ("inspect status; id", "inspect status $(id)", "shell", "tx batch -", "acl import-json /tmp/x.json"):
                s, h, b = self._req("POST", "/api/v1/cli/execute", headers=self._adm_hdrs, body={"command": raw})
                self._assert_problem(s, h, b, 400)
        self.assertEqual(self.daemon.seen_cmds, [])

    # ------------------------------------------------------------------
    # 3. GET /api/v1/cli/catalog (200, ETag, If-None-Match -> 304, roles)
    # ------------------------------------------------------------------

    def test_cli_catalog_etag_304_and_role_annotations(self):
        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", self._tokens):
            # Observer
            s, h, b = self._req("GET", "/api/v1/cli/catalog", headers=self._obs_hdrs)
            self.assertEqual(s, 200, b)
            etag_obs = h.get("ETag")
            self.assertTrue(etag_obs, "Expected ETag header on /api/v1/cli/catalog")
            cat_obs = json.loads(b)
            self.assertTrue(cat_obs["ok"])
            self.assertEqual(cat_obs["schema_version"], "lapis.v5.1")
            self.assertEqual(cat_obs["version"], "0.1.0")
            self.assertEqual(cat_obs["groups"], ["inspect", "ddos", "acl", "net", "block", "tx", "help"])
            by_id_obs = {c["id"]: c for c in cat_obs["commands"]}
            self.assertTrue(by_id_obs["inspect.status"]["allowed_for_role"])
            self.assertFalse(by_id_obs["ddos.window-ms"]["allowed_for_role"])
            self.assertFalse(by_id_obs["acl.clear"]["allowed_for_role"])

            # If-None-Match -> 304 Not Modified
            s304, _, b304 = self._req(
                "GET",
                "/api/v1/cli/catalog",
                headers={**self._obs_hdrs, "If-None-Match": etag_obs},
            )
            self.assertEqual(s304, 304)
            self.assertEqual(b304, b"")

            # Operator
            s_op, _, b_op = self._req("GET", "/api/v1/cli/catalog", headers=self._op_hdrs)
            self.assertEqual(s_op, 200, b_op)
            by_id_op = {c["id"]: c for c in json.loads(b_op)["commands"]}
            self.assertTrue(by_id_op["inspect.status"]["allowed_for_role"])
            self.assertTrue(by_id_op["ddos.window-ms"]["allowed_for_role"])
            self.assertFalse(by_id_op["acl.clear"]["allowed_for_role"])
            self.assertFalse(by_id_op["net.detach"]["allowed_for_role"])

            # Admin
            s_adm, _, b_adm = self._req("GET", "/api/v1/cli/catalog", headers=self._adm_hdrs)
            self.assertEqual(s_adm, 200, b_adm)
            by_id_adm = {c["id"]: c for c in json.loads(b_adm)["commands"]}
            self.assertTrue(all(c["allowed_for_role"] for c in by_id_adm.values()))

            # Direct helper sanity check
            self.assertEqual(len(get_cli_catalog("admin")["commands"]), len(by_id_adm))

    # ------------------------------------------------------------------
    # 4. POST /api/v1/cli/execute: help & dry-run without touching daemon
    # ------------------------------------------------------------------

    def test_repl_prefixes_preserve_native_output_and_authorization(self):
        from lapis_ui.cli_console import parse_cli_command

        parsed = parse_cli_command("sudo lapis insp traffi det --once", role="observer")
        self.assertEqual(parsed["cli_equivalent"], "lapisctl inspect traffic detail --once")
        self.assertTrue(parsed["tui_once"])

        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", self._tokens):
            status, _, raw = self._req("POST", "/api/v1/cli/execute", headers=self._obs_hdrs,
                                       body={"command": "insp traffi detail --once"})
            self.assertEqual(status, 200, raw)
            result = json.loads(raw)
            self.assertEqual(result["executor"], "lapisctl")
            self.assertIn("LAPIS", result["output"])

            status, _, raw = self._req("POST", "/api/v1/cli/execute", headers=self._obs_hdrs,
                                       body={"command": "insp traffi ?"})
            self.assertEqual(status, 200, raw)
            self.assertIn("inspect traffic", json.loads(raw)["output"])

            for command, expected, reason in [
                ("net to s", 400, "ambiguous_cli_prefix"),
                ("net to se inline ens18 ens20", 403, "admin_required"),
            ]:
                with self.subTest(command=command):
                    status, _, raw = self._req("POST", "/api/v1/cli/execute", headers=self._obs_hdrs,
                                               body={"command": command})
                    self.assertEqual(status, expected, raw)
                    self.assertEqual(json.loads(raw)["code"], reason)

    def test_execute_uses_native_binary_and_does_not_fall_back(self):
        import subprocess

        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", self._tokens):
            native = subprocess.run(
                [self.handler_cls.CLI_BINARY, "--help", "inspect", "status"],
                capture_output=True, check=True, text=True, timeout=3,
            )
            code, _, body = self._req("POST", "/api/v1/cli/execute", headers=self._obs_hdrs,
                                      body={"command": "help inspect status"})
            self.assertEqual(code, 200, body)
            reply = json.loads(body)
            self.assertEqual(reply["executor"], "lapisctl")
            self.assertEqual(reply["exit_code"], 0)
            self.assertEqual(reply["output"], native.stdout.rstrip("\n"))
            count = len(self.daemon.seen_cmds)
            with mock.patch.object(self.handler_cls, "CLI_BINARY", "/nonexistent/lapisctl"):
                code, _, body = self._req("POST", "/api/v1/cli/execute", headers=self._obs_hdrs,
                                          body={"command": "inspect status"})
            self.assertEqual(code, 503, body)
            self.assertEqual(json.loads(body)["code"], "lapisctl_unavailable")
            self.assertEqual(len(self.daemon.seen_cmds), count)

    def test_execute_help_and_dry_run_do_not_touch_daemon(self):
        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", self._tokens):
            # Local help
            s, _, b = self._req("POST", "/api/v1/cli/execute", headers=self._obs_hdrs, body={"command": "help ddos mode"})
            self.assertEqual(s, 200, b)
            data = json.loads(b)
            self.assertTrue(data["ok"])
            self.assertFalse(data["dry_run"])
            self.assertFalse(data["state_changed"])
            self.assertEqual(data["wire_command"], "LOCAL")
            self.assertIn("ddos mode", data["output"])

            # dry_run: true in JSON body
            s, _, b = self._req(
                "POST",
                "/api/v1/cli/execute",
                headers=self._adm_hdrs,
                body={"command": "acl clear", "dry_run": True},
            )
            self.assertEqual(s, 200, b)
            data = json.loads(b)
            self.assertTrue(data["ok"])
            self.assertTrue(data["dry_run"])
            self.assertTrue(data["requires_confirm"])
            self.assertEqual(data["wire_command"], "SET acl clear")
            self.assertEqual(data["cli_equivalent"], "lapisctl acl clear")

            # --dry-run inline flag
            s, _, b = self._req(
                "POST",
                "/api/v1/cli/execute",
                headers=self._op_hdrs,
                body={"command": "ddos window-ms 500 --dry-run"},
            )
            self.assertEqual(s, 200, b)
            data = json.loads(b)
            self.assertTrue(data["dry_run"])
            self.assertEqual(data["wire_command"], "SET window-ms 500")
            self.assertFalse(data["requires_confirm"])

        self.assertEqual(self.daemon.seen_cmds, [])

    # ------------------------------------------------------------------
    # 5. Full RBAC matrix (observer / operator / admin)
    # ------------------------------------------------------------------

    def test_execute_rbac_matrix_observer_operator_admin(self):
        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", self._tokens):
            # Observer allowed on RO
            s, _, b = self._req("POST", "/api/v1/cli/execute", headers=self._obs_hdrs, body={"command": "inspect status"})
            self.assertEqual(s, 200, b)
            self.assertFalse(json.loads(b)["state_changed"])

            # Observer blocked on OPS mutation -> 403
            s, h, b = self._req("POST", "/api/v1/cli/execute", headers=self._obs_hdrs, body={"command": "ddos window-ms 500"})
            self._assert_problem(s, h, b, 403, "operator_required")

            # Operator allowed on OPS mutation -> 200 + state_changed=True
            s, _, b = self._req("POST", "/api/v1/cli/execute", headers=self._op_hdrs, body={"command": "ddos window-ms 500"})
            self.assertEqual(s, 200, b)
            res = json.loads(b)
            self.assertTrue(res["ok"])
            self.assertTrue(res["state_changed"])
            self.assertIn("STAGE 900 SET window-ms 500", res["wire_command"])

            # Operator blocked on ADMIN commands -> 403
            admin_cmds = [
                "ddos mode observe",
                "acl clear",
                "net detach",
                "tx discard",
                "block add 1.2.3.4 all --permanent",
            ]
            for cmd in admin_cmds:
                with self.subTest(operator_blocked=cmd):
                    s, h, b = self._req("POST", "/api/v1/cli/execute", headers=self._op_hdrs, body={"command": cmd})
                    self._assert_problem(s, h, b, 403, "admin_required")

            # Admin allowed on ADMIN command (with dry_run or confirmation)
            s, _, b = self._req(
                "POST",
                "/api/v1/cli/execute",
                headers=self._adm_hdrs,
                body={"command": "ddos mode observe", "confirm_destructive": True},
            )
            self.assertEqual(s, 200, b)
            self.assertTrue(json.loads(b)["state_changed"])

    # ------------------------------------------------------------------
    # 6. Destructive 409 confirmation_required -> succeeds with confirm
    # ------------------------------------------------------------------

    def test_destructive_confirmation_gate_409_then_200(self):
        inst = "a1b2c3d4" * 4
        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", self._tokens), \
                mock.patch.dict(MOCK_RESPONSES, {"GET identity\n": f"OK instance_id={inst} boot_id=1\n"}):
            # Without confirm_destructive -> 409 with cli_equivalent and wire_command
            s, h, b = self._req("POST", "/api/v1/cli/execute", headers=self._adm_hdrs, body={"command": "net detach"})
            prob = self._assert_problem(s, h, b, 409, "confirmation_required")
            self.assertEqual(prob["cli_equivalent"], "lapisctl net detach")
            self.assertEqual(prob["wire_command"], "DETACH")
            self.assertTrue(prob["destructive"])
            self.assertEqual(self.daemon.seen_cmds, [])

            # With confirm_destructive: true -> 200 + state_changed=True + WITH <instance_id>
            s2, _, b2 = self._req(
                "POST",
                "/api/v1/cli/execute",
                headers=self._adm_hdrs,
                body={"command": "net detach", "confirm_destructive": True},
            )
            self.assertEqual(s2, 200, b2)
            res = json.loads(b2)
            self.assertTrue(res["ok"])
            self.assertTrue(res["state_changed"])
            self.assertEqual(res["wire_command"], "DETACH")
            self.assertTrue(
                any(f"WITH {inst} " in c and c.endswith(" DETACH") for c in self.daemon.seen_cmds),
                f"Expected WITH <instance_id> <op_id> DETACH in {self.daemon.seen_cmds}",
            )

    # ------------------------------------------------------------------
    # 7. Observer mgmt_* redaction on inspect config
    # ------------------------------------------------------------------

    def test_observer_and_flag_redaction_on_inspect_config(self):
        secret_cfg = (
            "OK revision=15 generation=900 mode=enforce mgmt_src=10.99.0.5 "
            "mgmt_dst=10.99.0.1 mgmt_port=2222 mgmt_pps=500 window_ms=1000\n"
        )
        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", self._tokens), \
                mock.patch.dict(MOCK_RESPONSES, {"GET running-config\n": secret_cfg}):
            # Observer always gets redacted output
            s, _, b = self._req(
                "POST",
                "/api/v1/cli/execute",
                headers=self._obs_hdrs,
                body={"command": "inspect config running"},
            )
            self.assertEqual(s, 200, b)
            out = json.loads(b)["output"]
            self.assertNotIn("10.99.0.5", out)
            self.assertNotIn("2222", out)
            self.assertIn("mgmt_src=[REDACTED]", out)
            self.assertIn("mgmt_port=[REDACTED]", out)

            # Admin without --redact sees full mgmt_*
            s_adm, _, b_adm = self._req(
                "POST",
                "/api/v1/cli/execute",
                headers=self._adm_hdrs,
                body={"command": "inspect config running"},
            )
            self.assertEqual(s_adm, 200, b_adm)
            self.assertIn("10.99.0.5", json.loads(b_adm)["output"])

            # Admin with --redact gets redacted output
            s_red, _, b_red = self._req(
                "POST",
                "/api/v1/cli/execute",
                headers=self._adm_hdrs,
                body={"command": "inspect config running --redact"},
            )
            self.assertEqual(s_red, 200, b_red)
            out_red = json.loads(b_red)["output"]
            self.assertNotIn("10.99.0.5", out_red)
            self.assertIn("mgmt_src=[REDACTED]", out_red)

    # ------------------------------------------------------------------
    # 8. Strict 422 unknown_field rejection
    # ------------------------------------------------------------------

    def test_execute_strict_unknown_field_422(self):
        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", self._tokens):
            s, h, b = self._req(
                "POST",
                "/api/v1/cli/execute",
                headers=self._adm_hdrs,
                body={"command": "inspect status", "unexpected_param": True},
            )
            self._assert_problem(s, h, b, 422, "unknown_field")

    # ------------------------------------------------------------------
    # 9. Rate limiter 429 rate_limited + Retry-After header
    # ------------------------------------------------------------------

    def test_execute_rate_limiter_429_and_retry_after(self):
        low_limiter = ApiRateLimiter(max_requests=2, window_seconds=60.0)
        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", self._tokens), \
                mock.patch.object(self.handler_cls, "CLI_RATE_LIMITER", low_limiter):
            s1, _, b1 = self._req("POST", "/api/v1/cli/execute", headers=self._op_hdrs, body={"command": "help"})
            self.assertEqual(s1, 200, b1)
            s2, _, b2 = self._req("POST", "/api/v1/cli/execute", headers=self._op_hdrs, body={"command": "help"})
            self.assertEqual(s2, 200, b2)

            s3, h3, b3 = self._req("POST", "/api/v1/cli/execute", headers=self._op_hdrs, body={"command": "help"})
            self._assert_problem(s3, h3, b3, 429, "rate_limited")
            retry_after = h3.get("Retry-After")
            self.assertIsNotNone(retry_after)
            self.assertGreaterEqual(int(retry_after), 1)

    # ------------------------------------------------------------------
    # 10. State change on staged and live mutations
    # ------------------------------------------------------------------

    def test_state_changed_true_on_staged_and_live_mutations(self):
        inst = "f0e1d2c3" * 4
        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", self._tokens), \
                mock.patch.dict(MOCK_RESPONSES, {"GET identity\n": f"OK instance_id={inst} boot_id=1\n"}):
            # Staged mutation (acl rule add)
            s1, _, b1 = self._req(
                "POST",
                "/api/v1/cli/execute",
                headers=self._op_hdrs,
                body={"command": "acl rule add seq=10 dir=ingress stage=pre if=global act=drop proto=udp", "generation": "900"},
            )
            self.assertEqual(s1, 200, b1)
            r1 = json.loads(b1)
            self.assertTrue(r1["state_changed"])
            self.assertEqual(r1["lifecycle"], "staged")
            self.assertTrue(r1["wire_command"].startswith("STAGE 900 SET acl rule add "))

            # Live operational block mutation
            s2, _, b2 = self._req(
                "POST",
                "/api/v1/cli/execute",
                headers=self._op_hdrs,
                body={"command": "block add 203.0.113.42 tcp --ttl 120"},
            )
            self.assertEqual(s2, 200, b2)
            r2 = json.loads(b2)
            self.assertTrue(r2["state_changed"])
            self.assertEqual(r2["lifecycle"], "live")
            self.assertEqual(r2["wire_command"], "BLOCK 203.0.113.42 tcp 120")

            # Read-only tx validate -> state_changed=False
            s3, _, b3 = self._req(
                "POST",
                "/api/v1/cli/execute",
                headers=self._obs_hdrs,
                body={"command": "tx validate"},
            )
            self.assertEqual(s3, 200, b3)
            r3 = json.loads(b3)
            self.assertFalse(r3["state_changed"])



    def test_round3_6_7_8_hardening_and_chaos_regression(self):
        """Regression tests for Rounds 2, 3, 6, 7, 8: subcommands, label smuggling, scope bypass, ABI 15 bounds, daemon-down chaos."""
        from lapis_ui import cli_console

        # Round 2: inspect traffic history/class & latency history
        self.assertEqual(cli_console.parse_cli_command("inspect traffic history", role="observer")["wire_command"], "GET traffic-history")
        self.assertEqual(cli_console.parse_cli_command("inspect traffic class", role="observer")["wire_command"], "GET class-traffic")
        self.assertEqual(cli_console.parse_cli_command("inspect latency history passive", role="observer")["wire_command"], "GET latency-history passive")

        # Round 3: wire-token smuggling via --label whitespace blocked
        with self.assertRaises(cli_console.CliError) as ctx:
            cli_console.parse_cli_command("tx commit --label 'ok PERSIST pwned'", role="operator")
        self.assertEqual(ctx.exception.status, 400)

        # Round 7: ABI 15 bounds (NBOGON_ALLOW=4 -> 0..3, NREFL=8 -> 0..7)
        for bad in ("ddos allow 4 10.0.0.0 255.0.0.0", "ddos refl-port 8 123"):
            with self.assertRaises(cli_console.CliError) as ctx:
                cli_console.parse_cli_command(bad, role="admin")
            self.assertEqual(ctx.exception.status, 400)

        # Round 6: read-only scoped token cannot execute OPS or ADMIN CLI commands
        with self.assertRaises(cli_console.CliError) as ctx:
            cli_console.execute_cli_command(
                None,
                {"command": "ddos window-ms 500"},
                auth_info={"role": "admin", "user": "ro-token", "scopes": frozenset({"read"})},
            )
        self.assertEqual(ctx.exception.status, 403)
        self.assertEqual(ctx.exception.code, "insufficient_scope")

        # Round 8 Chaos: dead daemon socket returns sanitized 503 without leaking paths or tracebacks
        class _DeadHandler:
            SOCK_PATH = "/nonexistent/secret_internal_dir/lapisd.sock"
            def _invalidate_samples(self): pass
            def _notify_sse_change(self, reason=""): pass

        with self.assertRaises(cli_console.CliError) as ctx:
            cli_console.execute_cli_command(
                _DeadHandler(),
                {"command": "inspect status"},
                auth_info={"role": "observer", "user": "obs", "scopes": frozenset({"read"})},
            )
        self.assertIn(ctx.exception.status, (502, 503))
        self.assertNotIn("secret_internal_dir", ctx.exception.detail)
        self.assertNotIn("Traceback", ctx.exception.detail)


if __name__ == "__main__":
    unittest.main()

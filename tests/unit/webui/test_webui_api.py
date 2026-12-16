# SPDX-License-Identifier: BSD-2-Clause
"""API, config/generation, blocks, ACL, operations, and UI rendering tests for WebUI."""

import json
import os
import pathlib
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from contextlib import contextmanager
from unittest import mock

try:
    from .helpers import (
        MOCK_RESPONSES,
        WebUITestMixin,
        daemon_client,
        daemon_manager,
        telemetry_hub,
        telemetry_log,
        web_server,
    )
except ImportError:
    from helpers import (
        MOCK_RESPONSES,
        WebUITestMixin,
        daemon_client,
        daemon_manager,
        telemetry_hub,
        telemetry_log,
        web_server,
    )


@contextmanager
def _topology_broker(handler, path, base_path):
    from lapis_ui import startup_topology
    from tests.unit.test_lapisctl import MockCtlServer

    restart = mock.Mock()
    broker_path = path.with_suffix(".sock")

    def reply(command):
        try:
            return startup_topology._handle(
                command, path, base_path, lambda: ["ens18", "ens20"], restart,
            ) + "\n"
        except ValueError as exc:
            return f"ERR 400 {exc}\n"

    broker = MockCtlServer(broker_path, reply)
    try:
        with mock.patch.object(daemon_manager, "LAPIS_SOCK_DEFAULT", handler.SOCK_PATH), \
             mock.patch.object(startup_topology, "SOCKET_PATH", str(broker_path)), \
             mock.patch.object(startup_topology, "_peer_uid", return_value=0):
            yield restart
    finally:
        broker.close()


class TestWebUIApi(WebUITestMixin, unittest.TestCase):
    def test_v2_operation_replay_does_not_resend_and_conflict_is_reported(self):
        from lapis_ui.operations import OperationsStore

        auth = {"X-Lapis-Token": self.token}
        op, instance = "a" * 32, "b" * 32
        body = {"id": op, "instance": instance, "action": "stage",
                "arguments": {"generation": "900", "commands": ["SET mode enforce"]}}
        journal = OperationsStore(pathlib.Path(self._tmp.name) / "test-v2-operations.sqlite3")
        with mock.patch.object(self.handler_cls, "OPERATIONS", journal):
            initial = len(self.daemon.seen_cmds)
            status, _, raw = self._req("POST", "/api/v1/operations", auth, body)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(raw)["operation"]["state"], "accepted")
            self.assertTrue(any(f"WITH {instance} {op} STAGE 900" in cmd for cmd in self.daemon.seen_cmds[initial:]))
            after = len(self.daemon.seen_cmds)
            status, _, raw = self._req("POST", "/api/v1/operations", auth, body)
            self.assertEqual(status, 200)
            self.assertTrue(json.loads(raw)["replayed"])
            self.assertEqual(len(self.daemon.seen_cmds), after)
            body["arguments"]["generation"] = "901"
            status, headers, raw = self._req("POST", "/api/v1/operations", auth, body)
            self.assertEqual(status, 422)
            self.assertIn("application/problem+json", headers["Content-Type"])
            self.assertEqual(json.loads(raw)["code"], "idempotency_payload_mismatch")

    def test_rejected_operation_replays_as_a_conflict_and_detail_remains_readable(self):
        from lapis_ui.operations import OperationsStore

        auth = {"X-Lapis-Token": self.token}
        op, instance = "e" * 32, "b" * 32
        body = {"id": op, "instance": instance, "action": "rollback", "arguments": {"generation": "900"}}
        command = f"WITH {instance} {op} ROLLBACK IF 900\n"
        journal = OperationsStore(pathlib.Path(self._tmp.name) / "test-v2-rejected.sqlite3")
        with mock.patch.object(self.handler_cls, "OPERATIONS", journal), \
                mock.patch.dict(MOCK_RESPONSES, {command: "ERR no pending confirmed commit\n"}):
            _, _, raw = self._req("POST", "/api/v1/operations", auth, body)
            self.assertEqual(json.loads(raw)["operation"]["state"], "rejected")
            after = len(self.daemon.seen_cmds)
            status, _, raw = self._req("POST", "/api/v1/operations", auth, body)
            replay = json.loads(raw)
            self.assertEqual(status, 409)
            self.assertFalse(replay["ok"])
            self.assertEqual(replay["operation"]["state"], "rejected")
            self.assertEqual(len(self.daemon.seen_cmds), after)
            status, _, raw = self._req("GET", f"/api/v1/operations/{op}", auth)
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
                status, _, raw = self._req("POST", "/api/v1/operations", auth, body)
                self.assertEqual(status, 503)
                self.assertEqual(json.loads(raw)["code"], "journal_unavailable")
                bad = {**body, "action": "rollback", "instance": ""}
                self.assertEqual(self._req("POST", "/api/v1/operations", auth, bad)[0], 409)
                bad = {**body, "action": "rollback", "arguments": {"generation": "invalid"}}
                self.assertEqual(self._req("POST", "/api/v1/operations", auth, bad)[0], 400)
                self.assertEqual(len(self.daemon.seen_cmds), before)
                for action in ("rollback", "cancel-commit"):
                    body["action"] = action
                    status, _, raw = self._req("POST", "/api/v1/operations", auth, body)
                    reply = json.loads(raw)
                    self.assertEqual(status, 200)
                    self.assertEqual(reply["operation"]["state"], "accepted")
                    self.assertFalse(reply["journal_available"])
                    self.assertTrue(self.daemon.seen_cmds[-1].endswith(f"WITH {instance} {op} {action.upper()} IF 900"))

    def test_confirm_reports_kernel_acceptance_while_persistence_is_pending(self):
        from lapis_ui.operations import OperationsStore

        auth = {"X-Lapis-Token": self.token}
        instance = "b" * 32
        journal = OperationsStore(pathlib.Path(self._tmp.name) / "test-v2-confirm.sqlite3")
        with mock.patch.object(self.handler_cls, "OPERATIONS", journal):
            for i, daemon_reply in enumerate(("OK confirmed persistence=pending", "ERR kernel confirmed; persistence pending")):
                op = f"{i:032x}"
                command = f"WITH {instance} {op} CONFIRM IF 900\n"
                body = {"id": op, "instance": instance, "action": "confirm", "arguments": {"generation": "900"}}
                with mock.patch.dict(MOCK_RESPONSES, {command: daemon_reply + "\n"}):
                    status, _, raw = self._req("POST", "/api/v1/operations", auth, body)
                result = json.loads(raw)
                self.assertEqual(status, 200)
                self.assertEqual(result.get("persistence"), "pending")
                self.assertEqual(result["operation"]["state"], "accepted")
                self.assertEqual(journal.operation(op)["state"], "accepted")

    def test_manual_rollback_response_reports_remaining_recovery(self):
        from lapis_ui.operations import OperationsStore

        auth = {"X-Lapis-Token": self.token}
        op, instance = "c" * 32, "b" * 32
        command = f"WITH {instance} {op} ROLLBACK IF 900\n"
        body = {"id": op, "instance": instance, "action": "rollback", "arguments": {"generation": "900"}}
        journal = OperationsStore(pathlib.Path(self._tmp.name) / "test-v2-rollback-recovery.sqlite3")
        with mock.patch.object(self.handler_cls, "OPERATIONS", journal), \
                mock.patch.dict(MOCK_RESPONSES, {command: "OK rolled-back recovery=pending\n"}):
            status, _, raw = self._req("POST", "/api/v1/operations", auth, body)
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
            status, _, raw = self._req("GET", "/api/v1/live", auth)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(raw)["status"]["instance_id"], instance)
            self.assertNotIn("GET blocked", self.daemon.seen_cmds[baseline:])
            baseline = len(self.daemon.seen_cmds)
            status, _, raw = self._req("GET", "/api/v1/overview", auth)
            self.assertEqual(status, 200)
            self.assertIsNone(json.loads(raw)["blocked_count"])
            self.assertNotIn("GET blocked", self.daemon.seen_cmds[baseline:])
            self.assertNotIn("GET v5-sources", self.daemon.seen_cmds[baseline:])

    def test_health_and_rss(self):
        s, _, b = self._req("GET", "/api/v1/health")
        self.assertEqual(s, 200)
        d = json.loads(b)
        self.assertTrue(d["ok"])
        self.assertGreater(d["rss_mb"], 0)
        self.assertLess(d["rss_mb"], 80)
        auth = {"X-Lapis-Token": self.token}
        self.assertEqual(self._req("GET", "/api/v1/ready", headers=auth)[0], 200)

    def test_snapshot_config_and_set_commands(self):
        auth = {"X-Lapis-Token": self.token}
        before = len(self.daemon.seen_cmds)
        s, _, b = self._req("GET", "/api/v1/overview", headers=auth)
        self.assertEqual(s, 200)
        snap = json.loads(b)
        self.assertTrue(snap["ok"])
        self.assertTrue(snap["status"]["running"])
        self.assertEqual(snap["status"]["revision"], "15")
        self.assertIs(snap["status"]["pending_confirm"], False)
        self.assertEqual(len(snap["modes"]), 2)
        self.assertEqual(snap["traffic"]["rx"], "512")
        self.assertEqual(snap["traffic"]["drop"], "100")
        self.assertEqual(snap["storage"]["state"], "ok")

        s, _, b = self._req("GET", "/api/v1/config", headers=auth)
        cfg = json.loads(b)
        self.assertEqual(s, 200)
        self.assertEqual(len(cfg["classes"]), 5)
        self.assertEqual(
            cfg["flags_parsed"],
            {"enforce": False, "challenge": True, "udp_default_drop": True, "unsupported_drop": True,
             "passive": False, "strict_sockets": False, "host_dnat": False, "ipv6_guard_l4": False,
             "ipv6_multicast": False, "blind_egress": False},
        )

        self.assertEqual(len(daemon_client._parse_flags_bitmask(0x7f9)), 9)
        self.assertTrue(all(daemon_client._parse_flags_bitmask(0x7f9).values()))
        parsed_with_blind = daemon_client._parse_flags_bitmask(0x7f9, blind_egress="1")
        self.assertEqual(len(parsed_with_blind), 10)
        self.assertTrue(all(parsed_with_blind.values()))

        patch_hdrs = {**auth, "Content-Type": "application/merge-patch+json", "If-Match": '"local:900"'}
        seen = len(self.daemon.seen_cmds)
        status, _, _ = self._req("PATCH", "/api/v1/config/candidate",
                                 headers={**auth, "Content-Type": "application/merge-patch+json"},
                                 body={"mode": "observe"})
        self.assertEqual(status, 428)
        self.assertEqual(len(self.daemon.seen_cmds), seen)
        status, _, raw = self._req("PATCH", "/api/v1/config/candidate",
                                   headers={**auth, "Content-Type": "application/merge-patch+json", "If-Match": '"local:899"'},
                                   body={"mode": "observe"})
        self.assertEqual(status, 412)
        self.assertEqual(json.loads(raw)["code"], "etag_mismatch")

        # Newline injection & non-SET rejected
        s, _, _ = self._req("PATCH", "/api/v1/config/candidate", headers=patch_hdrs,
                            body={"commands": ["SET mode observe\nBLOCK 1.2.3.4 tcp 60"]})
        self.assertEqual(s, 422)
        s, _, _ = self._req("PATCH", "/api/v1/config/candidate", headers=patch_hdrs,
                            body={"commands": ["BLOCK 1.2.3.4 tcp 60"]})
        self.assertEqual(s, 422)

        # Valid SET commands accepted via PATCH /api/v1/config/candidate
        for cmd in (
            "SET l3-scale normal 1000",
            "SET gcra l1u tcp 500 1000",
            "SET rule tcp atk-ratio 4000",
        ):
            s, _, b = self._req("PATCH", "/api/v1/config/candidate", headers=patch_hdrs, body={"commands": [cmd]})
            self.assertEqual(s, 200)
            self.assertTrue(json.loads(b)["ok"])

    def test_commit_preparation_status_and_scoped_cancellation(self):
        auth = {"X-Lapis-Token": self.token}
        for pending in ("0", "1"):
            response = MOCK_RESPONSES["GET running\n"].rstrip() + (
                f" commit_preparing={pending} commit_preparation=writing commit_generation=901\n"
            )
            with mock.patch.dict(MOCK_RESPONSES, {"GET running\n": response}):
                self.handler_cls.sampler_cache.clear()
                status, _, body = self._req("GET", "/api/v1/status", headers=auth)
                self.assertEqual(status, 200)
                self.assertIs(json.loads(body)["status"]["commit_preparing"], pending == "1")
        self.assertEqual(self._op("cancel-commit", {"generation": "901"})[0], 401)
        self.assertEqual(self._op("cancel-commit", {"generation": "901\nDETACH"}, headers=auth)[0], 400)
        with mock.patch.dict(MOCK_RESPONSES, {"CANCEL-COMMIT IF 901\n": "OK commit cancellation requested\n"}):
            status, _, body = self._op("cancel-commit", {"generation": "901"}, headers=auth)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)["data"], "commit cancellation requested")
            self.assertTrue(any("CANCEL-COMMIT IF 901" in c for c in self.daemon.seen_cmds))

    def test_commit_is_rejected_before_ipc_during_stop_or_restart(self):
        from lapis_ui.operations import OperationsStore

        auth = {"X-Lapis-Token": self.token}
        body = {"seconds": 60, "generation": "900"}
        journal = OperationsStore(pathlib.Path(self._tmp.name) / "test-commit-lifecycle.sqlite3")
        with mock.patch.object(self.handler_cls, "OPERATIONS", journal):
            for index, action in enumerate(("stop", "restart")):
                operation = f"{index:032x}"
                seen = len(self.daemon.seen_cmds)
                with mock.patch.object(daemon_manager, "_ACTION", action):
                    status, _, payload = self._req("POST", "/api/v1/operations", auth, {
                        "id": operation, "instance": "b" * 32, "action": "commit", "arguments": body,
                    })
                    self.assertEqual((status, json.loads(payload)["code"]), (409, "engine_operation_pending"))
                self.assertEqual(journal.operation(operation)["state"], "rejected")
                self.assertEqual(len(self.daemon.seen_cmds), seen)

    def test_lifecycle_journal_records_each_worker_result_after_later_actions(self):
        from lapis_ui.operations import OperationsStore

        from lapis_ui.auth import hash_bearer_token

        admin_tok = "lapis_admin_lifecycle_test_1"
        auth = {"Authorization": f"Bearer {admin_tok}"}
        tokens = {hash_bearer_token(admin_tok): {"user": "adm", "role": "admin", "scopes": frozenset({"read", "write", "metrics", "admin"})}}
        journal = OperationsStore(pathlib.Path(self._tmp.name) / "test-lifecycle-results.sqlite3")
        def fake_systemd(action, unit="lapisd.service"):
            if action == "start":
                return {"ok": False, "code": "systemd_failed", "error": "Unit failed"}, 503
            return {"ok": True, "state": "stopping", "operation": action, "unit": unit, "backend": "systemd"}, 202

        with (mock.patch.object(self.handler_cls, "BEARER_TOKENS", tokens),
              mock.patch.object(self.handler_cls, "OPERATIONS", journal),
              mock.patch.object(self.handler_cls, "ENABLE_LIFECYCLE_API", True),
              mock.patch("lapis_ui.mutations.systemd_lifecycle", side_effect=fake_systemd) as m_sys):
            op_stop = "a" * 32
            op_start = "b" * 32
            st_stop, _, p_stop = self._req("POST", "/api/v1/operations", auth, {
                "id": op_stop, "instance": "c" * 32, "action": "daemon/stop", "arguments": {},
            })
            self.assertEqual(st_stop, 202, p_stop)
            st_start, _, p_start = self._req("POST", "/api/v1/operations", auth, {
                "id": op_start, "instance": "c" * 32, "action": "daemon/start", "arguments": {},
            })
            self.assertEqual(st_start, 503, p_start)
            self.assertEqual(m_sys.call_count, 2)
            self.assertEqual(journal.operation(op_stop)["stage"], "engine:stopped")
            self.assertEqual(journal.operation(op_start)["stage"], "engine:failed")

    def test_lifecycle_worker_schedule_failure_is_known_rejection(self):
        from lapis_ui.operations import OperationsStore
        from lapis_ui.auth import hash_bearer_token

        admin_tok = "lapis_admin_lifecycle_test_2"
        auth = {"Authorization": f"Bearer {admin_tok}"}
        tokens = {hash_bearer_token(admin_tok): {"user": "adm", "role": "admin", "scopes": frozenset({"read", "write", "metrics", "admin"})}}
        journal = OperationsStore(pathlib.Path(self._tmp.name) / "test-lifecycle-rejection.sqlite3")
        failure = {"ok": False, "code": "systemd_unavailable", "error": "systemd control tool is unavailable."}
        with (mock.patch.object(self.handler_cls, "BEARER_TOKENS", tokens),
              mock.patch.object(self.handler_cls, "OPERATIONS", journal),
              mock.patch.object(self.handler_cls, "ENABLE_LIFECYCLE_API", True),
              mock.patch("lapis_ui.mutations.systemd_lifecycle", return_value=(failure, 503))):
            status, _, payload = self._req("POST", "/api/v1/operations", auth, {
                "id": "a" * 32, "instance": "", "action": "daemon/start", "arguments": {},
            })
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(payload)["operation"]["state"], "rejected")

    def test_attach_with_unavailable_daemon_is_known_rejection(self):
        from lapis_ui.operations import OperationsStore

        auth = {"X-Lapis-Token": self.token}
        journal = OperationsStore(pathlib.Path(self._tmp.name) / "test-attach-rejection.sqlite3")
        with mock.patch.multiple(self.handler_cls, OPERATIONS=journal, SOCK_PATH=self.missing_sock):
            status, _, payload = self._req("POST", "/api/v1/operations", auth, {
                "id": "a" * 32, "instance": "b" * 32, "action": "attach",
                "arguments": {"out": "ens18", "topology": "host"},
            })
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(payload)["operation"]["state"], "rejected")

    def test_storage_status_degrades_and_recovers_without_losing_counters(self):
        auth = {"X-Lapis-Token": self.token}
        self.assertEqual(self._req("GET", "/api/v1/storage")[0], 401)
        status, _, payload = self._req("GET", "/api/v1/storage", headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(payload)["event"]["available_bytes"], "8000")
        healthy = json.loads(MOCK_RESPONSES["GET storage json\n"][3:])
        failed = json.loads(json.dumps(healthy))
        failed["event"].update(state="error", write_errors=3, reopen_errors=1, dropped_records=5)
        for response, expected in (("ERR unknown command\n", "unknown"),
                                   ("OK " + json.dumps(failed), "error"),
                                   ("OK " + json.dumps(healthy), "ok")):
            self.handler_cls.sampler_cache.clear()
            with mock.patch.dict(MOCK_RESPONSES, {"GET storage json\n": response}):
                status, _, raw = self._req("GET", "/api/v1/overview", headers=auth)
                snapshot = json.loads(raw)
                self.assertEqual(status, 200)
                self.assertTrue(snapshot["ok"])
                self.assertEqual(snapshot["storage"]["state"], expected)
                self.assertEqual(snapshot["traffic"]["rx"], "512")
                if expected == "error":
                    self.assertEqual(snapshot["storage"]["event"]["write_errors"], "3")
                    self.assertEqual(snapshot["storage"]["event"]["dropped_records"], "5")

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
        self.assertEqual(result["event"]["queued_records"], "42")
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
        self.assertEqual(result["config"]["available_bytes"], "8000")
        auth = {"X-Lapis-Token": self.token}
        with mock.patch.dict(MOCK_RESPONSES, {"GET storage json\n": "OK " + json.dumps(valid)}):
            status, _, raw = self._req("GET", "/api/v1/overview", headers=auth)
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
            status, _, payload = self._op("attach", {"out": "ens18", "in": "ens20", "mode": mode}, headers=auth)
            self.assertEqual(status, 200)
            self.assertTrue(json.loads(payload)["ok"])
            suffix = "" if mode == "auto" else f" {mode}"
            self.assertTrue(any(c.endswith(f"ATTACH ens18 ens20{suffix}") for c in self.daemon.seen_cmds))
        status, _, _ = self._op("attach", {"out": "ens18", "in": "ens20", "mode": "native\nDETACH"}, headers=auth)
        self.assertEqual(status, 400)
        # Inline topology requires inside interface
        self.assertEqual(self._op("attach", {"out": "ens18", "mode": "auto"}, headers=auth)[0], 400)

    def test_topology_status_and_attach_requirements(self):
        auth = {"X-Lapis-Token": self.token}
        host = "OK running=yes attached=yes health=ready topology=host out=ens18 in=none\n"
        with mock.patch.dict(MOCK_RESPONSES, {"STATUS\n": host}):
            code, _, raw = self._req("GET", "/api/v1/events", headers=auth)
            state = json.loads(raw)
            self.assertEqual((code, state["active_topology"], state["out_if"], state["in_if"]),
                             (200, "host", "ens18", ""))
            before = self.daemon.seen_cmds.count("ATTACH ens18 ens20")
            code, _, raw = self._op("attach", {"topology": "inline", "out": "ens18", "in": "ens20"}, headers=auth)
            self.assertEqual(code, 409)
            self.assertIn("requires a daemon restart", json.loads(raw)["error"])
            self.assertEqual(self.daemon.seen_cmds.count("ATTACH ens18 ens20"), before)
        with mock.patch.dict(MOCK_RESPONSES, {"STATUS\n": "OK running=yes attached=no health=standby topology=host\n"}):
            _, _, raw = self._req("GET", "/api/v1/events", headers=auth)
            state = json.loads(raw)
            self.assertEqual((state["active_topology"], state["topology"]), ("standby", "host"))
        with mock.patch.dict(MOCK_RESPONSES, {"STATUS\n": "OK running=yes attached=no health=degraded topology=host health_reason=Host_egress_detach_incomplete\n"}):
            _, _, raw = self._req("GET", "/api/v1/events", headers=auth)
            state = json.loads(raw)
            self.assertEqual((state["active_topology"], state["health_reason"]), ("host", "Host_egress_detach_incomplete"))
        code, _, raw = self._op("attach", {"topology": "inline", "out": "ens18", "in": "ens18"}, headers=auth)
        self.assertEqual(code, 400)
        self.assertIn("different Outside and Inside", json.loads(raw)["error"])

    def test_host_topology_attach_and_service_probe_snapshot(self):
        auth = {"X-Lapis-Token": self.token}
        host_status = MOCK_RESPONSES["STATUS\n"].replace("in=ens20 ", "in=none ").rstrip("\n") + " topology=host\n"
        with mock.patch.dict(MOCK_RESPONSES, {"STATUS\n": host_status}):
            s, _, payload = self._op("attach", {"out": "ens18", "mode": "native"}, headers=auth)
            self.assertEqual(s, 200)
            self.assertTrue(json.loads(payload)["ok"])
            self.assertTrue(any("ATTACH ens18 native" in c for c in self.daemon.seen_cmds))
            self.assertEqual(
                self._op("attach", {"out": "ens18", "in": "ens20", "mode": "auto"}, headers=auth)[0],
                400,
            )

        # Without a probe report, snapshot reports service_probe unavailable
        s, _, b = self._req("GET", "/api/v1/overview", headers=auth)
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
            self.handler_cls.sampler_cache.clear()
            with mock.patch.object(self.handler_cls, "PROBE_REPORT", probe_path):
                s, _, b = self._req("GET", "/api/v1/overview", headers=auth)
                self.assertIn(s, (200, 503))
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
                self.assertEqual(self._op("block", body, headers=auth)[0], 400)
        status, _, payload = self._op("block", {**scoped, "ttl": 300}, headers=auth)
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(payload)["ok"])
        self.assertTrue(any("BLOCK-IPV4 203.0.113.10 tcp 192.168.20.3 443 300" in c for c in self.daemon.seen_cmds))
        wildcard = {**scoped, "ip": "any", "class": "udp"}
        status, _, payload = self._op("unblock", wildcard, headers=auth)
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(payload)["ok"])
        self.assertTrue(any(c.endswith("UNBLOCK-IPV4 any udp 192.168.20.3 443") for c in self.daemon.seen_cmds))
        with mock.patch.dict(MOCK_RESPONSES, {"GET blocked\n":
            "OK\nip=any class=udp dst=192.168.20.3 dport=443 ttl_rem_s=120\n"
            "ip=203.0.113.10 class=tcp ttl_rem_s=45 strikes=3\n"}):
            _, _, payload = self._req("GET", "/api/v1/blocked", headers=auth)
        scoped_row, legacy_row = json.loads(payload)["blocked"]
        self.assertEqual((scoped_row["ip"], scoped_row["dport"]), ("any", "443"))
        self.assertNotIn("dport", legacy_row)

    def test_ingress_rules_make_the_match_explicit(self):
        auth = {"X-Lapis-Token": self.token}
        rule = {"ip": "any", "protocol": "tcp-udp", "dst": "192.168.30.9", "dport": 53, "ttl": 300}
        for changes in ({"dst": "2001:db8::1"}, {"dst": "224.0.0.5"}, {"protocol": "dns"},
                        {"protocol": "icmp-echo"}, {"dport": True}, {"class": "all"}):
            self.assertEqual(self._op("block", {**rule, **changes}, headers=auth)[0], 400)
        for path, body, command in (
            ("block", rule, "BLOCK-IPV4 any tcp-udp 192.168.30.9 53 300"),
            ("block", {**rule, "dport": None, "protocol": "icmp-echo"},
             "BLOCK-IPV4 any icmp-echo 192.168.30.9 any 300"),
            ("unblock", {**{k: v for k, v in rule.items() if k != "ttl"}, "dport": None}, "UNBLOCK-IPV4 any tcp-udp 192.168.30.9 any"),
        ):
            status, _, raw = self._op(path, body, headers=auth)
            self.assertEqual(status, 200)
            self.assertTrue(json.loads(raw)["ok"])
            self.assertTrue(any(c.endswith(command) for c in self.daemon.seen_cmds))

    def test_block_subnet_preview_normalizes_before_mutating(self):
        auth = {"X-Lapis-Token": self.token}
        rule = {"ip": "203.0.113.10/255.255.255.0", "dst": "192.168.30.9/24",
                "protocol": "tcp-udp", "dport": 53, "ttl": 300}
        count = len(self.daemon.seen_cmds)
        status, _, raw = self._req("POST", "/api/v1/blocks/preview", headers=auth, body=rule)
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
            args = rule if path == "block" else {k: v for k, v in rule.items() if k != "ttl"}
            status, _, raw = self._op(path, args, headers=auth)
            self.assertEqual(status, 200)
            self.assertTrue(json.loads(raw)["ok"])
            self.assertTrue(any(c.endswith(command) for c in self.daemon.seen_cmds))
        for dst in ("192.168.30.1/33", "192.168.30.0/0.0.0.255", "192.168.30.0/255.0.255.0",
                    "0.0.0.0/0", "126.0.0.0/7", "2001:db8::/64"):
            status, _, _ = self._req("POST", "/api/v1/blocks/preview", headers=auth, body={**rule, "dst": dst})
            self.assertEqual(status, 400, dst)

    def test_multi_port_intervals_normalize_before_applying(self):
        auth = {"X-Lapis-Token": self.token}
        rule = {"ip": "any", "dst": "192.168.20.3", "protocol": "tcp-udp",
                "ports": "8443, 8000-8100, 443, 8099-8200", "ttl": 300}
        count = len(self.daemon.seen_cmds)
        status, _, raw = self._req("POST", "/api/v1/blocks/preview", headers=auth, body=rule)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["rule"]["ports"], "443,8000-8200,8443")
        self.assertEqual(len(self.daemon.seen_cmds), count)
        for path in ("block", "unblock"):
            args = rule if path == "block" else {k: v for k, v in rule.items() if k != "ttl"}
            status, _, raw = self._op(path, args, headers=auth)
            self.assertEqual(status, 200)
            self.assertTrue(json.loads(raw)["ok"])
        self.assertTrue(any(c.endswith("BLOCK-MULTI any tcp-udp 192.168.20.3 443,8000-8200,8443 300") for c in self.daemon.seen_cmds))
        self.assertTrue(any(c.endswith("UNBLOCK-MULTI any tcp-udp 192.168.20.3 443,8000-8200,8443") for c in self.daemon.seen_cmds))
        for bad in ("0", "65536", "443,", "9000-8000", "1,2,3,4,5,6,7,8,9"):
            status, _, _ = self._req("POST", "/api/v1/blocks/preview", headers=auth, body={**rule, "ports": bad})
            self.assertEqual(status, 400, bad)

    def test_config_advertises_production_model_limit(self):
        reply = MOCK_RESPONSES["GET config\n"].replace("version=0.1.0", "version=0.1.0 build_profile=production model_max=3")
        reply = reply.replace("class=2 model=6", "class=2 model=3")
        with mock.patch.dict(MOCK_RESPONSES, {"GET config\n": reply}):
            status, _, raw = self._req("GET", "/api/v1/config", headers={"X-Lapis-Token": self.token})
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
                status, _, raw = self._op("validate", {"generation": "900"}, headers=auth)
                self.assertEqual(status, expected_status)
                body_json = json.loads(raw)
                self.assertEqual(body_json.get(expected_key, body_json.get("detail")), expected_value)
                self.assertTrue(any(c.endswith("VALIDATE IF 900") for c in self.daemon.seen_cmds))
        self.assertEqual(self._op("validate", {"generation": "x"}, headers=auth)[0], 400)
        self.assertEqual(self._op("validate", {}, headers=auth)[0], 200)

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
            status, _, raw = self._req("GET", "/api/v1/review", headers=auth)
        self.assertEqual(status, 409)
        self.assertEqual(json.loads(raw)["code"], "review_changed")

    def test_review_and_guarded_stage_commit(self):
        auth = {"X-Lapis-Token": self.token}
        s, _, raw = self._req("GET", "/api/v1/review", headers=auth)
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
        s, _, raw = self._req("GET", "/api/v1/revisions?rev=13", headers=auth)
        self.assertEqual(s, 200)
        rev_detail = json.loads(raw)
        self.assertEqual(rev_detail["revision"], "13")
        self.assertEqual(rev_detail["meta"]["tree_id"], "13")
        self.assertEqual(rev_detail["config"]["window_ms"], "1000")
        self.assertEqual(len(rev_detail["services"]), 1)
        self.assertEqual(self._req("GET", "/api/v1/revisions?rev=abc", headers=auth)[0], 400)
        self.assertEqual(self._req("GET", "/api/v1/revisions?rev=999", headers=auth)[0], 404)
        for bad in ("SET mode observe|SET mode enforce", "SET mode observe\nCONFIRM", "COMMIT"):
            self.assertEqual(self._op("stage", {"generation": "900", "commands": [bad]}, headers=auth)[0], 400)
        s, _, raw = self._op("stage", {"generation": "900", "commands": ["SET mode enforce", "SET floor tcp 750"]}, headers=auth)
        self.assertEqual(s, 200)
        self.assertTrue(json.loads(raw)["ok"])
        self.assertTrue(any(c.endswith("STAGE 900 SET mode enforce|SET floor tcp 750") for c in self.daemon.seen_cmds))
        from lapis_ui.auth import hash_bearer_token
        admin_tok = "lapis_admin_rbac_stage_tok"
        admin_auth = {"Authorization": f"Bearer {admin_tok}"}
        admin_tokens = {hash_bearer_token(admin_tok): {"user": "", "role": "admin", "scopes": frozenset({"read", "write", "metrics", "admin"})}}

        # P0-02: operator denied 403 admin_required for SET restore and SET management
        for admin_cmd in ("SET restore 13", "SET management allow 10.0.0.1/32"):
            s_op, _, raw_op = self._op("stage", {"generation": "900", "commands": [admin_cmd]}, headers=auth)
            self.assertEqual(s_op, 403)
            self.assertEqual(json.loads(raw_op)["code"], "admin_required")

        # P0-02: admin with admin scope allowed for SET restore and SET management
        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", admin_tokens):
            s, _, raw = self._op("stage", {"generation": "900", "commands": ["SET restore 13"]}, headers=admin_auth)
            self.assertEqual(s, 200, raw)
            self.assertTrue(any("STAGE 900 SET restore 13" in c for c in self.daemon.seen_cmds))
            s_m, _, raw_m = self._op("stage", {"generation": "900", "commands": ["SET management allow 10.0.0.1/32"]}, headers=admin_auth)
            self.assertEqual(s_m, 200, raw_m)
            self.assertTrue(any("STAGE 900 SET management allow 10.0.0.1/32" in c for c in self.daemon.seen_cmds))

        self.assertEqual(self._op("commit", {"seconds": 60}, headers=auth)[0], 400)
        self.assertEqual(self._op("commit", {"seconds": 60, "generation": "900", "label": "bad|note"}, headers=auth)[0], 400)
        commit_command = "COMMIT 60 IF 900 PERSIST LABEL Branch A\n"
        with mock.patch.dict(MOCK_RESPONSES, {
            commit_command: "OK preparing-commit persist_id=generated-commit-token\n",
        }):
            status, _, raw = self._op(
                "commit", {"seconds": 60, "generation": "900", "label": "Branch A"}, headers=auth,
            )
        self.assertEqual(status, 202)
        self.assertEqual(json.loads(raw)["persist_id"], "generated-commit-token")
        self.assertTrue(any(c.endswith("COMMIT 60 IF 900 PERSIST LABEL Branch A") for c in self.daemon.seen_cmds))
        custom_command = "COMMIT 60 IF 900 PERSIST operator-token\n"
        with mock.patch.dict(MOCK_RESPONSES, {
            custom_command: "OK preparing-commit persist_id=operator-token\n",
        }):
            status, _, raw = self._op(
                "commit", {"seconds": 60, "generation": "900", "persist_id": "operator-token"}, headers=auth,
            )
        self.assertEqual(status, 202)
        self.assertEqual(json.loads(raw)["persist_id"], "operator-token")
        self.assertTrue(any(c.endswith("COMMIT 60 IF 900 PERSIST operator-token") for c in self.daemon.seen_cmds))
        for verb in ("confirm", "rollback"):
            self.assertEqual(self._op(verb, {}, headers=auth)[0], 400)
            self.assertEqual(self._op(verb, {"generation": "900"}, headers=auth)[0], 200)
            self.assertTrue(any(f"{verb.upper()} IF 900" in c for c in self.daemon.seen_cmds))

        self.assertEqual(self._op("discard", {"generation": "900"}, headers=auth)[0], 403)
        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", admin_tokens):
            self.assertEqual(self._op("discard", {"generation": "900"}, headers=admin_auth)[0], 200)

    def test_delete_revision_requires_auth_and_guard(self):
        from lapis_ui.auth import hash_bearer_token

        op_auth = {"X-Lapis-Token": self.token}
        admin_tok = "lapis_admin_rev_del_tok"
        admin_auth = {"Authorization": f"Bearer {admin_tok}"}
        admin_tokens = {hash_bearer_token(admin_tok): {"user": "", "role": "admin", "scopes": frozenset({"read", "write", "metrics", "admin"})}}
        body = {"revision": "14", "generation": "900"}
        self.assertEqual(self._op("revision-delete", body)[0], 401)
        # P0-02: operator denied 403 admin_required
        s_op, _, raw_op = self._op("revision-delete", body, headers=op_auth)
        self.assertEqual(s_op, 403)
        self.assertEqual(json.loads(raw_op)["code"], "admin_required")

        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", admin_tokens):
            for invalid in ("0", "18446744073709551616", "14\n"):
                self.assertEqual(self._op("revision-delete", {**body, "revision": invalid}, headers=admin_auth)[0], 400)
            self.assertEqual(self._op("revision-delete", {"revision": "14"}, headers=admin_auth)[0], 400)
            self.assertEqual(self._op("revision-delete", body, headers={**admin_auth, "Origin": "http://elsewhere.invalid"})[0], 403)
            cmd = "DELETE-REVISION 14 IF 900"
            with mock.patch.dict(MOCK_RESPONSES, {cmd + "\n": "ERR protected\n"}):
                status, _, raw = self._op("revision-delete", body, headers=admin_auth)
                self.assertEqual(status, 409)
                self.assertEqual(json.loads(raw)["error"], "protected")
            status, _, raw = self._op("revision-delete", body, headers=admin_auth)
            self.assertEqual(status, 200)
            self.assertTrue(json.loads(raw)["ok"])
            self.assertEqual(sum(1 for c in self.daemon.seen_cmds if c.endswith(cmd)), 2)

    def test_detach_root_error_points_to_cli(self):
        from lapis_ui.auth import hash_bearer_token

        # P0-02: operator denied 403 admin_required
        s_op, _, raw_op = self._op("detach", {}, headers={"X-Lapis-Token": self.token})
        self.assertEqual(s_op, 403)
        self.assertEqual(json.loads(raw_op)["code"], "admin_required")

        admin_tok = "lapis_admin_detach_tok"
        admin_auth = {"Authorization": f"Bearer {admin_tok}"}
        admin_tokens = {hash_bearer_token(admin_tok): {"user": "", "role": "admin", "scopes": frozenset({"read", "write", "metrics", "admin"})}}
        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", admin_tokens),              mock.patch.dict(MOCK_RESPONSES, {"DETACH\n": "ERR root privileges required\n"}):
            status, _, data = self._op("detach", {}, headers=admin_auth)
        self.assertEqual(status, 403)
        self.assertIn("lapisctl DETACH", json.loads(data)["error"])

    def test_offline_daemon_never_crashes(self):
        prev = self.handler_cls.SOCK_PATH
        self.handler_cls.SOCK_PATH = self.missing_sock
        try:
            auth = {"X-Lapis-Token": self.token}
            s, _, b = self._req("GET", "/api/v1/overview", headers=auth)
            self.assertEqual(s, 200)
            snap = json.loads(b)
            self.assertTrue(snap["ok"])
            self.assertFalse(snap["status"]["running"])
            self.assertIsNone(snap["traffic"])
            self.assertIn("socket not found", snap["status"]["daemon_error"])

            self.assertEqual(self._req("GET", "/api/v1/ready", headers=auth)[0], 503)
            for ep in ("/api/v1/config", "/api/v1/interfaces", "/api/v1/blocked", "/api/v1/services", "/api/v1/mode"):
                s, _, b = self._req("GET", ep, headers=auth)
                self.assertIn(s, (200, 503))
                self.assertFalse(json.loads(b)["ok"])
        finally:
            self.handler_cls.SOCK_PATH = prev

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
                s, _, b = self._req("GET", "/api/v1/history?range=15m", headers=auth)
                self.assertEqual(s, 200)
                d = json.loads(b)
                self.assertTrue(d["ok"])
                self.assertTrue(d["available"])
                self.assertEqual(d["summary"]["total_pass"], "88")
                self.assertEqual(d["summary"]["total_drop"], "22")
                self.assertEqual(d["summary"]["total_rx"], "117")
                self.assertIn("start_ms", d)
                self.assertIn("end_ms", d)
                self.assertIn("time_ms", d["series"][0])
                self.assertEqual(d["event_count"], 1)
                self.assertEqual(len(d["events"]), 1)
                self.assertEqual(d["summary"]["peak_packets_per_sample"], 107)
                self.assertEqual(d["summary"]["attack_windows"], 1)
                self.assertEqual(d["series"][0]["t_rel"], -1.0)
                self.assertTrue(d["series"][1]["break_before"])
                self.assertEqual(len(d["vectors"]), 1)
                self.assertEqual(len(d["incidents"]), 1)
        finally:
            os.unlink(log_path)

    def test_daemon_lifecycle_endpoints(self):
        from lapis_ui.auth import hash_bearer_token

        admin_tok = "lapis_admin_lifecycle_test_3"
        auth = {"Authorization": f"Bearer {admin_tok}"}
        tokens = {hash_bearer_token(admin_tok): {"user": "adm", "role": "admin", "scopes": frozenset({"read", "write", "metrics", "admin"})}}
        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", tokens):
            s, _, raw = self._req("GET", "/api/v1/daemon", headers=auth)
            self.assertEqual(s, 200)
            info = json.loads(raw)
            self.assertTrue(info["ok"])
            self.assertEqual(info["socket_path"], self.sock_path)
            self.assertEqual(info["lifecycle_backend"], "systemd")
            self.assertFalse(info["managed_by_webui"])
            self.assertNotIn("last_spec", info)
            self.assertFalse(info["can_manage"])

            # Disabled by default (403 RFC 9457)
            s_off, h_off, raw_off = self._req("POST", "/api/v1/daemon/lifecycle", headers=auth, body={"action": "start"})
            self.assertEqual(s_off, 403)
            self.assertEqual(h_off.get("Content-Type"), "application/problem+json; charset=utf-8")
            self.assertEqual(json.loads(raw_off)["code"], "lifecycle_api_disabled")

            # P1-13: can_manage is True when ENABLE_LIFECYCLE_API=True even as non-root (euid != 0)
            with mock.patch.object(self.handler_cls, "ENABLE_LIFECYCLE_API", True), \
                 mock.patch.object(daemon_manager, "ENABLE_LIFECYCLE_API", True), \
                 mock.patch("lapis_ui.daemon_manager.os.geteuid", return_value=1000):
                s_en, _, raw_en = self._req("GET", "/api/v1/daemon", headers=auth)
                self.assertEqual(s_en, 200)
                self.assertTrue(json.loads(raw_en)["can_manage"])

                # P0-03: startup override fields rejected with 400 lifecycle_overrides_unsupported
                for override_body in (
                    {"action": "start", "topology": "standby"},
                    {"action": "start", "out_if": "ens18"},
                    {"action": "restart", "profile": "prod"},
                ):
                    s_bad, _, raw_bad = self._req("POST", "/api/v1/daemon/lifecycle", headers=auth, body=override_body)
                    self.assertEqual(s_bad, 400)
                    self.assertEqual(json.loads(raw_bad)["code"], "lifecycle_overrides_unsupported")

                s_inv, _, raw_inv = self._req("POST", "/api/v1/daemon/lifecycle", headers=auth, body={"action": "reload"})
                self.assertEqual(s_inv, 400)
                self.assertEqual(json.loads(raw_inv)["code"], "invalid_lifecycle_action")

            # Mocked systemd_lifecycle delegates start / restart / stop cleanly
            with mock.patch.object(self.handler_cls, "ENABLE_LIFECYCLE_API", True), \
                 mock.patch("lapis_ui.mutations.systemd_lifecycle", side_effect=[
                     ({"ok": True, "state": "starting", "operation": "start", "backend": "systemd"}, 202),
                     ({"ok": True, "state": "starting", "operation": "restart", "backend": "systemd"}, 202),
                     ({"ok": True, "state": "stopping", "operation": "stop", "backend": "systemd"}, 202),
                 ]) as m_sys:
                s1, _, b1 = self._req("POST", "/api/v1/daemon/lifecycle", headers=auth, body={"action": "start"})
                self.assertEqual(s1, 202)
                self.assertEqual(json.loads(b1)["backend"], "systemd")

                s2, _, b2 = self._req("POST", "/api/v1/daemon/lifecycle", headers=auth, body={"action": "restart"})
                self.assertEqual(s2, 202)
                self.assertEqual(json.loads(b2)["operation"], "restart")

                s3, _, b3 = self._req("POST", "/api/v1/daemon/lifecycle", headers=auth, body={"action": "stop"})
                self.assertEqual(s3, 202)
                self.assertEqual(json.loads(b3)["state"], "stopping")
                self.assertEqual([c.args for c in m_sys.call_args_list], [("start",), ("restart",), ("stop",)])

    def test_header_mode_uses_guarded_direct_command_without_an_http_confirm(self):
        from lapis_ui.auth import hash_bearer_token
        from lapis_ui.operations import OperationsStore

        op_auth = {"X-Lapis-Token": self.token}
        admin_tok = "lapis_admin_header_mode_tok"
        admin_auth = {"Authorization": f"Bearer {admin_tok}"}
        admin_tokens = {hash_bearer_token(admin_tok): {"user": "", "role": "admin", "scopes": frozenset({"read", "write", "metrics", "admin"})}}
        operation, instance = "a" * 32, "b" * 32
        journal = OperationsStore(pathlib.Path(self._tmp.name) / "test-header-mode.sqlite3")
        command = f"WITH {instance} {operation} COMMIT MODE observe IF 901"
        replies = {command + "\n": "OK preparing-commit generation=903\n",
                   "GET running\n": "OK mode=observe pending_confirm=0 commit_preparing=0\n"}
        before = len(self.daemon.seen_cmds)
        with (mock.patch.object(self.handler_cls, "OPERATIONS", journal),
              mock.patch.object(self.handler_cls, "BEARER_TOKENS", admin_tokens),
              mock.patch.dict(MOCK_RESPONSES, replies)):
            # Operator is denied 403 admin_required for observe mode
            s_op, _, raw_op = self._req("POST", "/api/v1/operations", op_auth, {
                "id": "c" * 32, "instance": instance, "action": "mode",
                "arguments": {"mode": "observe", "generation": "901"},
            })
            self.assertEqual(s_op, 403, raw_op)
            self.assertEqual(json.loads(raw_op)["code"], "admin_required")
            # Admin is allowed
            status, _, payload = self._req("POST", "/api/v1/operations", admin_auth, {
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
        self.assertEqual(self._op("mode", {"mode": "enforce", "generation": "900"}, headers=cookie)[0], 403)
        auth = {**cookie, "X-Requested-With": "lapis-webui"}
        s_bad, _, _ = self._op("mode", {"mode": "invalid", "generation": "900"}, headers=auth)
        self.assertEqual(s_bad, 400)

        with mock.patch.dict(MOCK_RESPONSES, {"COMMIT MODE enforce IF 900\n": "ERR not attached\n"}):
            s_unattached, _, raw_unattached = self._op("mode", {"mode": "enforce", "generation": "900"}, headers=auth)
            self.assertEqual(s_unattached, 409)
            self.assertIn("not attached", json.loads(raw_unattached)["error"])

        running = iter((
            "OK mode=observe pending_confirm=0 commit_preparing=1 commit_generation=902\n",
            "OK mode=enforce pending_confirm=0 commit_preparing=0 persistence=idle\n",
        ))
        with mock.patch.dict(MOCK_RESPONSES, {
            "GET running\n": lambda: next(running, "ERR unexpected GET running\n"),
            "COMMIT MODE enforce IF 900\n": "OK preparing-commit generation=903\n",
        }):
            s_ok, _, raw_ok = self._op("mode", {"mode": "enforce", "generation": "900"}, headers=auth)
            self.assertEqual(s_ok, 200, raw_ok)
            res = json.loads(raw_ok)
            self.assertTrue(res["ok"])
            self.assertEqual(res["mode"], "enforce")

    def test_web_cli_net_topology_show_and_set(self):
        from lapis_ui.auth import hash_bearer_token

        runtime = pathlib.Path(self._tmp.name)
        env_file = runtime / "cli_lapisd.env"
        env_file.write_text(
            'LAPIS_TOPOLOGY_ARGS="--host ens18"\nLAPIS_XDP_MODE_ARGS=""\n',
            encoding="utf-8",
        )
        admin_tok = "lapis_admin_webcli_topo_test"
        op_tok = "lapis_op_webcli_topo_test"
        admin_auth = {"Authorization": f"Bearer {admin_tok}"}
        op_auth = {"Authorization": f"Bearer {op_tok}"}
        tokens = {
            hash_bearer_token(admin_tok): {"user": "adm", "role": "admin", "scopes": frozenset({"read", "write", "metrics", "admin"})},
            hash_bearer_token(op_tok): {"user": "op", "role": "operator", "scopes": frozenset({"read", "write", "metrics"})},
        }
        managed = env_file.with_suffix(".managed.env")
        with mock.patch.multiple(self.handler_cls, ENABLE_LIFECYCLE_API=False, BEARER_TOKENS=tokens), \
             _topology_broker(self.handler_cls, managed, env_file) as restart:
            s_show, _, b_show = self._req("POST", "/api/v1/cli/execute", headers=op_auth, body={"command": "net topology show"})
            self.assertEqual(s_show, 200, b_show)
            self.assertIn("topology=host out=ens18", json.loads(b_show)["output"])

            # Operator cannot run net topology set (403)
            s_op, _, _ = self._req("POST", "/api/v1/cli/execute", headers=op_auth, body={"command": "net topology set inline ens18 ens20"})
            self.assertEqual(s_op, 403)

            # Admin can run net topology set inline + --restart (with confirm_destructive=True)
            s_set, _, b_set = self._req(
                "POST", "/api/v1/cli/execute", headers=admin_auth,
                body={"command": "net topology set inline ens18 ens20 --xdp-mode native --restart", "confirm_destructive": True},
            )
            self.assertEqual(s_set, 200, b_set)
            res = json.loads(b_set)
            self.assertTrue(res["data"]["saved"])
            self.assertTrue(res["data"]["restarting"])
            restart.assert_called_once_with()
            self.assertIn('LAPIS_TOPOLOGY_ARGS="ens18 ens20"', managed.read_text(encoding="utf-8"))

    def test_daemon_startup_config_read_write_and_restart(self):
        from lapis_ui.auth import hash_bearer_token

        runtime = pathlib.Path(self._tmp.name)
        env_file = runtime / "lapisd.env"
        env_file.write_text(
            '# Custom comment preserved\n'
            'LAPIS_TOPOLOGY_ARGS="--host ens18"\n'
            'LAPIS_XDP_MODE_ARGS=""\n'
            'LAPIS_TCP_OBSERVER_ARGS="--tcp-observer-cgroup /sys/fs/cgroup"\n'
            'LAPIS_EXTRA_FLAG="--keep-me"\n',
            encoding="utf-8",
        )
        admin_tok = "lapis_admin_startup_cfg_test"
        op_tok = "lapis_op_startup_cfg_test"
        admin_auth = {"Authorization": f"Bearer {admin_tok}"}
        op_auth = {"Authorization": f"Bearer {op_tok}"}
        tokens = {
            hash_bearer_token(admin_tok): {"user": "adm", "role": "admin", "scopes": frozenset({"read", "write", "metrics", "admin"})},
            hash_bearer_token(op_tok): {"user": "op", "role": "operator", "scopes": frozenset({"read", "write", "metrics"})},
        }
        managed = env_file.with_suffix(".managed.env")
        with mock.patch.multiple(self.handler_cls, ENABLE_LIFECYCLE_API=False, BEARER_TOKENS=tokens), \
             _topology_broker(self.handler_cls, managed, env_file) as restart:
            # 1. GET returns parsed host config
            s_get, _, b_get = self._req("GET", "/api/v1/daemon/startup-config", headers=admin_auth)
            self.assertEqual(s_get, 200, b_get)
            cfg = json.loads(b_get)
            self.assertTrue(cfg["ok"])
            self.assertEqual(cfg["topology"], "host")
            self.assertEqual(cfg["out_if"], "ens18")
            self.assertEqual(cfg["xdp_mode"], "auto")
            self.assertTrue(cfg["exists"])
            self.assertTrue(cfg["writable"])

            # 2. Operator cannot modify startup config (403)
            s_op, _, _ = self._req(
                "POST", "/api/v1/daemon/startup-config", headers=op_auth,
                body={"topology": "inline", "out_if": "ens18", "in_if": "ens20", "xdp_mode": "native", "restart": False},
            )
            self.assertEqual(s_op, 403)

            # 3. Invalid interface / shell injection / duplicate NICs rejected (400)
            for bad_body in [
                {"topology": "inline", "out_if": "ens18;id", "in_if": "ens20", "xdp_mode": "auto"},
                {"topology": "inline", "out_if": "ens18", "in_if": "ens18", "xdp_mode": "auto"},
                {"topology": "host", "out_if": "lo", "xdp_mode": "auto"},
                {"topology": "host", "out_if": "ens18", "xdp_mode": "bogus"},
            ]:
                s_bad, _, _ = self._req("POST", "/api/v1/daemon/startup-config", headers=admin_auth, body=bad_body)
                self.assertEqual(s_bad, 400, f"expected 400 for {bad_body}")

            # 4. Admin saves Inline (ens18 -> ens20, native) without restart -> 200, clears TCP observer & preserves unrelated lines
            s_save, _, b_save = self._req(
                "POST", "/api/v1/daemon/startup-config", headers=admin_auth,
                body={"topology": "inline", "out_if": "ens18", "in_if": "ens20", "xdp_mode": "native", "restart": False},
            )
            self.assertEqual(s_save, 200, b_save)
            res_save = json.loads(b_save)
            self.assertTrue(res_save["saved"])
            self.assertFalse(res_save["restarting"])
            self.assertEqual(res_save["startup_config"]["topology"], "inline")
            self.assertEqual(res_save["startup_config"]["out_if"], "ens18")
            self.assertEqual(res_save["startup_config"]["in_if"], "ens20")
            self.assertEqual(res_save["startup_config"]["xdp_mode"], "native")
            restart.assert_not_called()
            legacy = env_file.read_text(encoding="utf-8")
            self.assertIn('LAPIS_TOPOLOGY_ARGS="--host ens18"', legacy)
            self.assertIn('LAPIS_EXTRA_FLAG="--keep-me"', legacy)
            written = managed.read_text(encoding="utf-8")
            self.assertIn('LAPIS_TOPOLOGY_ARGS="ens18 ens20"', written)
            self.assertIn('LAPIS_XDP_MODE_ARGS="--require-native"', written)
            self.assertIn('LAPIS_TCP_OBSERVER_ARGS=""', written)

            # 5. Admin saves Host (ens18, generic) with restart=True -> writes env + calls systemd restart -> 202
            s_rst, _, b_rst = self._req(
                "POST", "/api/v1/daemon/startup-config", headers=admin_auth,
                body={"topology": "host", "out_if": "ens18", "xdp_mode": "generic", "restart": True},
            )
            self.assertEqual(s_rst, 202, b_rst)
            res_rst = json.loads(b_rst)
            self.assertTrue(res_rst["saved"])
            self.assertTrue(res_rst["restarting"])
            restart.assert_called_once_with()
            unchanged, _, raw = self._req(
                "POST", "/api/v1/daemon/startup-config", headers=admin_auth,
                body={"topology": "host", "out_if": "ens18", "xdp_mode": "generic", "restart": True},
            )
            self.assertEqual(unchanged, 200, raw)
            self.assertFalse(json.loads(raw)["restarting"])
            restart.assert_called_once_with()
            written2 = managed.read_text(encoding="utf-8")
            self.assertIn('LAPIS_TOPOLOGY_ARGS="--host ens18"', written2)
            self.assertIn('LAPIS_XDP_MODE_ARGS="--generic"', written2)

    def test_daemon_lifecycle_with_delayed_control_socket(self):
        from lapis_ui.operations import OperationsStore
        from lapis_ui.auth import hash_bearer_token

        runtime = pathlib.Path(self._tmp.name)
        journal = OperationsStore(runtime / "test-daemon-lifecycle.sqlite3")
        sock_path = str(runtime / "lifecycle.sock")
        admin_tok = "lapis_admin_lifecycle_test_4"
        auth = {"Authorization": f"Bearer {admin_tok}"}
        tokens = {hash_bearer_token(admin_tok): {"user": "adm", "role": "admin", "scopes": frozenset({"read", "write", "metrics", "admin"})}}

        def status():
            code, _, data = self._req("GET", "/api/v1/daemon", headers=auth)
            self.assertEqual(code, 200)
            return json.loads(data)

        with mock.patch.multiple(self.handler_cls, SOCK_PATH=sock_path, OPERATIONS=journal, ENABLE_LIFECYCLE_API=True, BEARER_TOKENS=tokens), \
             mock.patch.multiple(daemon_manager, ENABLE_LIFECYCLE_API=True, _ACTION=None, _ERROR=""), \
             mock.patch.object(daemon_manager, "_scan_lapis_pids", return_value=[]):
            # A stale filesystem socket does not mean the engine is ready.
            with socket.socket(socket.AF_UNIX) as stale:
                stale.bind(sock_path)
            st_stale = status()
            self.assertTrue(st_stale["socket_exists"])
            self.assertFalse(st_stale["socket_ready"])
            self.assertEqual(st_stale["state"], "stopped")
            self.assertTrue(st_stale["can_manage"])

            # Startup overrides are rejected with 400 on both /daemon/lifecycle and /operations
            s_ov1, _, b_ov1 = self._req("POST", "/api/v1/daemon/lifecycle", headers=auth, body={"action": "start", "topology": "inline"})
            self.assertEqual(s_ov1, 400)
            self.assertEqual(json.loads(b_ov1)["code"], "lifecycle_overrides_unsupported")
            s_ov2, _, b_ov2 = self._req("POST", "/api/v1/operations", headers=auth, body={
                "id": "d" * 32, "instance": "", "action": "daemon/start", "arguments": {"topology": "standby"},
            })
            self.assertEqual(s_ov2, 400)
            self.assertEqual(json.loads(b_ov2)["code"], "lifecycle_overrides_unsupported")

            # While attachment_operation guard is held, lifecycle returns 409 engine_operation_pending
            with daemon_manager.attachment_operation() as acquired:
                self.assertTrue(acquired)
                s_busy, _, b_busy = self._req("POST", "/api/v1/daemon/lifecycle", headers=auth, body={"action": "start"})
                self.assertEqual(s_busy, 409)
                self.assertEqual(json.loads(b_busy)["code"], "engine_operation_pending")

            # Systemd denial returns 403 and marks status failed
            denied = mock.Mock(returncode=1, stdout="", stderr="Polkit denied")
            with mock.patch.object(daemon_manager.subprocess, "run", return_value=denied):
                s_den, _, b_den = self._req("POST", "/api/v1/daemon/lifecycle", headers=auth, body={"action": "restart"})
                self.assertEqual(s_den, 403)
                self.assertEqual(json.loads(b_den)["code"], "systemd_denied")
                self.assertEqual(status()["state"], "failed")

            # Systemd success returns 202 and clears error
            ok_proc = mock.Mock(returncode=0, stdout="", stderr="")
            with mock.patch.object(daemon_manager.subprocess, "run", return_value=ok_proc):
                s_ok, _, b_ok = self._req("POST", "/api/v1/operations", headers=auth, body={
                    "id": "e" * 32, "instance": "", "action": "daemon/start", "arguments": {},
                })
                self.assertEqual(s_ok, 202, b_ok)
                self.assertEqual(journal.operation("e" * 32)["stage"], "engine:running")
            os.unlink(sock_path)

    def test_live_events_endpoint_json_and_sse(self):
        auth = {"X-Lapis-Token": self.token}
        self.assertEqual(self._req("GET", "/api/v1/events")[0], 401)
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as tf:
            tf.write(json.dumps({"t": 200.0, "ev": "verdict", "epoch": 10, "d_pass": 120, "d_drop": 15, "d_tx": 2}) + "\n")
            tf.write(json.dumps({"t": 200.5, "ev": "mode", "cls": 2, "mode": 2, "epoch": 10}) + "\n")
            log_path = tf.name
        try:
            with mock.patch.object(self.handler_cls, "TELEMETRY_LOG", log_path):
                # 1. Curated JSON ring-poll mode
                s, hdrs, raw = self._req("GET", "/api/v1/events", headers=auth)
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
                s, hdrs, sse_raw = self._req("GET", "/api/v1/events?oneshot=1", headers={**auth, "Accept": "text/event-stream"})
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
            status = "OK running=yes attached=yes out=ens18 in=ens20 health=ready version=0.1.0 build_profile=v5\n"
            with (mock.patch.object(self.handler_cls, "TELEMETRY_LOG", str(log)),
                  mock.patch.object(telemetry_hub.INTERFACE_RATES, "sample", return_value=rates),
                  mock.patch.dict(MOCK_RESPONSES, {"GET traffic\n": traffic, "STATUS\n": status}),
                  mock.patch.object(telemetry_hub.platform, "node", return_value="lab-firewall"),
                  mock.patch.object(telemetry_hub, "HOST_RESOURCES", telemetry_hub.HostResourceSampler())):
                dash = json.loads(self._req("GET", "/api/v1/overview", headers=auth)[2])
                events = json.loads(self._req("GET", "/api/v1/events", headers=auth)[2])
                for payload in (dash, events):
                    self.assertEqual(payload["interface_rates"], rates)
                    self.assertEqual(payload["verdict_breakdown"], {
                        "elapsed_s": 1, "actions": {"pass": 30, "drop": 0, "tx": 0}, "reasons": {"blocklist": 5},
                    })
                    window = payload["recent_events"][-1]
                    self.assertEqual((window["enforce"], window["duration_s"], window["generation"]), (0, 1, "99"))
                self.assertEqual(dash["host"]["hostname"], "lab-firewall")
                self.assertEqual((dash["status"]["version"], dash["status"]["build_profile"]), ("0.1.0", "v5"))
                services = json.loads(self._req("GET", "/api/v1/services", headers=auth)[2])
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
            state, _, raw = self._op("unblock", {"ipv6": "2001:db8:1::/64"}, headers=auth)
            self.assertEqual(state, 200)
            self.assertTrue(json.loads(raw)["ok"])
            self.assertTrue(any(c.endswith("UNBLOCK-IPV6 2001:db8:1::/64") for c in self.daemon.seen_cmds))
        for body in ({"ipv6": "2001:db8::/32"}, {"ipv6": "fe80::1%eth0"}, {"ipv6": "ff02::1"},
                     {"ipv6": "2001:db8::1", "class": "all"}):
            with self.subTest(body=body):
                self.assertEqual(self._op("unblock", body, headers=auth)[0], 400)

    def test_resource_payload_for_dashboard_and_snapshot(self):
        auth = {"X-Lapis-Token": self.token}
        memory = {"used_bytes": 2048, "total_bytes": 4096, "used_percent": 50}
        host = {"cpu_percent": 37.5, "memory": memory, "load_1m": 0.42, "webui_rss_mb": 20.2}
        daemon = {"rss_bytes": 4 * 1024**2, "uptime_s": 4321}
        with (mock.patch.object(telemetry_hub.HOST_RESOURCES, "sample", return_value=host),
              mock.patch.object(telemetry_hub, "_read_daemon_resources", return_value=daemon) as daemon_read):
            for endpoint in ("overview",):
                with self.subTest(endpoint=endpoint):
                    self.handler_cls.sampler_cache.clear()
                    status, _, raw = self._req("GET", f"/api/v1/{endpoint}", headers=auth)
                    self.assertEqual(status, 200)
                    data = json.loads(raw)
                    self.assertEqual(data["host"], {**host, "daemon": daemon})
                    self.assertEqual(data["storage"]["event"]["available_bytes"], "8000")
                    daemon_read.assert_called_with(os.getpid())
            with mock.patch.dict(MOCK_RESPONSES, {"STATUS\n": "ERR stopped\n"}):
                for endpoint in ("overview",):
                    self.handler_cls.sampler_cache.clear()
                    status, _, raw = self._req("GET", f"/api/v1/{endpoint}", headers=auth)
                    self.assertEqual(status, 200)
                    self.assertEqual(json.loads(raw)["host"], {**host, "daemon": None})
            self.assertEqual(daemon_read.call_count, 1)

    def test_dashboard_reports_truncated_and_unavailable_block_lists(self):
        auth = {"X-Lapis-Token": self.token}
        replies = {
            "GET blocked\n": "OK\nip=203.0.113.22 class=tcp kind=manual ttl_rem_s=45\n(truncated)\n",
            "GET v5-sources\n": "ERR map unavailable\n",
        }
        with mock.patch.dict(MOCK_RESPONSES, replies):
            self.handler_cls.sampler_cache.clear()
            status, _, raw = self._req("GET", "/api/v1/threats", headers=auth)
            self.assertEqual(status, 200)
            data = json.loads(raw)
            self.assertTrue(data["blocks"]["truncated"])
            self.assertFalse(data["v5_sources"]["available"])

        with mock.patch.dict(MOCK_RESPONSES, {"GET blocked\n": "OK\n(truncated)\n", "GET v5-sources\n": "OK\n(none)\n"}):
            self.handler_cls.sampler_cache.clear()
            status, _, raw = self._req("GET", "/api/v1/threats", headers=auth)
            self.assertEqual(status, 200)
            self.assertTrue(json.loads(raw)["blocks"]["truncated"])

    def test_dashboard_and_v5_endpoints(self):
        auth = {"X-Lapis-Token": self.token}
        self.assertEqual(self._req("GET", "/api/v1/overview")[0], 401)
        self.assertEqual(self._req("GET", "/api/v1/v5")[0], 401)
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
            s, _, raw = self._req("GET", "/api/v1/overview", headers=auth)
            self.assertEqual(s, 200)
            dash = json.loads(raw)
            self.assertTrue(dash["ok"])
            self.assertTrue(dash["v5"]["available"])
            self.assertEqual(dash["v5"]["v5_mode"], "two-tier")
            self.assertEqual(dash["v5"]["macro_engine"], "loda")
            self.assertEqual(dash["v5"]["micro_blocked_cnt"], 1)
            s_th, _, th_raw = self._req("GET", "/api/v1/threats", headers=auth)
            self.assertEqual(s_th, 200)
            self.assertEqual(len(json.loads(th_raw)["v5_sources"]["sources"]), 2)
            th_data = json.loads(th_raw)
            self.assertEqual(th_data["v5_sources"]["sources"][0]["ip"], "203.0.113.44")
            self.assertTrue(th_data["blocks"]["available"])
            self.assertEqual(len(th_data["blocks"]["entries"]), 4)
            self.assertEqual(self.daemon.seen_cmds[before:].count("GET blocked"), 1)
            self.assertEqual(dash["tcp_observer"]["sk_established_cnt"], "184")
            self.assertIsInstance(dash["series"], list)

            s, _, v5_raw = self._req("GET", "/api/v1/v5", headers=auth)
            self.assertEqual(s, 200)
            self.assertEqual(json.loads(v5_raw)["v5"]["rebaseline_seq"], "3")

            v5_hdrs = {**auth, "Content-Type": "application/merge-patch+json", "If-Match": '"local:900"'}
            self.assertEqual(
                self._req("PATCH", "/api/v1/v5/config", headers=v5_hdrs, body={"v5_mode": "invalid"})[0],
                422,
            )
            s, _, cfg_raw = self._req(
                "PATCH",
                "/api/v1/v5/config",
                headers=v5_hdrs,
                body={"v5_mode": "two-tier", "macro_engine": "hst"},
            )
            self.assertEqual(s, 200)
            self.assertTrue(json.loads(cfg_raw)["ok"])

    def test_operation_internal_500_is_not_rewritten_as_202_accepted(self):
        from lapis_ui.operations import OperationsStore
        auth = {"X-Lapis-Token": self.token}
        journal = OperationsStore(pathlib.Path(self._tmp.name) / "op-500.sqlite3")
        with mock.patch.object(self.handler_cls, "OPERATIONS", journal), \
                mock.patch.object(self.handler_cls, "_dispatch_operation", return_value=None):
            code, _, payload = self._req("POST", "/api/v1/operations", auth, {
                "id": "e" * 32, "instance": "f" * 32, "action": "mode", "arguments": {"mode": "enforce"},
            })
        self.assertEqual(code, 500, payload)
        self.assertEqual(json.loads(payload)["operation"]["state"], "rejected")

    def test_mode_switch_rejects_stale_generation_when_supplied(self):
        auth = {"X-Lapis-Token": self.token}
        replies = {
            "GET running\n": (
                "OK mode=observe pending_confirm=0 commit_preparing=0 "
                "confirm_probe=not_required mode_commit=1 candidate_generation=905\n"
            ),
        }
        with mock.patch.dict(MOCK_RESPONSES, {**replies, "COMMIT MODE enforce IF 904\n": "ERR draft changed; reload review\n"}):
            code, _, payload = self._op("mode", {"mode": "enforce", "generation": "904"}, headers=auth)
        self.assertEqual(code, 409, payload)
        self.assertEqual(json.loads(payload)["code"], "state_changed")

    def test_exporter_log_rotation_without_state_file_preserves_monotonic_baseline_and_caches_eval(self):
        import threading
        from deploy.monitoring import lapis_exporter

        d = pathlib.Path(self._tmp.name) / "exporter-rot"
        d.mkdir()
        log_path = d / "lapis.jsonl"
        ev1 = json.dumps({"ev": "verdict", "epoch": 1, "pass": 100, "drop": 10,
                          "tx": 0, "redirect": 0, "aborted": 0, "challenge_tx": 5, "challenge_ok": 4})
        ev2 = json.dumps({"ev": "verdict", "epoch": 2, "pass": 120, "drop": 15,
                          "tx": 0, "redirect": 0, "aborted": 0, "challenge_tx": 7, "challenge_ok": 6})
        log_path.write_text(ev1 + "\n", encoding="utf-8")
        state = lapis_exporter.LapisMetricsState(eval_dir=d)
        stop = threading.Event()
        worker = threading.Thread(target=lapis_exporter.tail_worker,
                                  args=(state, stop, str(log_path), None, 0.02), daemon=True)
        worker.start()
        try:
            deadline = time.monotonic() + 2.0
            while state.events_processed < 1 and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(state.events_processed, 1)
            # Simulate logrotate append + rename before poll + recreate active file
            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write(ev2 + "\n")
            rotated = d / "lapis.jsonl.1"
            log_path.rename(rotated)
            ev3 = json.dumps({"ev": "verdict", "epoch": 3, "pass": 135, "drop": 18,
                              "tx": 0, "redirect": 0, "aborted": 0, "challenge_tx": 8, "challenge_ok": 7})
            log_path.write_text(ev3 + "\n", encoding="utf-8")
            deadline = time.monotonic() + 2.0
            while state.events_processed < 3 and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(state.events_processed, 3)
            with state.lock:
                self.assertEqual(state.verdict_totals["pass"], 135)
                self.assertEqual(state.verdict_totals["drop"], 18)
                self.assertEqual(state.challenge_totals, {"tx": 8, "ok": 7})
        finally:
            stop.set()
            worker.join(timeout=2.0)

        with mock.patch.object(lapis_exporter, "collect_eval_dataset", return_value=({"steps": []}, [])) as mock_eval:
            first = state.cached_eval_dataset_json()
            second = state.cached_eval_dataset_json()
            self.assertEqual(first, second)
            self.assertEqual(mock_eval.call_count, 1)

    def test_v2_acl_endpoints_rbac_and_exporter_acl_log(self):
        from deploy.monitoring import lapis_exporter

        observer_token = "ef" * 16
        op_auth = {"X-Lapis-Token": self.token}
        obs_auth = {"X-Lapis-Token": observer_token}

        log_path = pathlib.Path(self._tmp.name) / "acl-telemetry.jsonl"
        acl_ev1 = {"ev": "acl_log", "rule_idx": 3, "acl_id": 10, "action": 1, "dir": "ingress",
                   "stage": "pre", "enforced": 1, "rl_exceeded": 0, "l4_proto": 6, "dport": 443}
        acl_ev2 = {"ev": "acl_log", "rule_idx": 3, "acl_id": 10, "action": 0, "dir": "ingress",
                   "stage": "pre", "enforced": 1, "rl_exceeded": 1, "l4_proto": 17, "dport": 53}
        log_path.write_text(json.dumps(acl_ev1) + "\n" + json.dumps(acl_ev2) + "\n", encoding="utf-8")

        replies = {
            "GET acl-policy json\n": 'OK {"version":1,"acls":[{"acl_id":10,"def_act":2,"rules":[]}],"attaches":[]}\n',
            "GET acl-stats offset=0 limit=256\n": (
                "OK slot=0 total=2 offset=0 limit=256\n"
                "rule=0 acl_id=10 seq=10 dir=ingress stage=pre if=0 act=2 pkts=42 bytes=3360 rl_drops=3 last_ns=100\n"
                "rule=1 acl_id=10 seq=20 dir=ingress stage=pre if=0 act=0 pkts=0 bytes=0 rl_drops=0 last_ns=0\n"
            ),
            "GET acl-stats offset=0 limit=128\n": (
                "OK slot=0 total=2 offset=0 limit=128\n"
                "rule=0 acl_id=10 seq=10 dir=ingress stage=pre if=0 act=2 pkts=42 bytes=3360 rl_drops=3 last_ns=100\n"
                "rule=1 acl_id=10 seq=20 dir=ingress stage=pre if=0 act=0 pkts=0 bytes=0 rl_drops=0 last_ns=0\n"
            ),
        }
        with mock.patch.object(self.handler_cls, "OBSERVER_TOKEN", observer_token), \
                mock.patch.object(self.handler_cls, "TELEMETRY_LOG", str(log_path)), \
                mock.patch.dict(MOCK_RESPONSES, replies):
            # Observer and Operator both allowed on GET /api/v1/acl/*
            for auth in (obs_auth, op_auth):
                code, _, raw = self._req("GET", "/api/v1/acl/policy", headers=auth)
                self.assertEqual(code, 200, raw)
                self.assertEqual(json.loads(raw)["policy"]["acls"][0]["acl_id"], 10)

                code, _, raw = self._req("GET", "/api/v1/acl/stats?offset=0&limit=256", headers=auth)
                self.assertEqual(code, 200, raw)
                stats_body = json.loads(raw)
                self.assertEqual(stats_body["total"], 2)
                self.assertEqual(stats_body["rules"][0]["rl_drops"], "3")

                code, _, raw = self._req("GET", "/api/v1/acl/logs?limit=10", headers=auth)
                self.assertEqual(code, 200, raw)
                logs_body = json.loads(raw)
                self.assertEqual(logs_body["count"], 2)
                self.assertEqual(logs_body["logs"][1]["rl_exceeded"], 1)

                code, _, raw = self._req("GET", "/api/v1/acl/analyze", headers=auth)
                self.assertEqual(code, 200, raw)
                an = json.loads(raw)
                self.assertEqual(an["zero_hit_rules"], [1])
                self.assertEqual(an["total_rl_drops"], "3")

            # Invalid query params rejected with 400
            self.assertEqual(self._req("GET", "/api/v1/acl/stats?offset=-1", headers=op_auth)[0], 400)
            self.assertEqual(self._req("GET", "/api/v1/acl/logs?limit=bad", headers=op_auth)[0], 400)

            # Observer denied 403 on ACL write endpoints
            for action in ("acl/stage", "acl/validate", "acl/commit", "acl/confirm", "acl/rollback"):
                code, _, _ = self._op(action, {"generation": "900"}, headers=obs_auth)
                self.assertEqual(code, 403, f"observer should be forbidden on {action}")

            # Operator: action="acl/stage" rejects non-acl SET commands and live runtime commands (ep-session, sched-mask)
            code, _, _ = self._op("acl/stage", {"generation": "900", "commands": ["SET mode enforce"]}, headers=op_auth)
            self.assertEqual(code, 400)
            for rt_cmd in ("SET acl ep-session add 10.0.0.1/32 ugrp=1", "SET acl sched-mask 0x1"):
                code, _, _ = self._op("acl/stage", {"generation": "900", "commands": [rt_cmd]}, headers=op_auth)
                self.assertEqual(code, 400, f"live runtime cmd should be rejected in acl/stage: {rt_cmd}")

            # Audit R2 CP-P1-4: /api/v1/acl/analyze paginates across multiple pages
            paged_replies = {
                "GET acl-stats offset=0 limit=128\n": (
                    "OK slot=0 total=3 offset=0 limit=128\n"
                    "rule=0 acl_id=10 seq=10 dir=ingress stage=pre if=0 act=2 pkts=10 bytes=800 rl_drops=1 last_ns=100\n"
                    "rule=1 acl_id=10 seq=20 dir=ingress stage=pre if=0 act=0 pkts=0 bytes=0 rl_drops=0 last_ns=0\n"
                    "truncated=1\n"
                ),
                "GET acl-stats offset=2 limit=128\n": (
                    "OK slot=0 total=3 offset=2 limit=128\n"
                    "rule=2 acl_id=10 seq=30 dir=ingress stage=pre if=0 act=2 pkts=5 bytes=400 rl_drops=2 last_ns=200\n"
                ),
            }
            with mock.patch.dict(MOCK_RESPONSES, paged_replies):
                code, _, raw = self._req("GET", "/api/v1/acl/analyze", headers=op_auth)
                self.assertEqual(code, 200, raw)
                an = json.loads(raw)
                self.assertEqual(an["total_rules"], 3)
                self.assertEqual(an["total_matched_packets"], "15")
                self.assertEqual(an["total_rl_drops"], "3")
                self.assertEqual(an["zero_hit_rules"], [1])

            # Audit R2 CP-P1-3: acl/rollback bypasses unavailable journal, and reconcile() updates acl/confirm & acl/rollback
            with mock.patch.object(self.handler_cls, "OPERATIONS", None), \
                    mock.patch.dict(MOCK_RESPONSES, {"ROLLBACK IF 900\n": "OK rolled back\n"}):
                code, _, raw = self._req(
                    "POST", "/api/v1/operations", headers=op_auth,
                    body={"action": "acl/rollback", "id": "ab" * 16, "instance": "cd" * 16,
                          "arguments": {"generation": "900"}},
                )
                self.assertEqual(code, 200, raw)
                self.assertTrue(json.loads(raw)["ok"])

            from lapis_ui.operations import OperationsStore
            op_db = OperationsStore(str(pathlib.Path(self._tmp.name) / "acl-ops-r2.db"))
            op_id_rb = "11" * 16
            op_id_cf = "22" * 16
            op_db.reserve(op_id_rb, "op", "acl/rollback", "33" * 16, {"generation": "900"})
            op_db.reserve(op_id_cf, "op", "acl/confirm", "33" * 16, {"generation": "900"})
            with op_db.connect() as db:
                op_db.reconcile(db, {"action": "rollback", "result": "restored", "operation_id": op_id_rb},
                                1000, instance="33" * 16)
                op_db.reconcile(db, {"action": "confirm", "result": "saved", "operation_id": op_id_cf},
                                1000, instance="33" * 16)
            self.assertEqual(op_db.operation(op_id_rb)["state"], "accepted")
            self.assertEqual(op_db.operation(op_id_cf)["state"], "accepted")

            # Operator: action="acl/stage" accepts valid SET acl commands
            code, _, raw = self._op("acl/stage", {"generation": "900", "commands": ["SET acl create 10 def=inspect"]}, headers=op_auth)
            self.assertEqual(code, 200, raw)
            self.assertTrue(json.loads(raw)["ok"])

            # Operator: action="acl/validate" succeeds
            code, _, raw = self._op("acl/validate", {}, headers=op_auth)
            self.assertEqual(code, 200, raw)

            # Audit R1-J: /api/v1/acl/logs must NOT follow symlink telemetry logs
            sym_log = pathlib.Path(self._tmp.name) / "acl-sym.jsonl"
            sym_log.symlink_to(log_path)
            with mock.patch.object(self.handler_cls, "TELEMETRY_LOG", str(sym_log)):
                code, _, raw = self._req("GET", "/api/v1/acl/logs?limit=10", headers=op_auth)
                self.assertEqual(code, 200, raw)
                self.assertEqual(json.loads(raw)["count"], 0)

        # Exporter ingestion of EV_ACL_LOG
        state = lapis_exporter.LapisMetricsState(eval_dir=pathlib.Path(self._tmp.name))
        state.ingest_line(json.dumps(acl_ev1))
        state.ingest_line(json.dumps(acl_ev2))
        metrics = state.render_prometheus()
        self.assertIn('lapis_acl_log_events_total{action="1",dir="ingress",stage="pre",enforced="1"} 1', metrics)
        self.assertIn('lapis_acl_log_events_total{action="0",dir="ingress",stage="pre",enforced="1"} 1', metrics)
        self.assertIn("lapis_acl_rl_drops_total 1", metrics)


if __name__ == "__main__":
    unittest.main()

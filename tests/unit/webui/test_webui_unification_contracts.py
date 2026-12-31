# SPDX-License-Identifier: BSD-2-Clause
"""Unit tests for Paket 1/2 unification contracts (P0-04, P0-06, P0-07, P1-01, P1-04, P1-05)."""

import array
import fcntl
import http.client
import json
import os
import pathlib
import socket
import tempfile
import threading
import time
import unittest
from unittest import mock

try:
    from .helpers import MOCK_RESPONSES, WebUITestMixin
except ImportError:
    from helpers import MOCK_RESPONSES, WebUITestMixin

from lapis_ui.auth import hash_bearer_token
from lapis_ui.operations import OperationsStore
from lapis_ui import queries as web_queries

_F_GET_SEALS = 1034
_F_SEAL_SEAL = 0x0001
_F_SEAL_SHRINK = 0x0002
_F_SEAL_GROW = 0x0004
_F_SEAL_WRITE = 0x0008


class TestWebUIUnificationContracts(WebUITestMixin, unittest.TestCase):
    def _make_role_tokens(self):
        obs_tok = "lapis_obs_unif_" + "1" * 16
        op_tok = "lapis_op_unif_" + "2" * 16
        adm_tok = "lapis_adm_unif_" + "3" * 16
        tokens = {
            hash_bearer_token(obs_tok): {"user": "obs", "role": "observer", "scopes": frozenset({"read", "metrics"})},
            hash_bearer_token(op_tok): {"user": "op", "role": "operator", "scopes": frozenset({"read", "write", "metrics"})},
            hash_bearer_token(adm_tok): {"user": "adm", "role": "admin", "scopes": frozenset({"read", "write", "metrics", "admin"})},
        }
        return (
            tokens,
            {"Authorization": f"Bearer {obs_tok}"},
            {"Authorization": f"Bearer {op_tok}"},
            {"Authorization": f"Bearer {adm_tok}"},
        )

    def test_p0_04_multi_rule_tcp_cps_preserved_without_overwrite(self):
        auth = {"X-Lapis-Token": self.token}
        cfg_reply = (
            MOCK_RESPONSES["GET config\n"]
            + "tcp_cps=192.168.20.3,443,500,1000\n"
            + "tcp_cps=192.168.20.4,80,250,500\n"
            + "tcp_cps=192.168.20.5,8443,100,200\n"
        )
        with mock.patch.dict(MOCK_RESPONSES, {"GET config\n": cfg_reply}):
            s, _, raw = self._req("GET", "/api/v1/config", headers=auth)
        self.assertEqual(s, 200, raw)
        data = json.loads(raw)
        self.assertEqual(
            data["tcp_cps_rules"],
            [
                {"dst": "192.168.20.3", "port": 443, "rate": 500, "burst": 1000},
                {"dst": "192.168.20.4", "port": 80, "rate": 250, "burst": 500},
                {"dst": "192.168.20.5", "port": 8443, "rate": 100, "burst": 200},
            ],
        )

    def test_p0_06_mgmt_redaction_for_observer_and_redact_query_param(self):
        tokens, obs_auth, op_auth, adm_auth = self._make_role_tokens()
        cfg_with_mgmt = (
            MOCK_RESPONSES["GET config\n"].replace(
                "gateway=192.168.10.2\n",
                "gateway=192.168.10.2 mgmt-cidr=10.99.0.0/24 mgmt_port=2222 mgmt_token_hint=secret\n",
            )
        )
        rev13_with_mgmt = (
            MOCK_RESPONSES["GET revision 13\n"].replace(
                "gateway=192.168.10.2\n",
                "gateway=192.168.10.2 mgmt-cidr=10.99.0.0/24 mgmt_port=2222\n",
            )
        )
        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", tokens), \
             mock.patch.dict(MOCK_RESPONSES, {
                 "GET config\n": cfg_with_mgmt,
                 "GET running-config\n": cfg_with_mgmt,
                 "GET revision 13\n": rev13_with_mgmt,
             }):
            # Observer gets auto-redacted on all 5 endpoints
            for path in ("/api/v1/config", "/api/v1/config/candidate", "/api/v1/config/running"):
                s, _, raw = self._req("GET", path, headers=obs_auth)
                self.assertEqual(s, 200, (path, raw))
                d = json.loads(raw)
                self.assertTrue(d.get("redacted"), path)
                self.assertEqual(d["mgmt_cidr"], "[REDACTED]", path)
                self.assertEqual(d["mgmt_port"], "[REDACTED]", path)
                self.assertEqual(d["mgmt_token_hint"], "[REDACTED]", path)

            s, _, raw = self._req("GET", "/api/v1/review", headers=obs_auth)
            self.assertEqual(s, 200, raw)
            rev = json.loads(raw)
            self.assertEqual(rev["candidate"]["mgmt_cidr"], "[REDACTED]")
            self.assertEqual(rev["running"]["mgmt_port"], "[REDACTED]")

            s, _, raw = self._req("GET", "/api/v1/revisions/13", headers=obs_auth)
            self.assertEqual(s, 200, raw)
            r13 = json.loads(raw)
            self.assertEqual(r13["config"]["mgmt_cidr"], "[REDACTED]")
            self.assertEqual(r13["config"]["mgmt_port"], "[REDACTED]")

            # Operator & admin see unredacted by default, and redacted with ?redact=1
            for role_auth in (op_auth, adm_auth):
                s_plain, _, raw_plain = self._req("GET", "/api/v1/config", headers=role_auth)
                self.assertEqual(s_plain, 200)
                self.assertEqual(json.loads(raw_plain)["mgmt_cidr"], "10.99.0.0/24")

                for path in (
                    "/api/v1/config?redact=1",
                    "/api/v1/config/candidate?redact=1",
                    "/api/v1/config/running?redact=1",
                ):
                    s_r, _, raw_r = self._req("GET", path, headers=role_auth)
                    self.assertEqual(s_r, 200, path)
                    dr = json.loads(raw_r)
                    self.assertTrue(dr.get("redacted"), path)
                    self.assertEqual(dr["mgmt_cidr"], "[REDACTED]", path)

                s_rev, _, raw_rev = self._req("GET", "/api/v1/review?redact=1", headers=role_auth)
                self.assertEqual(s_rev, 200)
                drev = json.loads(raw_rev)
                self.assertEqual(drev["candidate"]["mgmt_cidr"], "[REDACTED]")
                self.assertEqual(drev["running"]["mgmt_cidr"], "[REDACTED]")

                s_r13, _, raw_r13 = self._req("GET", "/api/v1/revisions/13?redact=1", headers=role_auth)
                self.assertEqual(s_r13, 200)
                self.assertEqual(json.loads(raw_r13)["config"]["mgmt_cidr"], "[REDACTED]")

    def test_p0_07_fallback_history_schema_compatibility(self):
        auth = {"X-Lapis-Token": self.token}
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as tf:
            tf.write(json.dumps({"t": 100.0, "wall_ms": 1700000000000, "ev": "verdict", "epoch": 1, "d_pass": 40, "d_drop": 10, "d_tx": 5}) + "\n")
            tf.write(json.dumps({"t": 101.0, "wall_ms": 1700000001000, "ev": "verdict", "epoch": 2, "d_pass": 60, "d_drop": 5, "d_tx": 2}) + "\n")
            tf.write(json.dumps({"t": 101.0, "wall_ms": 1700000001000, "ev": "window", "cls": 2, "mode": 2, "epoch": 2, "off_pkts": 50, "would_drop": 15, "cb_ns": 1200}) + "\n")
            log_path = tf.name
        try:
            with mock.patch.object(self.handler_cls, "OPERATIONS", None), \
                 mock.patch.object(self.handler_cls, "TELEMETRY_LOG", log_path):
                s, _, raw = self._req("GET", "/api/v1/history?range=15m", headers=auth)
            self.assertEqual(s, 200, raw)
            d = json.loads(raw)
            self.assertTrue(d["ok"])
            self.assertTrue(d["available"])
            for key in ("start_ms", "end_ms", "coverage_start_ms", "coverage_end_ms", "events", "event_count", "series"):
                self.assertIn(key, d, key)
            self.assertIsInstance(d["start_ms"], int)
            self.assertIsInstance(d["end_ms"], int)
            self.assertGreaterEqual(d["end_ms"], d["start_ms"])
            self.assertEqual(len(d["series"]), 2)
            for pt in d["series"]:
                self.assertIsInstance(pt["time_ms"], int)
            self.assertEqual(d["event_count"], 1)
            self.assertEqual(len(d["events"]), 1)
            self.assertEqual(d["events"][0]["off_pkts"], "50")
            self.assertEqual(d["events"][0]["would_drop"], "15")
            self.assertEqual(d["summary"]["total_pass"], "100")
            self.assertEqual(d["summary"]["total_drop"], "15")
            self.assertEqual(d["summary"]["total_tx"], "7")
            self.assertEqual(d["summary"]["total_rx"], "122")
        finally:
            os.unlink(log_path)

    def test_p1_01_p1_05_diff_running_config_services_review_etag_and_v5_media_type(self):
        auth = {"X-Lapis-Token": self.token}
        diff_reply = (
            'OK {"running_gen":99,"candidate_gen":900,"running_revision":15,'
            '"candidate_base_revision":15,"dirty":true,'
            '"config_changes":[{"field":"window_ms","running":"1000","candidate":"1200"}],'
            '"service_changes":[],"acl_changes":{"rules_added":1}}\n'
        )
        cand_svcs = "OK ip=192.168.20.4 port=443 proto=tcp role=server\n"
        with mock.patch.dict(MOCK_RESPONSES, {
            "GET diff json\n": diff_reply,
            "GET candidate-services\n": cand_svcs,
        }):
            # GET /api/v1/diff returns authoritative diff + ETag + RFC 7951 uint64 strings
            s_d, h_d, b_d = self._req("GET", "/api/v1/diff", headers=auth)
            self.assertEqual(s_d, 200, b_d)
            self.assertEqual(h_d.get("ETag"), '"local:900"')
            dd = json.loads(b_d)
            self.assertTrue(dd["dirty"])
            self.assertEqual(dd["candidate_gen"], "900")
            self.assertEqual(dd["acl_changes"]["rules_added"], 1)

            # GET /api/v1/config/running
            s_r, _, b_r = self._req("GET", "/api/v1/config/running", headers=auth)
            self.assertEqual(s_r, 200, b_r)
            self.assertEqual(json.loads(b_r)["revision"], "15")

            # GET /api/v1/services?view=candidate vs running vs invalid
            s_sc, _, b_sc = self._req("GET", "/api/v1/services?view=candidate", headers=auth)
            self.assertEqual(s_sc, 200, b_sc)
            sc = json.loads(b_sc)
            self.assertEqual(sc["view"], "candidate")
            self.assertEqual(sc["services"][0]["port"], "443")

            s_sr, _, b_sr = self._req("GET", "/api/v1/services?view=running", headers=auth)
            self.assertEqual(s_sr, 200, b_sr)
            self.assertEqual(json.loads(b_sr)["services"][0]["port"], "53")

            s_sb, _, b_sb = self._req("GET", "/api/v1/services?view=bogus", headers=auth)
            self.assertEqual(s_sb, 400)

            # GET /api/v1/review includes ETag, diff, and has_changes
            s_rv, h_rv, b_rv = self._req("GET", "/api/v1/review", headers=auth)
            self.assertEqual(s_rv, 200, b_rv)
            self.assertEqual(h_rv.get("ETag"), '"local:900"')
            rv = json.loads(b_rv)
            self.assertTrue(rv["has_changes"])
            self.assertEqual(rv["diff"]["acl_changes"]["rules_added"], 1)

        # P1-05: PATCH /api/v1/v5/config strictly requires application/merge-patch+json
        s_bad_ct, _, b_bad_ct = self._req(
            "PATCH",
            "/api/v1/v5/config",
            headers={**auth, "Content-Type": "application/json", "If-Match": '"local:900"'},
            body={"v5_mode": "two-tier"},
        )
        self.assertEqual(s_bad_ct, 415, b_bad_ct)
        self.assertEqual(json.loads(b_bad_ct)["code"], "unsupported_media_type")

        s_ok_ct, _, b_ok_ct = self._req(
            "PATCH",
            "/api/v1/v5/config",
            headers={**auth, "Content-Type": "application/merge-patch+json", "If-Match": '"local:900"'},
            body={"v5_mode": "two-tier"},
        )
        self.assertEqual(s_ok_ct, 200, b_ok_ct)

    def test_p1_01_lock_unlock_acl_live_block_ipv6_permanent_and_attach_strict_offload(self):
        tokens, _obs_auth, op_auth, adm_auth = self._make_role_tokens()
        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", tokens):
            # A short-lived HTTP command cannot hold the daemon's session lock.
            self.assertEqual(self._op("lock", {"ttl_s": 120}, headers=op_auth)[0], 501)
            self.assertEqual(self._req("POST", "/api/v1/lock", headers=op_auth, body={})[0], 501)
            self.assertFalse(any(c.endswith("LOCK ttl=120") for c in self.daemon.seen_cmds))

            # tx unlock: normal unlock allowed for operator; discard_dirty=True requires admin
            s_ul, _, b_ul = self._op("unlock", {"discard_dirty": False}, headers=op_auth)
            self.assertEqual(s_ul, 200, b_ul)
            self.assertTrue(any(c.endswith("UNLOCK") for c in self.daemon.seen_cmds))

            s_ul_op, _, b_ul_op = self._op("unlock", {"discard_dirty": True}, headers=op_auth)
            self.assertEqual(s_ul_op, 403, b_ul_op)
            self.assertEqual(json.loads(b_ul_op)["code"], "admin_required")

            s_ul_adm, _, b_ul_adm = self._op("unlock", {"discard_dirty": True}, headers=adm_auth)
            self.assertEqual(s_ul_adm, 200, b_ul_adm)
            self.assertTrue(any(c.endswith("UNLOCK --discard-dirty") for c in self.daemon.seen_cmds))

            # acl/ep-session (add, del, revoke)
            s_ep, _, b_ep = self._op(
                "acl/ep-session",
                {"op": "add", "cidr": "192.0.2.10/32", "ugrp": "7", "dgrp": "11", "ttl": 300},
                headers=op_auth,
            )
            self.assertEqual(s_ep, 200, b_ep)
            self.assertTrue(any(c.endswith("SET acl ep-session add 192.0.2.10/32 ugrp=7 dgrp=11 ttl=300") for c in self.daemon.seen_cmds))

            s_ep_del, _, _ = self._op("acl/ep-session", {"op": "revoke", "ip": "2001:db8::1/128"}, headers=op_auth)
            self.assertEqual(s_ep_del, 200)
            self.assertTrue(any(c.endswith("SET acl ep-session revoke 2001:db8::1/128") for c in self.daemon.seen_cmds))
            self.assertEqual(self._op("acl/ep-session", {"op": "del", "ip": "192.0.2.10", "ttl": 10}, headers=op_auth)[0], 400)

            # acl/sched-mask
            s_sm, _, b_sm = self._op("acl/sched-mask", {"mask": "18446744073709551615"}, headers=op_auth)
            self.assertEqual(s_sm, 200, b_sm)
            self.assertTrue(any(c.endswith("SET acl sched-mask 18446744073709551615") for c in self.daemon.seen_cmds))
            self.assertEqual(self._op("acl/sched-mask", {"mask": "not-a-number"}, headers=op_auth)[0], 400)

            # block IPv6 + permanent (admin-only gate; daemon live BLOCK-IPV6 requires bounded TTL)
            s_v6_op, _, b_v6_op = self._op("block", {"ipv6": "2001:db8:abcd::/64", "permanent": True}, headers=op_auth)
            self.assertEqual(s_v6_op, 403, b_v6_op)
            self.assertEqual(json.loads(b_v6_op)["code"], "admin_required")

            s_v6_perm, _, b_v6_perm = self._op("block", {"ipv6": "2001:db8:abcd::/64", "permanent": True}, headers=adm_auth)
            self.assertEqual(s_v6_perm, 400, b_v6_perm)
            self.assertEqual(json.loads(b_v6_perm)["code"], "unsupported_permanent_block")

            s_v6_adm, _, b_v6_adm = self._op("block", {"ipv6": "2001:db8:abcd::/64", "ttl": 300}, headers=adm_auth)
            self.assertEqual(s_v6_adm, 200, b_v6_adm)
            self.assertTrue(any(c.endswith("BLOCK-IPV6 2001:db8:abcd::/64 300") for c in self.daemon.seen_cmds))

            # attach with strict_offload=True
            s_att, _, b_att = self._op(
                "attach",
                {"out": "ens18", "in": "ens20", "mode": "native", "topology": "inline", "strict_offload": True},
                headers=op_auth,
            )
            self.assertEqual(s_att, 200, b_att)
            self.assertTrue(any(c.endswith("ATTACH ens18 ens20 native strict-offload") for c in self.daemon.seen_cmds))

    def test_p1_01_acl_import_json_uses_sealed_memfd_scm_rights(self):
        tokens, _obs_auth, op_auth, adm_auth = self._make_role_tokens()
        policy_obj = {"version": 1, "acls": [{"name": "edge", "rules": []}]}
        received = {}
        memfd_sock = os.path.join(self._tmp.name, "memfd-lapisd.sock")
        if os.path.exists(memfd_sock):
            os.unlink(memfd_sock)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(memfd_sock)
        srv.listen(4)
        srv.settimeout(2.0)

        def accept_once():
            try:
                conn, _ = srv.accept()
                with conn:
                    msg, ancdata, _flags, _addr = conn.recvmsg(4096, socket.CMSG_SPACE(array.array("i").itemsize))
                    received["cmd"] = msg.decode("utf-8", errors="replace").strip()
                    fds = array.array("i")
                    for cmsg_level, cmsg_type, cmsg_data in ancdata:
                        if cmsg_level == socket.SOL_SOCKET and cmsg_type == socket.SCM_RIGHTS:
                            fds.frombytes(cmsg_data[: len(cmsg_data) - (len(cmsg_data) % fds.itemsize)])
                    received["fd_count"] = len(fds)
                    if fds:
                        fd = fds[0]
                        try:
                            received["seals"] = fcntl.fcntl(fd, _F_GET_SEALS)
                            os.lseek(fd, 0, os.SEEK_SET)
                            chunks = []
                            while True:
                                part = os.read(fd, 4096)
                                if not part:
                                    break
                                chunks.append(part)
                            received["payload"] = b"".join(chunks)
                        finally:
                            os.close(fd)
                    conn.sendall(b"OK acl policy imported\n")
            finally:
                srv.close()

        t = threading.Thread(target=accept_once, daemon=True)
        t.start()
        try:
            with mock.patch.object(self.handler_cls, "BEARER_TOKENS", tokens), \
                 mock.patch.object(self.handler_cls, "SOCK_PATH", memfd_sock):
                # Operator is rejected with 403 admin_required
                s_op, _, b_op = self._op("acl/import-json", {"policy": policy_obj}, headers=op_auth)
                self.assertEqual(s_op, 403, b_op)
                self.assertEqual(json.loads(b_op)["code"], "admin_required")

                # Admin sends sealed memfd over SCM_RIGHTS
                s_adm, _, b_adm = self._op("acl/import-json", {"policy": policy_obj}, headers=adm_auth)
                self.assertEqual(s_adm, 200, b_adm)
                self.assertTrue(json.loads(b_adm)["ok"])
            t.join(timeout=3)
            self.assertEqual(received.get("fd_count"), 1)
            self.assertIn("SET acl policy-json memfd", received.get("cmd", ""))
            expected_seals = _F_SEAL_SEAL | _F_SEAL_SHRINK | _F_SEAL_GROW | _F_SEAL_WRITE
            self.assertEqual(received.get("seals", 0) & expected_seals, expected_seals)
            self.assertEqual(json.loads(received["payload"].decode("utf-8")), policy_obj)
        finally:
            if os.path.exists(memfd_sock):
                os.unlink(memfd_sock)

    def test_p1_05_operation_in_flight_409_includes_retry_after(self):
        auth = {"X-Lapis-Token": self.token}
        journal = OperationsStore(pathlib.Path(self._tmp.name) / "inflight-retry.sqlite3")
        op_id = "f" * 32
        started = threading.Event()
        release = threading.Event()

        def slow_validate():
            started.set()
            release.wait(timeout=3)
            return "OK valid\n"

        results = {}

        def first_call():
            results["first"] = self._op("validate", {}, headers=auth, op_id=op_id)

        with mock.patch.object(self.handler_cls, "OPERATIONS", journal), \
             mock.patch.dict(MOCK_RESPONSES, {"VALIDATE\n": slow_validate}):
            t = threading.Thread(target=first_call, daemon=True)
            t.start()
            self.assertTrue(started.wait(timeout=2))
            s_dup, h_dup, b_dup = self._op("validate", {}, headers=auth, op_id=op_id)
            release.set()
            t.join(timeout=3)
        self.assertEqual(s_dup, 409, b_dup)
        self.assertEqual(json.loads(b_dup)["code"], "operation_in_flight")
        self.assertEqual(h_dup.get("Retry-After"), "2")
        self.assertEqual(h_dup.get("Location"), f"/api/v1/operations/{op_id}")

    def test_p1_04_single_sse_broadcaster_sync_fields_and_session_expiry_close(self):
        # Single _SSEBroadcaster per SOCK_PATH
        bc1 = web_queries._get_sse_broadcaster(self.sock_path)
        bc2 = web_queries._get_sse_broadcaster(self.sock_path)
        self.assertIs(bc1, bc2)

        running_reply = (
            "OK running_revision=15 running_parent_revision=13 running_tree_id=13a "
            "candidate_base_revision=15 mode=observe window_ms=1000 flags=56 "
            "pending_confirm=1 confirm_remaining_s=25.0 running_gen=99 candidate_generation=902 "
            "candidate_locked=1 persist_id=cli-chg-42 confirm_probe=ready confirm_recovery=none\n"
        )
        # Verify SSE payload includes CLI sync fields
        with mock.patch.dict(MOCK_RESPONSES, {"GET running\n": running_reply}):
            s, h, body = self._req(
                "GET",
                "/api/v1/events?oneshot=1",
                headers={"X-Lapis-Token": self.token, "Accept": "text/event-stream"},
            )
        self.assertEqual(s, 200)
        self.assertIn("text/event-stream", h.get("Content-Type", ""))
        data_lines = [ln[6:] for ln in body.decode("utf-8").splitlines() if ln.startswith("data: ")]
        self.assertTrue(data_lines)
        evt = json.loads(data_lines[-1])
        self.assertEqual(evt["candidate_generation"], "902")
        self.assertEqual(evt["running_revision"], "15")
        self.assertIs(evt["candidate_locked"], True)
        self.assertEqual(evt["persist_id"], "cli-chg-42")
        observer_token = "d" * 32
        with mock.patch.object(self.handler_cls, "OBSERVER_TOKEN", observer_token), \
             mock.patch.dict(MOCK_RESPONSES, {"GET running\n": running_reply}):
            code, _, observer_events = self._req("GET", "/api/v1/events?oneshot=1", headers={
                "X-Lapis-Token": observer_token, "Accept": "text/event-stream", "Last-Event-ID": "1",
            })
        self.assertEqual(code, 200)
        self.assertNotIn(b"cli-chg-42", observer_events)


        # Stream closes promptly when bearer/session auth expires or logs out
        tok = "lapis_sse_exp_" + "9" * 16
        tok_hash = hash_bearer_token(tok)
        tokens = {tok_hash: {"user": "op", "role": "operator", "scopes": frozenset({"read"})}}
        with mock.patch.object(self.handler_cls, "BEARER_TOKENS", tokens), \
             mock.patch.object(self.handler_cls, "SSE_POLL_INTERVAL", 0.08, create=True), \
             mock.patch.object(self.handler_cls, "SSE_MAX_FRAMES", 50, create=True):
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
            conn.request("GET", "/api/v1/events", headers={"Authorization": f"Bearer {tok}", "Accept": "text/event-stream"})
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            # Read first SSE frame
            first_line = resp.readline()
            self.assertTrue(first_line)
            # Revoke token (simulating session logout/expiry)
            tokens.pop(tok_hash, None)
            # Stream must close cleanly rather than hanging until timeout
            deadline = time.monotonic() + 2.5
            while time.monotonic() < deadline:
                chunk = resp.read(4096)
                if not chunk:
                    break
            conn.close()
            self.assertLess(time.monotonic(), deadline, "SSE stream did not close after auth expiry/logout")


if __name__ == "__main__":
    unittest.main()

# SPDX-License-Identifier: BSD-2-Clause
"""E2E Browser & CLI<->WebUI Sync verification against a stateful mock daemon socket.

Covers:
  1. Admin login -> all mutation controls active (not read-only, P0-01).
  2. CLI stages Programmable ACL + DDoS rules over the shared control socket ->
     WebUI receives SSE update, renders ACL diff on Commit page, and enables
     Validate / Start trial / Discard (P0-05, P1-04).
  3. CLI starts trial with persist_id -> Commit page auto-fills persist_id and
     Confirm succeeds (P0-05).
  4. Candidate lock/unlock and concurrent CLI edit conflict (412 Precondition
     Failed -> rebase flow without overwriting CLI changes, P1-03, P1-14).

Supports both full Playwright/Chromium execution and `--dry-run` protocol harness
execution when Playwright is not installed in the sandbox.
"""

import argparse
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import socket
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "unit"))
sys.path.insert(0, str(ROOT / "src" / "webui" / "backend"))

import lapis_webui  # noqa: E402
from lapis_ui.auth import hash_bearer_token  # noqa: E402
from lapis_ui.daemon_client import password_hash  # noqa: E402
from lapis_ui.operations import OperationsStore  # noqa: E402
from webui.helpers import MOCK_RESPONSES, _QuietHandler  # noqa: E402

try:
    from playwright.sync_api import expect, sync_playwright
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    expect = None
    sync_playwright = None
    PLAYWRIGHT_AVAILABLE = False


class _SyncDaemonHarness:
    """Stateful Unix control socket speaking the same LAPIS protocol to CLI and WebUI."""

    INSTANCE_ID = "11111111111111111111111111111111"

    def __init__(self, sock_path: str):
        self.sock_path = sock_path
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None
        self._srv = None
        self.seen_cmds: list[str] = []

        self.running_rev = 15
        self.running_gen = 99
        self.candidate_gen = 900
        self.running_window_ms = 1000
        self.candidate_window_ms = 1000
        self.running_acl_rules: list[dict] = []
        self.candidate_acl_rules: list[dict] = []
        self.candidate_locked = False
        self.lock_ttl_s = 0
        self.pending_confirm = False
        self.confirm_remaining_s = 0
        self.persist_id: str | None = None

    def start(self):
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(self.sock_path)
        self._srv.listen(32)
        self._srv.settimeout(0.1)
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)
        if self._srv:
            self._srv.close()
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)

    def cli_send(self, command: str) -> str:
        """Send a raw CLI control command directly over the shared Unix socket (like lapisctl)."""
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(3.0)
            s.connect(self.sock_path)
            s.sendall((command.rstrip("\n") + "\n").encode("utf-8"))
            s.shutdown(socket.SHUT_WR)
            chunks = []
            while True:
                part = s.recv(8192)
                if not part:
                    break
                chunks.append(part)
        return b"".join(chunks).decode("utf-8", errors="replace").strip()

    def _config_text(self, *, running: bool) -> str:
        win = self.running_window_ms if running else self.candidate_window_ms
        gen = self.running_gen if running else self.candidate_gen
        return (
            f"OK revision={self.running_rev} generation={gen} parent_revision=13 tree_id=13a version=0.1.0 "
            f"mode=observe window_ms={win} settle_ms=2 flags=56 ttl_ver=60 block0=10 blockmax=300 "
            "probation=30 flow_idle=3600 escalate=2 hh_mult=2 protected=192.168.20.3 gateway=192.168.10.2\n"
            "class=0 model=0 floor=200 hh_min=20 l3=20 l4=200 reserve=100 rule=4000,2000,-1,-1,900,600\n"
            "class=1 model=0 floor=200 hh_min=50 l3=200 l4=2000 reserve=500 rule=4000,2000,-1,-1,900,600\n"
            "class=2 model=6 floor=500 hh_min=50 l3=1000 l4=20000 reserve=5000 rule=4000,2000,300,600,-1,-1\n"
            "class=3 model=0 floor=300 hh_min=50 l3=1000 l4=50000 reserve=10000 rule=4000,2000,-1,-1,900,600\n"
            "class=4 model=0 floor=100 hh_min=50 l3=100 l4=2000 reserve=500 rule=-1,-1,500,800,-1,-1\n"
        )

    def _running_text(self) -> str:
        persist = f" persist_id={self.persist_id}" if self.persist_id else ""
        return (
            f"OK running_revision={self.running_rev} running_parent_revision=13 running_tree_id=13a "
            f"candidate_base_revision={self.running_rev} mode=observe window_ms={self.running_window_ms} "
            f"flags=56 pending_confirm={int(self.pending_confirm)} "
            f"confirm_remaining_s={self.confirm_remaining_s} running_gen={self.running_gen} "
            f"candidate_generation={self.candidate_gen} candidate_locked={int(self.candidate_locked)} "
            f"confirm_probe=verified confirm_recovery=none{persist}\n"
        )

    def _diff_json(self) -> str:
        cfg_changes = []
        if self.candidate_window_ms != self.running_window_ms:
            cfg_changes.append({
                "field": "window_ms",
                "running": str(self.running_window_ms),
                "candidate": str(self.candidate_window_ms),
            })
        rule_diffs = [
            {"acl_id": r["acl_id"], "seq": r["seq"], "op": "add", "action": r["action"]}
            for r in self.candidate_acl_rules
            if r not in self.running_acl_rules
        ]
        acl_changes = {
            "def_changed": False,
            "running_rules": len(self.running_acl_rules),
            "candidate_rules": len(self.candidate_acl_rules),
            "rule_diffs": rule_diffs,
        }
        dirty = bool(cfg_changes or rule_diffs)
        payload = {
            "running_gen": self.running_gen,
            "candidate_gen": self.candidate_gen,
            "running_revision": self.running_rev,
            "candidate_base_revision": self.running_rev,
            "dirty": dirty,
            "config_changes": cfg_changes,
            "service_changes": [],
            "acl_changes": acl_changes,
        }
        return f"OK {json.dumps(payload, separators=(',', ':'))}\n"

    def _apply_set(self, set_cmd: str):
        m_win = re.fullmatch(r"SET window-ms (\d+)", set_cmd)
        if m_win:
            self.candidate_window_ms = int(m_win.group(1))
            self.candidate_gen += 1
            return "OK candidate changed\n"
        m_acl = re.match(r"SET acl rule (\d+) (\d+) (\S+)", set_cmd)
        if m_acl:
            rule = {"acl_id": int(m_acl.group(1)), "seq": int(m_acl.group(2)), "action": m_acl.group(3)}
            if rule not in self.candidate_acl_rules:
                self.candidate_acl_rules.append(rule)
            self.candidate_gen += 1
            return "OK candidate changed\n"
        self.candidate_gen += 1
        return "OK candidate changed\n"

    def _handle_command(self, raw_cmd: str) -> str:
        cmd = raw_cmd.strip()
        self.seen_cmds.append(cmd)
        # Strip optional @actor=... and WITH <instance> <op_id> prefixes
        core = re.sub(r"^@actor=\S+\s+", "", cmd)
        m_with = re.match(r"^WITH [0-9a-f]{32} [0-9a-f]{32} (.+)$", core)
        if m_with:
            core = m_with.group(1)

        with self._lock:
            if core == "GET identity":
                return f"OK instance_id={self.INSTANCE_ID}\n"
            if core == "GET running":
                return self._running_text()
            if core == "GET config":
                return self._config_text(running=False)
            if core == "GET running-config":
                return self._config_text(running=True)
            if core == "GET diff json":
                return self._diff_json()
            if core.startswith("SET "):
                return self._apply_set(core)
            if core.startswith("STAGE "):
                parts = core.split(" ", 2)
                if len(parts) < 3 or int(parts[1]) != self.candidate_gen:
                    return "ERR candidate_changed\n"
                for sub in parts[2].split("|"):
                    self._apply_set(sub.strip())
                return f"OK staged generation={self.candidate_gen}\n"
            if core.startswith("VALIDATE IF "):
                req_gen = int(core.split()[-1])
                if req_gen != self.candidate_gen:
                    return "ERR candidate_changed\n"
                return f"OK valid generation={self.candidate_gen}\n"
            if core == "VALIDATE":
                return f"OK valid generation={self.candidate_gen}\n"
            if core.startswith("COMMIT "):
                m_if = re.search(r"IF (\d+)", core)
                if m_if and int(m_if.group(1)) != self.candidate_gen:
                    return "ERR candidate_changed\n"
                m_sec = re.match(r"COMMIT (\d+)", core)
                secs = int(m_sec.group(1)) if m_sec else 60
                m_pid = re.search(r"PERSIST ([A-Za-z0-9._-]+)", core)
                self.persist_id = m_pid.group(1) if m_pid else None
                self.pending_confirm = True
                self.confirm_remaining_s = secs
                self.running_gen += 1
                self.candidate_gen += 1
                pid_kv = f" persist_id={self.persist_id}" if self.persist_id else ""
                return f"OK trial active generation={self.candidate_gen}{pid_kv}\n"
            if core.startswith("CONFIRM"):
                m_if = re.search(r"IF (\d+)", core)
                if m_if and int(m_if.group(1)) != self.candidate_gen:
                    return "ERR candidate_changed\n"
                m_pid = re.search(r"PERSIST ([A-Za-z0-9._-]+)", core)
                if self.persist_id and (not m_pid or m_pid.group(1) != self.persist_id):
                    return "ERR persist_id mismatch\n"
                self.pending_confirm = False
                self.confirm_remaining_s = 0
                self.persist_id = None
                self.running_window_ms = self.candidate_window_ms
                self.running_acl_rules = list(self.candidate_acl_rules)
                self.running_rev += 1
                self.running_gen += 1
                self.candidate_gen += 1
                return f"OK confirmed revision={self.running_rev}\n"
            if core.startswith("DISCARD"):
                self.candidate_window_ms = self.running_window_ms
                self.candidate_acl_rules = list(self.running_acl_rules)
                self.candidate_gen += 1
                return f"OK discarded generation={self.candidate_gen}\n"
            if core.startswith("LOCK"):
                m_ttl = re.search(r"ttl=(\d+)", core)
                self.candidate_locked = True
                self.lock_ttl_s = int(m_ttl.group(1)) if m_ttl else 300
                return f"OK locked ttl={self.lock_ttl_s}\n"
            if core.startswith("UNLOCK"):
                if "--discard-dirty" in core:
                    self.candidate_window_ms = self.running_window_ms
                    self.candidate_acl_rules = list(self.running_acl_rules)
                    self.candidate_gen += 1
                self.candidate_locked = False
                self.lock_ttl_s = 0
                return "OK unlocked\n"
            if core in ("GET acl policy json", "GET acl policy running json", "GET acl policy candidate json"):
                return f'OK {{"acls":[{{"id":1,"name":"edge","rules":{json.dumps(self.candidate_acl_rules)}}}],"ep_v4":[],"aux":[]}}\n'
            fallback = MOCK_RESPONSES.get(core + "\n")
            if fallback is not None:
                return fallback() if callable(fallback) else fallback
            return "OK\n"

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
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                    if b"\n" in buf:
                        break
                resp = self._handle_command(buf.decode("utf-8", errors="replace"))
                conn.sendall(resp.encode("utf-8"))


def _start_stack():
    tmp = tempfile.TemporaryDirectory(prefix="lapis-cli-webui-sync-")
    sock_path = os.path.join(tmp.name, "lapisd.sock")
    daemon = _SyncDaemonHarness(sock_path)
    daemon.start()

    admin_tok = "lapis_e2e_admin_" + "a" * 16
    tokens = {
        hash_bearer_token(admin_tok): {
            "user": "admin",
            "role": "admin",
            "scopes": frozenset({"read", "write", "metrics", "admin"}),
        }
    }
    ops_store = OperationsStore(Path(tmp.name) / "e2e-ops.sqlite3")
    salt = "ab" * 16
    credentials = {"username": "admin", "role": "admin", "salt": salt, "hash": password_hash(admin_tok, salt)}

    class _E2EHandler(_QuietHandler):
        SOCK_PATH = sock_path
        BEARER_TOKENS = tokens
        ADMIN = credentials
        OPERATIONS = ops_store
        SSE_POLL_INTERVAL = 0.15
        log_lines = []

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _E2EHandler)
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()
    return tmp, daemon, server, port, admin_tok


def _http_req(port: int, method: str, path: str, headers=None, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    hdrs = dict(headers or {})
    if body is not None and not isinstance(body, (bytes, bytearray)):
        body = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    conn.request(method, path, body=body, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    resp_hdrs = dict(resp.getheaders())
    conn.close()
    return resp.status, resp_hdrs, raw


def run_dry_run(artifacts: Path):
    """Execute the full CLI<->WebUI sync protocol flow against live HTTP + Unix socket."""
    artifacts.mkdir(parents=True, exist_ok=True)
    tmp, daemon, server, port, admin_tok = _start_stack()
    auth = {"Authorization": f"Bearer {admin_tok}"}
    try:
        # 1. Admin auth verification (P0-01)
        st, _, raw = _http_req(port, "GET", "/api/v1/overview", headers=auth)
        assert st == 200, (st, raw)
        auth_info = json.loads(raw)
        assert auth_info["auth_role"] == "admin", auth_info

        # 2. CLI stages DDoS + Programmable ACL rules over shared control socket (P0-05, P1-04)
        assert daemon.cli_send("SET window-ms 1200").startswith("OK")
        assert daemon.cli_send("SET acl rule 1 10 drop").startswith("OK")

        # WebUI SSE carries updated candidate_generation and running_revision
        st, _, sse_raw = _http_req(
            port,
            "GET",
            "/api/v1/events?oneshot=1",
            headers={**auth, "Accept": "text/event-stream"},
        )
        assert st == 200
        data_lines = [ln[6:] for ln in sse_raw.decode("utf-8").splitlines() if ln.startswith("data: ")]
        sse_evt = json.loads(data_lines[-1])
        assert sse_evt["candidate_generation"] == str(daemon.candidate_gen), sse_evt

        # WebUI /api/v1/review shows ACL diff + has_changes=True + strong ETag
        st, hdrs, rev_raw = _http_req(port, "GET", "/api/v1/review", headers=auth)
        assert st == 200, rev_raw
        rev = json.loads(rev_raw)
        assert rev["has_changes"] is True
        assert rev["diff"]["acl_changes"]["rule_diffs"][0]["acl_id"] == 1
        assert hdrs.get("ETag") == f'"{daemon.INSTANCE_ID}:{daemon.candidate_gen}"'

        # Validate candidate via WebUI
        st, _, val_raw = _http_req(port, "POST", "/api/v1/operations", headers=auth, body={
            "id": "1" * 32,
            "instance": daemon.INSTANCE_ID,
            "action": "validate",
            "arguments": {"generation": str(daemon.candidate_gen)},
        })
        assert st == 200, val_raw

        # 3. CLI starts trial with persist_id -> WebUI sees persist_id and confirms (P0-05)
        assert daemon.cli_send(f"COMMIT 60 IF {daemon.candidate_gen} PERSIST cli-chg-99").startswith("OK")
        st, _, sse_trial = _http_req(
            port,
            "GET",
            "/api/v1/events?oneshot=1",
            headers={**auth, "Accept": "text/event-stream"},
        )
        assert st == 200
        trial_evt = json.loads([ln[6:] for ln in sse_trial.decode("utf-8").splitlines() if ln.startswith("data: ")][-1])
        assert trial_evt["pending_confirm"] is True
        assert trial_evt["persist_id"] == "cli-chg-99"

        st, _, conf_raw = _http_req(port, "POST", "/api/v1/operations", headers=auth, body={
            "id": "2" * 32,
            "instance": daemon.INSTANCE_ID,
            "action": "confirm",
            "arguments": {"generation": str(daemon.candidate_gen), "persist_id": "cli-chg-99"},
        })
        assert st == 200, conf_raw
        assert daemon.pending_confirm is False
        assert daemon.running_window_ms == 1200

        # 4. Lock / unlock candidate + concurrent 412 rebase conflict (P1-03, P1-14)
        st, _, lk_raw = _http_req(port, "POST", "/api/v1/operations", headers=auth, body={
            "id": "3" * 32,
            "instance": daemon.INSTANCE_ID,
            "action": "lock",
            "arguments": {"ttl_s": 180},
        })
        assert st == 200, lk_raw
        assert daemon.candidate_locked is True

        st, _, ul_raw = _http_req(port, "POST", "/api/v1/operations", headers=auth, body={
            "id": "4" * 32,
            "instance": daemon.INSTANCE_ID,
            "action": "unlock",
            "arguments": {"discard_dirty": False},
        })
        assert st == 200, ul_raw
        assert daemon.candidate_locked is False

        # Capture stale ETag, advance candidate from CLI, verify PATCH returns 412 without overwriting CLI edit
        st, hdrs_before, _ = _http_req(port, "GET", "/api/v1/config", headers=auth)
        assert st == 200
        stale_etag = hdrs_before["ETag"]
        assert daemon.cli_send("SET window-ms 1500").startswith("OK")
        st_412, _, raw_412 = _http_req(
            port,
            "PATCH",
            "/api/v1/config/candidate",
            headers={**auth, "Content-Type": "application/merge-patch+json", "If-Match": stale_etag},
            body={"window_ms": 1800},
        )
        assert st_412 == 412, (st_412, raw_412)
        assert json.loads(raw_412)["code"] == "etag_mismatch"
        assert daemon.candidate_window_ms == 1500  # CLI edit preserved

        result = {
            "status": "PASS",
            "mode": "dry-run-harness",
            "scenarios": [
                "admin_role_active",
                "cli_stage_acl_ddos_sse_diff",
                "cli_trial_persist_id_confirm",
                "candidate_lock_unlock",
                "concurrent_edit_412_preserves_cli",
            ],
        }
        (artifacts / "report.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(result))
    finally:
        server.shutdown()
        server.server_close()
        daemon.stop()
        tmp.cleanup()


def run_browser(artifacts: Path, width: int = 1280):
    """Execute full Playwright/Chromium E2E CLI<->WebUI sync tests."""
    if not PLAYWRIGHT_AVAILABLE:
        raise RuntimeError("Playwright is not installed; run with --dry-run to execute the protocol harness.")
    artifacts.mkdir(parents=True, exist_ok=True)
    tmp, daemon, server, port, admin_tok = _start_stack()
    errors: list[str] = []
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path=os.environ.get("LAPIS_CHROMIUM"))
            chromium_version = browser.version
            try:
                page = browser.new_page(
                    viewport={"width": width, "height": 900},
                )
                page.add_init_script("localStorage.setItem('lapis-language', 'en');")
                page.on("pageerror", lambda err: errors.append(str(err)))

                # 1. Admin login -> mutation buttons enabled (P0-01)
                page.goto(f"http://127.0.0.1:{port}/#commit")
                page.get_by_label("Username", exact=True).fill("admin")
                page.get_by_label("Password", exact=True).fill(admin_tok)
                page.get_by_role("button", name="Sign in", exact=True).click()
                expect(page.get_by_role("button", name="Lock candidate", exact=True)).to_be_enabled(timeout=10000)

                # 2. CLI stages Programmable ACL & DDoS -> SSE updates Commit page & enables Validate / Start trial / Discard
                assert daemon.cli_send("SET window-ms 1200").startswith("OK")
                assert daemon.cli_send("SET acl rule 1 10 drop").startswith("OK")
                diff = page.get_by_role("region", name="Visual configuration diff")
                expect(diff).to_contain_text("ACL #1 · seq 10", timeout=10000)
                expect(diff).to_contain_text("1200")
                expect(page.get_by_role("region", name="Effective vs Candidate")).to_contain_text(
                    f"Draft {daemon.candidate_gen}", timeout=15000,
                )
                validate_btn = page.get_by_role("button", name="Validate", exact=True)
                discard_btn = page.get_by_role("button", name="Discard Candidate", exact=True)
                expect(validate_btn).to_be_enabled(timeout=10000)
                expect(discard_btn).to_be_enabled(timeout=10000)
                commit = page.get_by_role("button", name="Commit / Commit-Confirm", exact=True)
                expect(commit).to_be_enabled()
                commit.press("Enter")
                page.get_by_role("button", name="Validate candidate", exact=True).click()
                expect(page.get_by_role("button", name="Start trial", exact=True)).to_be_enabled(timeout=10000)
                page.get_by_role("button", name="Close dialog").click()
                page.screenshot(path=str(artifacts / "cli-staged-acl-diff.png"), full_page=True)

                # 3. CLI starts trial with persist_id -> auto-filled on Commit page & Confirm succeeds (P0-05)
                assert daemon.cli_send(f"COMMIT 60 IF {daemon.candidate_gen} PERSIST cli-chg-99").startswith("OK")
                confirm_btn = page.get_by_role("button", name="Confirm Now", exact=True)
                expect(confirm_btn).to_be_enabled(timeout=10000)
                expect(page.get_by_role("textbox", name="Persist ID", exact=True)).to_have_value("cli-chg-99")
                confirm_btn.press("Enter")
                page.locator("dialog.modal").get_by_role("button", name="Confirm", exact=True).click()
                expect(page.locator(".page-header [role='status']")).to_have_text("In sync", timeout=10000)
                assert not daemon.pending_confirm
                page.screenshot(path=str(artifacts / "trial-confirmed.png"), full_page=True)

                # 4. Lock / unlock candidate
                page.get_by_role("button", name="Lock candidate", exact=True).press("Enter")
                expect(page.get_by_role("button", name="Unlock", exact=True)).to_be_enabled(timeout=10000)
                page.get_by_role("button", name="Unlock", exact=True).press("Enter")
                expect(page.get_by_role("button", name="Lock candidate", exact=True)).to_be_enabled(timeout=10000)

                # 5. Concurrent CLI edit -> 412 Precondition Failed -> rebase panel without overwriting CLI (P1-03, P1-14)
                page.goto(f"http://127.0.0.1:{port}/#policy/limits")
                window_editor = page.get_by_role("button", name="Edit Windows and lifetimes", exact=True)
                expect(window_editor).to_be_enabled()
                window_editor.press("Enter")
                win_input = page.get_by_role("spinbutton", name="Decision window (ms)")
                expect(win_input).to_be_enabled(timeout=10000)
                win_input.fill("1800")
                assert daemon.cli_send("SET window-ms 1500").startswith("OK")
                page.get_by_role("button", name="Stage to Candidate", exact=True).click()
                # The retained-edit review is on the page behind the editor.
                page.get_by_role("button", name="Close dialog").click()
                expect(page.locator("body")).to_contain_text("Review retained edits", timeout=10000)
                expect(page.get_by_role("button", name="Discard all local edits", exact=True)).to_be_visible()
                assert daemon.candidate_window_ms == 1500
                page.screenshot(path=str(artifacts / "concurrent-412-rebase.png"), full_page=True)
                page.close()
            finally:
                browser.close()

        assert not errors, errors
        result = {
            "status": "PASS",
            "mode": "playwright-chromium",
            "viewports": [width],
            "chromium_version": chromium_version,
            "scenarios": [
                "admin_role_active",
                "cli_stage_acl_ddos_sse_diff",
                "cli_trial_persist_id_confirm",
                "candidate_lock_unlock",
                "concurrent_edit_412_preserves_cli",
            ],
            "javascript_errors": errors,
        }
        (artifacts / "report.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(result))
    finally:
        server.shutdown()
        server.server_close()
        daemon.stop()
        tmp.cleanup()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--dry-run", action="store_true", help="Run protocol-level E2E harness without Playwright.")
    parser.add_argument("--viewport", type=int, choices=(1280, 320), default=1280)
    args = parser.parse_args()
    if args.dry_run:
        run_dry_run(args.artifacts)
    else:
        run_browser(args.artifacts, args.viewport)


if __name__ == "__main__":
    main()

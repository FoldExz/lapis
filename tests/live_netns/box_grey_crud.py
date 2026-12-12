#!/usr/bin/env python3
"""Grey-Box CRUD & Cross-Layer Contract Verifier for LAPIS.

Exercises full Create, Read, Update, Delete (CRUD) operations via the `lapisctl`
CLI against a live `lapis_run` daemon (Unix socket) and optionally verifies
bidirectional synchronization, ETag concurrency control, SSE telemetry, and
HTTP RBAC against the WebUI `/api/v1` server.

Supports `--mock-self-test` to validate the entire verifier end-to-end locally
against an in-process mock daemon, mock `lapisctl` shim, and mock `/api/v1`
WebUI server without requiring a live netns daemon.
"""

from __future__ import annotations

import argparse
import copy
from dataclasses import asdict, dataclass, field
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid


# ---------------------------------------------------------------------------
# Data models & reporting
# ---------------------------------------------------------------------------

@dataclass
class CLIResult:
    rc: int
    stdout: str
    stderr: str
    cmd: list[str]

    @property
    def combined(self) -> str:
        return (self.stdout + "\n" + self.stderr).strip()


@dataclass
class TestResult:
    suite: str
    name: str
    status: str  # PASS | FAIL | SKIP
    duration_ms: int
    detail: str = ""


@dataclass
class ConfigSnapshot:
    raw: str
    revision: int
    generation: int
    window_ms: int
    flags: int
    challenge_flag: int
    ttl_ver: int
    tcp_floor: int
    tcp_reserve: int
    allow_slots: dict[int, tuple[str, str]]
    refl_ports: dict[int, int]
    tcp_cps: list[tuple[str, int, int, int]]
    mgmt_src: str
    mgmt_dst: str
    mgmt_port: int
    mgmt_gcra: str
    protected_ip: str


class VerificationError(AssertionError):
    """Raised when a grey-box contract assertion fails."""


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise VerificationError(msg)


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------

_KV_RE = re.compile(r"([A-Za-z0-9_.-]+)=([^\s]+)")


def parse_kv(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in _KV_RE.finditer(text or ""):
        out[m.group(1)] = m.group(2)
    return out


def parse_config_snapshot(text: str) -> ConfigSnapshot:
    kv = parse_kv(text)
    flags = int(kv.get("flags", "0"))
    challenge_flag = 1 if (flags & (1 << 3)) else 0
    tcp_floor = 0
    tcp_reserve = 0
    allow_slots: dict[int, tuple[str, str]] = {}
    refl_ports: dict[int, int] = {}
    tcp_cps: list[tuple[str, int, int, int]] = []

    for line in (text or "").splitlines():
        line_kv = parse_kv(line)
        if line_kv.get("class") == "2":  # C_TCP = 2
            if "floor" in line_kv:
                tcp_floor = int(line_kv["floor"])
            if "reserve" in line_kv:
                tcp_reserve = int(line_kv["reserve"])
        for k, v in line_kv.items():
            if k.startswith("allow_") and "," in v:
                try:
                    idx = int(k.split("_", 1)[1])
                    net, mask = v.split(",", 1)
                    allow_slots[idx] = (net, mask)
                except ValueError:
                    pass
            elif k.startswith("refl_"):
                try:
                    idx = int(k.split("_", 1)[1])
                    refl_ports[idx] = int(v)
                except ValueError:
                    pass
            elif k == "tcp_cps":
                parts = v.split(",")
                if len(parts) == 4:
                    try:
                        tcp_cps.append((parts[0], int(parts[1]), int(parts[2]), int(parts[3])))
                    except ValueError:
                        pass

    return ConfigSnapshot(
        raw=text,
        revision=int(kv.get("revision", "0")),
        generation=int(kv.get("generation", "0")),
        window_ms=int(kv.get("window_ms", "1000")),
        flags=flags,
        challenge_flag=challenge_flag,
        ttl_ver=int(kv.get("ttl_ver", "60")),
        tcp_floor=tcp_floor,
        tcp_reserve=tcp_reserve,
        allow_slots=allow_slots,
        refl_ports=refl_ports,
        tcp_cps=tcp_cps,
        mgmt_src=kv.get("mgmt_src", "0.0.0.0"),
        mgmt_dst=kv.get("mgmt_dst", "0.0.0.0"),
        mgmt_port=int(kv.get("mgmt_port", "0")) if kv.get("mgmt_port", "0").isdigit() else 0,
        mgmt_gcra=kv.get("mgmt_gcra", "0,0"),
        protected_ip=kv.get("protected", "0.0.0.0"),
    )


def parse_json_output(raw: str) -> dict:
    text = (raw or "").strip()
    if not text:
        raise VerificationError("Expected JSON output, got empty string")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise VerificationError(f"Invalid JSON output: {exc}: {text[:300]}") from exc
    if not isinstance(data, dict):
        raise VerificationError(f"Expected JSON object, got {type(data).__name__}")
    return data


# ---------------------------------------------------------------------------
# CLI & WebUI clients
# ---------------------------------------------------------------------------

REPO_ROOT = Path(__file__).resolve().parents[2]


def _resolve_cli_path(cli_path: str) -> str:
    p = Path(cli_path)
    if p.is_file():
        return str(p)
    if not p.is_absolute():
        repo_candidate = REPO_ROOT / p
        if repo_candidate.is_file():
            return str(repo_candidate)
    found = shutil.which(cli_path)
    return found if found else cli_path


class LapisCLI:
    _GLOBAL_VALUE_FLAGS = frozenset({"--socket", "--instance", "--timeout", "--format"})
    _GLOBAL_BOOL_FLAGS = frozenset({"--json", "--dry-run", "--trace-wire", "--redact", "--canonical"})

    def __init__(self, cli_path: str | list[str], socket_path: str, timeout: float = 30.0):
        self.cli_cmd = [_resolve_cli_path(cli_path)] if isinstance(cli_path, str) else list(cli_path)
        self.socket_path = socket_path
        self.timeout = timeout
        self.invoked_commands: set[tuple[str, str]] = set()

    def _record_invoked(self, args: tuple[str, ...]) -> None:
        pos: list[str] = []
        i = 0
        while i < len(args):
            tok = args[i]
            if tok in self._GLOBAL_VALUE_FLAGS:
                i += 2
                continue
            if tok in self._GLOBAL_BOOL_FLAGS:
                i += 1
                continue
            pos.append(tok)
            i += 1
        if not pos:
            return
        if pos[0] == "help":
            self.invoked_commands.add(("help", "help"))
        elif pos[0] == "shell":
            self.invoked_commands.add(("shell", "shell"))
        elif len(pos) >= 2:
            self.invoked_commands.add((pos[0], pos[1]))

    def run(self, *args: str, expect_rc: int | None = None, stdin_text: str | None = None, with_socket: bool = True) -> CLIResult:
        self._record_invoked(args)
        cmd = [*self.cli_cmd, "--socket", self.socket_path, *args] if with_socket else [*self.cli_cmd, *args]
        proc = subprocess.run(
            cmd,
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=self.timeout,
            check=False,
        )
        res = CLIResult(rc=proc.returncode, stdout=proc.stdout, stderr=proc.stderr, cmd=cmd)
        if expect_rc is not None and res.rc != expect_rc:
            raise VerificationError(
                f"CLI command {' '.join(args)!r} returned rc={res.rc} (expected {expect_rc}): "
                f"{res.combined[:400]}"
            )
        return res

    def run_ok(self, *args: str, stdin_text: str | None = None, with_socket: bool = True) -> CLIResult:
        return self.run(*args, expect_rc=0, stdin_text=stdin_text, with_socket=with_socket)

    def run_json(self, *args: str) -> dict:
        res = self.run_ok(*args, "--json")
        return parse_json_output(res.stdout)

    def inspect_running(self) -> dict[str, str]:
        res = self.run_ok("inspect", "running")
        return parse_kv(res.stdout)

    def inspect_config(self, target: str = "running") -> ConfigSnapshot:
        res = self.run_ok("inspect", "config", target)
        return parse_config_snapshot(res.stdout)

    def commit_and_wait_trial(self, *commit_args: str, timeout: float = 15.0) -> dict[str, str]:
        """Run `tx commit ...` and wait until async commit preparation finishes (pending_confirm=1)."""
        for attempt in range(4):
            res = self.run("tx", "commit", *commit_args)
            if res.rc == 0:
                break
            if attempt < 3 and "invalid timer windows observed" in res.combined.lower():
                time.sleep(0.6)
                continue
            raise VerificationError(
                f"CLI command {' '.join(('tx', 'commit', *commit_args))!r} returned rc={res.rc} (expected 0): "
                f"{res.combined[:400]}"
            )
        deadline = time.monotonic() + timeout
        last: dict[str, str] = {}
        while time.monotonic() < deadline:
            last = self.inspect_running()
            prep_active = last.get("commit_preparing", "0")
            prep_state = last.get("commit_preparation", "idle")
            if prep_active == "0" and prep_state in ("failed", "cancelled", "timeout"):
                raise VerificationError(f"Async commit preparation {prep_state}: {last}")
            if prep_active == "0" and last.get("pending_confirm", "0") == "1":
                return last
            time.sleep(0.1)
        raise VerificationError(f"Timed out waiting for pending_confirm=1 after tx commit: {last}")

    def wait_settled(self, timeout: float = 15.0) -> dict[str, str]:
        deadline = time.monotonic() + timeout
        last: dict[str, str] = {}
        while time.monotonic() < deadline:
            last = self.inspect_running()
            pending_confirm = last.get("pending_confirm", "0")
            commit_prep = last.get("commit_preparing", "0")
            persistence = last.get("persistence", "idle")
            if (
                pending_confirm == "0"
                and commit_prep == "0"
                and persistence not in ("saving", "pending", "restoring")
            ):
                return last
            time.sleep(0.15)
        raise VerificationError(f"Daemon did not settle within {timeout}s: {last}")


class WebUIClient:
    def __init__(self, base_url: str, timeout: float = 15.0):
        parsed = urllib.parse.urlparse(base_url.rstrip("/"))
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"Invalid --webui URL: {base_url!r}")
        self.scheme = parsed.scheme
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or (443 if self.scheme == "https" else 80)
        self.base_path = parsed.path.rstrip("/")
        self.timeout = timeout

    def request(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        headers: dict[str, str] | None = None,
        body: dict | list | str | bytes | None = None,
        content_type: str | None = None,
    ) -> tuple[int, dict[str, str], str]:
        conn_cls = (
            http.client.HTTPSConnection
            if self.scheme == "https"
            else http.client.HTTPConnection
        )
        conn = conn_cls(self.host, self.port, timeout=self.timeout)
        req_headers: dict[str, str] = {"Accept": "application/json"}
        if token:
            req_headers["Authorization"] = f"Bearer {token}"
        if headers:
            req_headers.update(headers)

        payload: bytes | None = None
        if body is not None:
            if isinstance(body, (dict, list)):
                payload = json.dumps(body).encode("utf-8")
                req_headers.setdefault("Content-Type", content_type or "application/json")
            elif isinstance(body, str):
                payload = body.encode("utf-8")
                if content_type:
                    req_headers.setdefault("Content-Type", content_type)
            else:
                payload = body
                if content_type:
                    req_headers.setdefault("Content-Type", content_type)
        elif content_type:
            req_headers.setdefault("Content-Type", content_type)

        full_path = f"{self.base_path}{path}"
        try:
            conn.request(method, full_path, body=payload, headers=req_headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, raw
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# Grey-Box Verifier Core
# ---------------------------------------------------------------------------

class GreyBoxVerifier:
    TEST_ALLOW_SLOT = 3  # NBOGON_ALLOW = 4 (indices 0..3)
    TEST_REFL_SLOT = 7   # NREFL = 8 (indices 0..7)
    TEST_TCP_CPS_PORT_1 = 18081
    TEST_TCP_CPS_PORT_2 = 18082
    TEST_ACL_SET_ID = "60"
    TEST_ACL_SCHED_ID = "60"
    TEST_ACL_PREFIX = "198.51.100.0/24"
    TEST_ACL_FQDN = "198.51.100.50"
    TEST_ACL_SEQ = "60010"
    TEST_ACL_SYNC_SEQ = "60020"
    TEST_SVC_IP = "198.51.100.20"
    TEST_SVC_PORT = "18443"

    def __init__(
        self,
        cli: LapisCLI,
        *,
        webui: WebUIClient | None = None,
        admin_token: str | None = None,
        operator_token: str | None = None,
        observer_token: str | None = None,
    ):
        self.cli = cli
        self.webui = webui
        self.admin_token = admin_token
        self.operator_token = operator_token
        self.observer_token = observer_token
        self.results: list[TestResult] = []
        self.initial_running: dict[str, str] = {}
        self.initial_config: ConfigSnapshot | None = None
        self.final_running: dict[str, str] = {}
        self.final_config: ConfigSnapshot | None = None

    def _record(self, suite: str, name: str, fn) -> bool:
        t0 = time.monotonic()
        try:
            detail = fn()
            ms = int((time.monotonic() - t0) * 1000)
            self.results.append(TestResult(suite, name, "PASS", ms, str(detail or "")))
            print(f"[PASS] {suite}::{name} ({ms} ms)" + (f" — {detail}" if detail else ""), flush=True)
            return True
        except _SkipCase as exc:
            ms = int((time.monotonic() - t0) * 1000)
            self.results.append(TestResult(suite, name, "SKIP", ms, str(exc)))
            print(f"[SKIP] {suite}::{name} ({ms} ms) — {exc}", flush=True)
            return True
        except Exception as exc:
            ms = int((time.monotonic() - t0) * 1000)
            self.results.append(TestResult(suite, name, "FAIL", ms, str(exc)))
            print(f"[FAIL] {suite}::{name} ({ms} ms) — {exc}", flush=True)
            return False

    def capture_initial_state(self) -> None:
        self.initial_running = self.cli.inspect_running()
        self.initial_config = self.cli.inspect_config("running")
        print(
            f"[INIT] revision={self.initial_config.revision} "
            f"generation={self.initial_config.generation} "
            f"window_ms={self.initial_config.window_ms} "
            f"pending_confirm={self.initial_running.get('pending_confirm', '?')} "
            f"locked={self.initial_running.get('candidate_locked', '?')}",
            flush=True,
        )

    def cleanup_and_restore(self) -> None:
        """Absolute cleanup: remove live test artifacts, abort trials, unlock, restore config."""
        # 1. Remove any live operational blocks / sessions / schedule override
        best_effort_cmds = [
            ("block", "del", "198.51.100.77", "udp"),
            ("block", "v4-del", "198.51.100.78", "tcp", "198.51.100.20", "8443"),
            ("block", "multi-del", "198.51.100.79", "tcp", "198.51.100.20", "8080,8443"),
            ("block", "v6-del", "2001:db8:dead::/64"),
            ("acl", "ep-session", "revoke", "198.51.100.88"),
            ("acl", "sched-mask", "0x0"),
        ]
        for cmd in best_effort_cmds:
            try:
                self.cli.run(*cmd)
            except Exception:
                pass

        # 2. Abort any active trial commit, discard dirty candidate, release lock
        for cmd in (
            ("tx", "cancel"),
            ("tx", "rollback"),
            ("tx", "discard"),
            ("tx", "unlock", "--discard-dirty"),
            ("tx", "unlock"),
        ):
            try:
                self.cli.run(*cmd)
            except Exception:
                pass

        try:
            self.cli.wait_settled(timeout=10.0)
        except Exception:
            pass

        # 3. Restore initial running config & remove any committed test rules if still present
        if self.initial_config is not None:
            try:
                cur = self.cli.inspect_config("running")
                init = self.initial_config
                restore_cmds: list[tuple[str, ...]] = []

                if cur.window_ms != init.window_ms:
                    restore_cmds.append(("ddos", "window-ms", str(init.window_ms)))
                if cur.tcp_floor != init.tcp_floor:
                    restore_cmds.append(("ddos", "floor", "tcp", str(init.tcp_floor)))
                if cur.tcp_reserve != init.tcp_reserve:
                    restore_cmds.append(("ddos", "reserve", "tcp", str(init.tcp_reserve)))
                if cur.ttl_ver != init.ttl_ver:
                    restore_cmds.append(("ddos", "ttl", "verified", str(init.ttl_ver)))
                if cur.challenge_flag != init.challenge_flag:
                    restore_cmds.append(("ddos", "flag", "challenge", str(init.challenge_flag)))

                init_allow = init.allow_slots.get(self.TEST_ALLOW_SLOT, ("0.0.0.0", "0.0.0.0"))
                cur_allow = cur.allow_slots.get(self.TEST_ALLOW_SLOT, ("0.0.0.0", "0.0.0.0"))
                if cur_allow != init_allow:
                    restore_cmds.append(("ddos", "allow", str(self.TEST_ALLOW_SLOT), init_allow[0], init_allow[1]))

                init_refl = init.refl_ports.get(self.TEST_REFL_SLOT, 0)
                cur_refl = cur.refl_ports.get(self.TEST_REFL_SLOT, 0)
                if cur_refl != init_refl:
                    restore_cmds.append(("ddos", "refl-port", str(self.TEST_REFL_SLOT), str(init_refl)))

                init_cps_keys = {(ip, port) for ip, port, _, _ in init.tcp_cps}
                for ip, port, _, _ in cur.tcp_cps:
                    if (ip, port) not in init_cps_keys and (
                        port in (self.TEST_TCP_CPS_PORT_1, self.TEST_TCP_CPS_PORT_2)
                        or ip.startswith("198.51.100.")
                    ):
                        restore_cmds.append(("ddos", "tcp-cps", ip, str(port), "off"))

                # Check if test ACL artifacts remain in running policy
                acl_pol = self.cli.run("inspect", "acl", "policy", "running")
                if acl_pol.rc == 0:
                    pol_txt = acl_pol.stdout
                    if self.TEST_ACL_SEQ in pol_txt:
                        restore_cmds.append((
                            "acl", "rule", "del", "acl=1", f"seq={self.TEST_ACL_SEQ}",
                            "dir=ingress", "stage=pre", "if=global",
                        ))
                    if self.TEST_ACL_SYNC_SEQ in pol_txt:
                        restore_cmds.append((
                            "acl", "rule", "del", "acl=1", f"seq={self.TEST_ACL_SYNC_SEQ}",
                            "dir=ingress", "stage=pre", "if=global",
                        ))
                    if self.TEST_ACL_FQDN in pol_txt:
                        restore_cmds.append(("acl", "fqdn", "del", self.TEST_ACL_FQDN))
                    if "greytest" in pol_txt:
                        restore_cmds.append(("acl", "schedule", "del", self.TEST_ACL_SCHED_ID))
                    if self.TEST_ACL_PREFIX in pol_txt:
                        restore_cmds.append(("acl", "set", "pfx4", "del", self.TEST_ACL_SET_ID, self.TEST_ACL_PREFIX))

                if restore_cmds:
                    for cmd in restore_cmds:
                        self.cli.run(*cmd)
                    self.cli.run("tx", "validate")
                    self.cli.commit_and_wait_trial("--timeout", "30", "--persist-id", "grey-cleanup", timeout=10.0)
                    self.cli.run("tx", "confirm", "--persist-id", "grey-cleanup")
                    self.cli.wait_settled(timeout=10.0)
            except Exception as exc:
                print(f"[WARN] cleanup restore encountered error: {exc}", file=sys.stderr, flush=True)

        # Final capture
        try:
            self.final_running = self.cli.inspect_running()
            self.final_config = self.cli.inspect_config("running")
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Suite 1: CRUD ddos
    # ------------------------------------------------------------------
    def run_suite_ddos(self) -> None:
        assert self.initial_config is not None
        init = self.initial_config
        alt_window = 2000 if init.window_ms != 2000 else 1500
        alt_floor = (init.tcp_floor + 55) if init.tcp_floor < 50000 else 250
        alt_reserve = (init.tcp_reserve + 25) if init.tcp_reserve < 50000 else 125
        alt_ttl = 120 if init.ttl_ver != 120 else 90
        alt_flag = 0 if init.challenge_flag == 1 else 1
        init_allow = init.allow_slots.get(self.TEST_ALLOW_SLOT, ("0.0.0.0", "0.0.0.0"))
        init_refl = init.refl_ports.get(self.TEST_REFL_SLOT, 0)
        alt_refl = 1900 if init_refl != 1900 else 1901
        cps_dst_1 = init.protected_ip if init.protected_ip not in ("0.0.0.0", "") else "0.0.0.0"
        r1 = (cps_dst_1, self.TEST_TCP_CPS_PORT_1, 120, 240)
        r2 = ("0.0.0.0", self.TEST_TCP_CPS_PORT_2, 250, 500)

        def test_stage_and_commit_ddos():
            self.cli.run_ok("ddos", "window-ms", str(alt_window))
            self.cli.run_ok("ddos", "floor", "tcp", str(alt_floor))
            self.cli.run_ok("ddos", "reserve", "tcp", str(alt_reserve))
            self.cli.run_ok("ddos", "ttl", "verified", str(alt_ttl))
            self.cli.run_ok("ddos", "flag", "challenge", str(alt_flag))
            self.cli.run_ok("ddos", "tcp-cps", r1[0], str(r1[1]), str(r1[2]), str(r1[3]))
            self.cli.run_ok("ddos", "tcp-cps", r2[0], str(r2[1]), str(r2[2]), str(r2[3]))
            self.cli.run_ok("ddos", "allow", str(self.TEST_ALLOW_SLOT), "198.51.100.0", "255.255.255.0")
            self.cli.run_ok("ddos", "refl-port", str(self.TEST_REFL_SLOT), str(alt_refl))

            # Verify multi-rule tcp-cps in candidate before commit
            cand = self.cli.inspect_config("candidate")
            require(r1 in cand.tcp_cps and r2 in cand.tcp_cps, f"Multi-rule tcp-cps overwritten in candidate: {cand.tcp_cps}")

            diff = self.cli.run_json("inspect", "diff")
            require(bool(diff.get("dirty")), f"Expected inspect diff dirty=true, got: {diff}")

            self.cli.run_ok("tx", "validate")
            self.cli.commit_and_wait_trial("--timeout", "30", "--persist-id", "grey-ddos")
            self.cli.run_ok("tx", "confirm", "--persist-id", "grey-ddos")
            self.cli.wait_settled()

            run_cfg = self.cli.inspect_config("running")
            require(run_cfg.window_ms == alt_window, f"window_ms mismatch: {run_cfg.window_ms} != {alt_window}")
            require(run_cfg.tcp_floor == alt_floor, f"tcp floor mismatch: {run_cfg.tcp_floor} != {alt_floor}")
            require(run_cfg.tcp_reserve == alt_reserve, f"tcp reserve mismatch: {run_cfg.tcp_reserve} != {alt_reserve}")
            require(run_cfg.ttl_ver == alt_ttl, f"ttl_ver mismatch: {run_cfg.ttl_ver} != {alt_ttl}")
            require(run_cfg.challenge_flag == alt_flag, f"challenge flag mismatch: {run_cfg.challenge_flag} != {alt_flag}")
            require(r1 in run_cfg.tcp_cps and r2 in run_cfg.tcp_cps, f"Multi-rule tcp-cps missing in running: {run_cfg.tcp_cps}")
            require(
                run_cfg.allow_slots.get(self.TEST_ALLOW_SLOT) == ("198.51.100.0", "255.255.255.0"),
                f"allow slot {self.TEST_ALLOW_SLOT} mismatch: {run_cfg.allow_slots}",
            )
            require(
                run_cfg.refl_ports.get(self.TEST_REFL_SLOT) == alt_refl,
                f"refl-port slot {self.TEST_REFL_SLOT} mismatch: {run_cfg.refl_ports}",
            )
            return f"committed rev={run_cfg.revision} with 2 intact tcp-cps rules"

        def test_delete_tcp_cps_and_restore_ddos():
            self.cli.run_ok("ddos", "tcp-cps", r1[0], str(r1[1]), "off")
            self.cli.run_ok("ddos", "tcp-cps", r2[0], str(r2[1]), "off")
            self.cli.run_ok("ddos", "window-ms", str(init.window_ms))
            self.cli.run_ok("ddos", "floor", "tcp", str(init.tcp_floor))
            self.cli.run_ok("ddos", "reserve", "tcp", str(init.tcp_reserve))
            self.cli.run_ok("ddos", "ttl", "verified", str(init.ttl_ver))
            self.cli.run_ok("ddos", "flag", "challenge", str(init.challenge_flag))
            self.cli.run_ok("ddos", "allow", str(self.TEST_ALLOW_SLOT), init_allow[0], init_allow[1])
            self.cli.run_ok("ddos", "refl-port", str(self.TEST_REFL_SLOT), str(init_refl))

            self.cli.run_ok("tx", "validate")
            self.cli.commit_and_wait_trial("--timeout", "30", "--persist-id", "grey-ddos-restore")
            self.cli.run_ok("tx", "confirm", "--persist-id", "grey-ddos-restore")
            self.cli.wait_settled()

            run_cfg = self.cli.inspect_config("running")
            require(r1 not in run_cfg.tcp_cps and r2 not in run_cfg.tcp_cps, f"tcp-cps rules not deleted: {run_cfg.tcp_cps}")
            require(run_cfg.window_ms == init.window_ms, "window_ms not restored")
            require(run_cfg.tcp_floor == init.tcp_floor, "tcp floor not restored")
            require(run_cfg.tcp_reserve == init.tcp_reserve, "tcp reserve not restored")
            require(run_cfg.ttl_ver == init.ttl_ver, "ttl_ver not restored")
            require(run_cfg.challenge_flag == init.challenge_flag, "challenge flag not restored")
            require(run_cfg.allow_slots.get(self.TEST_ALLOW_SLOT) == init_allow, "allow slot not restored")
            require(run_cfg.refl_ports.get(self.TEST_REFL_SLOT) == init_refl, "refl-port not restored")
            return f"restored initial ddos config at rev={run_cfg.revision}"

        self._record("ddos_crud", "stage_validate_commit_confirm_multi_tcp_cps", test_stage_and_commit_ddos)
        self._record("ddos_crud", "delete_tcp_cps_and_restore_initial", test_delete_tcp_cps_and_restore_ddos)

    # ------------------------------------------------------------------
    # Suite 2: CRUD acl
    # ------------------------------------------------------------------
    def run_suite_acl(self) -> None:
        def test_acl_create_commit_verify():
            self.cli.run_ok("acl", "set", "pfx4", "add", self.TEST_ACL_SET_ID, self.TEST_ACL_PREFIX)
            self.cli.run_ok(
                "acl", "schedule", "set", self.TEST_ACL_SCHED_ID,
                "days=0x7f", "start=00:00", "end=24:00", "tz=UTC", "name=greytest",
            )
            self.cli.run_ok(
                "acl", "fqdn", "add", self.TEST_ACL_FQDN,
                f"pfx-set={self.TEST_ACL_SET_ID}", "family=v4", "ttl=60", "--allow-private",
            )
            self.cli.run_ok(
                "acl", "rule", "add", "acl=1", f"seq={self.TEST_ACL_SEQ}",
                "dir=ingress", "stage=pre", "if=global", "act=drop",
                "proto=tcp", "dport=54321",
                f"src-pfx-set={self.TEST_ACL_SET_ID}", f"sched={self.TEST_ACL_SCHED_ID}",
            )

            cand_pol = self.cli.run_ok("inspect", "acl", "policy", "candidate").stdout
            require(self.TEST_ACL_SEQ in cand_pol, f"Candidate ACL policy missing seq {self.TEST_ACL_SEQ}: {cand_pol[:300]}")
            require(self.TEST_ACL_PREFIX in cand_pol, f"Candidate ACL policy missing prefix {self.TEST_ACL_PREFIX}")

            diff = self.cli.run_json("inspect", "diff")
            require(bool(diff.get("dirty")), f"Expected dirty diff after ACL staging: {diff}")

            an = self.cli.run_ok("inspect", "acl", "analyze", "candidate").stdout
            require(len(an.strip()) > 0, "Expected non-empty output from inspect acl analyze candidate")

            self.cli.run_ok("tx", "validate")
            self.cli.commit_and_wait_trial("--timeout", "30", "--persist-id", "grey-acl")
            self.cli.run_ok("tx", "confirm", "--persist-id", "grey-acl")
            self.cli.wait_settled()

            run_pol = self.cli.run_ok("inspect", "acl", "policy", "running").stdout
            require(self.TEST_ACL_SEQ in run_pol, f"Running ACL policy missing committed seq {self.TEST_ACL_SEQ}")
            return f"ACL set/schedule/fqdn/rule seq={self.TEST_ACL_SEQ} committed"

        def test_acl_delete_commit_verify():
            self.cli.run_ok(
                "acl", "rule", "del", "acl=1", f"seq={self.TEST_ACL_SEQ}",
                "dir=ingress", "stage=pre", "if=global",
            )
            self.cli.run_ok("acl", "fqdn", "del", self.TEST_ACL_FQDN)
            self.cli.run_ok("acl", "schedule", "del", self.TEST_ACL_SCHED_ID)
            self.cli.run_ok("acl", "set", "pfx4", "del", self.TEST_ACL_SET_ID, self.TEST_ACL_PREFIX)

            self.cli.run_ok("tx", "validate")
            self.cli.commit_and_wait_trial("--timeout", "30", "--persist-id", "grey-acl-del")
            self.cli.run_ok("tx", "confirm", "--persist-id", "grey-acl-del")
            self.cli.wait_settled()

            run_pol = self.cli.run_ok("inspect", "acl", "policy", "running").stdout
            require(self.TEST_ACL_SEQ not in run_pol, f"Deleted ACL seq {self.TEST_ACL_SEQ} still in running policy")
            return f"ACL seq={self.TEST_ACL_SEQ} and dependencies cleanly deleted"

        self._record("acl_crud", "create_set_schedule_fqdn_rule_commit", test_acl_create_commit_verify)
        self._record("acl_crud", "delete_rule_fqdn_schedule_set_commit", test_acl_delete_commit_verify)

    # ------------------------------------------------------------------
    # Suite 3: Bulk SCM_RIGHTS Sealed memfd (> 36 KB)
    # ------------------------------------------------------------------
    def run_suite_bulk_memfd(self) -> None:
        def test_acl_import_json_over_36kb():
            with tempfile.TemporaryDirectory(prefix="lapis-grey-bulk-") as tmpdir:
                bulk_path = Path(tmpdir) / "bulk_acl_policy.json"
                # Valid JSON ACL policy padded > 36 KB (36864 bytes) to trigger SCM_RIGHTS sealed memfd
                pad = " " * 38000
                payload = '{"acls":[]' + pad + "}"
                bulk_path.write_text(payload, encoding="utf-8")
                size_bytes = bulk_path.stat().st_size
                require(size_bytes > 36864, f"Expected payload > 36 KB, got {size_bytes}")

                res = self.cli.run_ok("acl", "import-json", str(bulk_path))
                require("OK" in res.stdout, f"Expected OK from acl import-json, got: {res.combined}")
                self.cli.run_ok("tx", "discard")
                return f"imported {size_bytes} bytes via SCM_RIGHTS memfd and discarded"

        self._record("bulk_memfd", "acl_import_json_sealed_memfd_gt_36kb", test_acl_import_json_over_36kb)

    # ------------------------------------------------------------------
    # Suite 4: CRUD net service, block, & live ACL
    # ------------------------------------------------------------------
    def run_suite_service_block_live_acl(self) -> None:
        def test_net_service_crud():
            self.cli.run_ok("net", "service", "add", self.TEST_SVC_IP, self.TEST_SVC_PORT, "tcp", "server")
            cand_svcs = self.cli.run_ok("inspect", "services", "candidate").stdout
            require(
                self.TEST_SVC_IP in cand_svcs and self.TEST_SVC_PORT in cand_svcs,
                f"Added service not visible in inspect services candidate: {cand_svcs}",
            )
            self.cli.run_ok("net", "service", "del", self.TEST_SVC_IP, self.TEST_SVC_PORT, "tcp")
            cand_svcs_after = self.cli.run_ok("inspect", "services", "candidate").stdout
            require(
                self.TEST_SVC_PORT not in cand_svcs_after,
                f"Deleted service still visible in candidate: {cand_svcs_after}",
            )
            self.cli.run_ok("tx", "discard")
            return "net service add/inspect/del/discard verified"

        def test_live_blocks_crud():
            # 1. block add/del (IPv4)
            self.cli.run_ok("block", "add", "198.51.100.77", "udp", "--ttl", "60")
            blk1 = self.cli.run_ok("inspect", "blocks").stdout
            require("198.51.100.77" in blk1, f"IPv4 block 198.51.100.77 missing in inspect blocks: {blk1}")
            self.cli.run_ok("block", "del", "198.51.100.77", "udp")
            blk1_after = self.cli.run_ok("inspect", "blocks").stdout
            require("198.51.100.77" not in blk1_after, f"IPv4 block 198.51.100.77 still present after del: {blk1_after}")

            # 2. block v4-add/del
            self.cli.run_ok("block", "v4-add", "198.51.100.78", "tcp", "198.51.100.20", "8443", "--ttl", "60")
            blk2 = self.cli.run_ok("inspect", "blocks").stdout
            require("198.51.100.78" in blk2, f"v4 block 198.51.100.78 missing in inspect blocks: {blk2}")
            self.cli.run_ok("block", "v4-del", "198.51.100.78", "tcp", "198.51.100.20", "8443")
            blk2_after = self.cli.run_ok("inspect", "blocks").stdout
            require("198.51.100.78" not in blk2_after, f"v4 block 198.51.100.78 still present after v4-del: {blk2_after}")

            # 3. block multi-add/del (optional: multi_blocks_fd is disabled in ABI 15)
            res_multi = self.cli.run("block", "multi-add", "198.51.100.79", "tcp", "198.51.100.20", "8080,8443", "--ttl", "60")
            multi_tested = False
            if res_multi.rc == 0:
                blk3 = self.cli.run_ok("inspect", "blocks").stdout
                require("198.51.100.79" in blk3, f"multi block 198.51.100.79 missing in inspect blocks: {blk3}")
                self.cli.run_ok("block", "multi-del", "198.51.100.79", "tcp", "198.51.100.20", "8080,8443")
                blk3_after = self.cli.run_ok("inspect", "blocks").stdout
                require("198.51.100.79" not in blk3_after, f"multi block 198.51.100.79 still present after multi-del: {blk3_after}")
                multi_tested = True
            elif not any(tok in res_multi.combined.lower() for tok in ("port lists", "unavailable in abi 15", "multi_blocks map disabled")):
                raise VerificationError(
                    f"block multi-add returned unexpected rc={res_multi.rc}: {res_multi.combined[:300]}"
                )
            else:
                res_mdel = self.cli.run("block", "multi-del", "198.51.100.79", "tcp", "198.51.100.20", "8080,8443")
                require(
                    res_mdel.rc != 0 and any(tok in res_mdel.combined.lower() for tok in ("port lists", "unavailable in abi 15", "multi_blocks map disabled")),
                    f"block multi-del returned unexpected rc={res_mdel.rc}: {res_mdel.combined[:300]}",
                )

            # 4. block v6-add/del
            self.cli.run_ok("block", "v6-add", "2001:db8:dead::/64", "--ttl", "60")
            blk4 = self.cli.run_ok("inspect", "blocks").stdout
            require("2001:db8:dead::" in blk4, f"v6 block 2001:db8:dead::/64 missing in inspect blocks: {blk4}")
            self.cli.run_ok("block", "v6-del", "2001:db8:dead::/64")
            blk4_after = self.cli.run_ok("inspect", "blocks").stdout
            require("2001:db8:dead::" not in blk4_after, f"v6 block still present after v6-del: {blk4_after}")

            if multi_tested:
                return "block add/v4/multi/v6 add & del verified in inspect blocks"
            return "block add/v4/v6 add & del verified (multi-add unsupported in ABI 15)"

        def test_live_acl_ep_session_and_sched_mask():
            self.cli.run_ok("acl", "ep-session", "add", "198.51.100.88", "ugrp=0x1", "ttl=60")
            self.cli.run_ok("acl", "ep-session", "revoke", "198.51.100.88")
            self.cli.run_ok("acl", "sched-mask", "0x1")
            self.cli.run_ok("acl", "sched-mask", "0x0")
            return "acl ep-session add/revoke and sched-mask verified"

        self._record("service_block_live", "net_service_add_inspect_del_discard", test_net_service_crud)
        self._record("service_block_live", "block_add_v4_multi_v6_crud", test_live_blocks_crud)
        self._record("service_block_live", "acl_ep_session_and_sched_mask", test_live_acl_ep_session_and_sched_mask)

    # ------------------------------------------------------------------
    # Suite 5: Transactions & Negative/Boundary
    # ------------------------------------------------------------------
    def run_suite_tx_and_negative(self) -> None:
        def test_tx_lock_unlock():
            self.cli.run_ok("tx", "lock", "--ttl", "60")
            st_locked = self.cli.inspect_running()
            require(st_locked.get("candidate_locked") == "1", f"Expected candidate_locked=1, got: {st_locked}")
            self.cli.run_ok("tx", "unlock")
            st_unlocked = self.cli.inspect_running()
            require(st_unlocked.get("candidate_locked") == "0", f"Expected candidate_locked=0, got: {st_unlocked}")
            return "tx lock/unlock toggled candidate_locked cleanly"

        def test_deadman_switch_auto_rollback():
            before_cfg = self.cli.inspect_config("running")
            before_rev = before_cfg.revision
            alt_win = 3333 if before_cfg.window_ms != 3333 else 4444

            self.cli.run_ok("ddos", "window-ms", str(alt_win))
            self.cli.commit_and_wait_trial("--timeout", "4")

            mid_cfg = self.cli.inspect_config("running")
            require(mid_cfg.window_ms == alt_win, f"Trial commit did not apply window_ms={alt_win}: {mid_cfg.window_ms}")

            # Wait for 4s deadman switch to auto-rollback without confirming
            settled = self.cli.wait_settled(timeout=12.0)
            after_cfg = self.cli.inspect_config("running")
            require(
                after_cfg.window_ms == before_cfg.window_ms,
                f"Deadman switch failed to rollback window_ms ({after_cfg.window_ms} != {before_cfg.window_ms})",
            )
            require(
                after_cfg.revision == before_rev and settled.get("pending_confirm") == "0",
                f"Unexpected state after deadman rollback: rev={after_cfg.revision} before={before_rev} settled={settled}",
            )
            return f"unconfirmed 4s trial auto-rolled back to window_ms={before_cfg.window_ms} (rev={after_cfg.revision})"

        def test_invalid_inputs_exit_2():
            strict_exit2_cases = [
                ("invalid_port", ("ddos", "refl-port", "7", "70000")),
                ("invalid_ttl", ("block", "add", "198.51.100.77", "udp", "--ttl", "999999")),
                ("smuggling_newline_label", ("tx", "commit", "--label", "bad\nSET mode enforce")),
                ("smuggling_newline_val", ("ddos", "window-ms", "1000\nSET mode enforce")),
            ]
            for label, cmd in strict_exit2_cases:
                res = self.cli.run(*cmd)
                require(
                    res.rc == 2,
                    f"Negative case {label!r} returned rc={res.rc} (expected 2): {res.combined[:250]}",
                )
            # Invalid IPv4 is rejected by daemon (rc=1) or CLI syntax guard (rc=2); never rc=0
            res_ip = self.cli.run("block", "add", "999.999.999.999", "udp", "--ttl", "60")
            require(
                res_ip.rc in (1, 2),
                f"Invalid IP case returned unexpected rc={res_ip.rc}: {res_ip.combined[:250]}",
            )
            return f"all {len(strict_exit2_cases)} CLI syntax/smuggling cases exited 2; invalid IP rejected (rc={res_ip.rc})"

        def test_anti_lockout_management_channel():
            cur = self.cli.inspect_config("running")
            mgmt_t_ns = cur.mgmt_gcra.split(",", 1)[0] if "," in cur.mgmt_gcra else "0"
            mgmt_active = (
                cur.mgmt_port > 0
                and cur.mgmt_src not in ("0.0.0.0", "")
                and cur.mgmt_dst not in ("0.0.0.0", "")
                and mgmt_t_ns.isdigit()
                and int(mgmt_t_ns) > 0
            )
            mgmt_port = cur.mgmt_port
            need_discard = False
            try:
                if not mgmt_active:
                    target_dst = cur.protected_ip if cur.protected_ip not in ("0.0.0.0", "") else "198.51.100.1"
                    res_mgmt = self.cli.run("ddos", "management", "10.0.0.5", target_dst, "22", "100", "20")
                    if res_mgmt.rc == 0:
                        mgmt_port = 22
                        need_discard = True
                    else:
                        # Non-root cannot stage ddos management; fall back to protected/gateway anti-lockout if configured
                        if cur.protected_ip not in ("0.0.0.0", ""):
                            res_al = self.cli.run(
                                "acl", "rule", "add", "seq=60099", "dir=ingress", "stage=pre",
                                "if=global", "act=drop", f"src={cur.protected_ip}/32",
                            )
                            if res_al.rc == 0:
                                need_discard = True
                            require(
                                res_al.rc != 0 and "anti-lockout" in res_al.combined.lower(),
                                f"Expected anti-lockout rejection for protected IP, got rc={res_al.rc}: {res_al.combined}",
                            )
                            return "anti-lockout rejected protected IP ingress drop"
                        raise _SkipCase(f"Cannot stage ddos management (rc={res_mgmt.rc}) and no active management channel")

                res_al = self.cli.run(
                    "acl", "rule", "add", "seq=60099", "dir=ingress", "stage=pre",
                    "if=global", "act=drop", "proto=tcp", f"dport={mgmt_port}",
                )
                if res_al.rc == 0:
                    need_discard = True
                require(
                    res_al.rc != 0 and "anti-lockout" in res_al.combined.lower(),
                    f"Expected anti-lockout rejection on mgmt port {mgmt_port}, got rc={res_al.rc}: {res_al.combined}",
                )
                return f"anti-lockout rejected ACL drop targeting management tcp/{mgmt_port}"
            finally:
                if need_discard:
                    self.cli.run("tx", "discard")

        def test_kernel_canonical_determinism():
            r1 = self.cli.run_ok("inspect", "kernel", "--canonical")
            r2 = self.cli.run_ok("inspect", "kernel", "--canonical")
            d1 = parse_json_output(r1.stdout)
            d2 = parse_json_output(r2.stdout)
            sha1 = str(d1.get("config_sha256", ""))
            sha2 = str(d2.get("config_sha256", ""))
            require(re.fullmatch(r"[0-9a-f]{64}", sha1) is not None, f"Invalid config_sha256: {sha1!r}")
            require(sha1 == sha2, f"Non-deterministic config_sha256: {sha1} != {sha2}")
            return f"config_sha256={sha1[:16]}... identical across 2 calls"

        def test_config_redact_masks_mgmt():
            r_txt = self.cli.run_ok("inspect", "config", "running", "--redact")
            for key in ("mgmt_src", "mgmt_dst", "mgmt_port", "mgmt_gcra"):
                require(
                    f"{key}=[REDACTED]" in r_txt.stdout,
                    f"Expected {key}=[REDACTED] in redacted text output: {r_txt.stdout[:300]}",
                )
            r_json = self.cli.run_ok("--json", "--redact", "inspect", "config", "running")
            doc = parse_json_output(r_json.stdout)
            expected_mgmt = {"mgmt_src", "mgmt_dst", "mgmt_port", "mgmt_gcra"}
            seen_mgmt: set[str] = set()
            def _walk_check(obj):
                if isinstance(obj, dict):
                    for k, v in obj.items():
                        if k in expected_mgmt:
                            seen_mgmt.add(k)
                            require(v == "[REDACTED]", f"Expected JSON {k}=='[REDACTED]', got {v!r}")
                        else:
                            _walk_check(v)
                elif isinstance(obj, list):
                    for item in obj:
                        _walk_check(item)
            _walk_check(doc)
            require(seen_mgmt == expected_mgmt, f"Missing redacted mgmt_* keys in JSON output: seen={sorted(seen_mgmt)}")
            return "mgmt_* fields masked as [REDACTED] in text & JSON"

        self._record("tx_negative", "tx_lock_and_unlock", test_tx_lock_unlock)
        self._record("tx_negative", "deadman_switch_auto_rollback_4s", test_deadman_switch_auto_rollback)
        self._record("tx_negative", "invalid_inputs_and_smuggling_exit_2", test_invalid_inputs_exit_2)
        self._record("tx_negative", "anti_lockout_management_channel", test_anti_lockout_management_channel)
        self._record("tx_negative", "inspect_kernel_canonical_determinism", test_kernel_canonical_determinism)
        self._record("tx_negative", "inspect_config_redact_mgmt_fields", test_config_redact_masks_mgmt)

    # ------------------------------------------------------------------
    # Suite 6: Cross-Layer Sync CLI <-> WebUI /api/v1
    # ------------------------------------------------------------------
    def run_suite_cross_layer_webui(self) -> None:
        if self.webui is None:
            return
        webui = self.webui
        write_tok = self.admin_token or self.operator_token

        def test_cli_stage_visible_in_review_and_sse():
            if not write_tok:
                raise _SkipCase("No --admin-token or --operator-token provided")
            try:
                self.cli.run_ok(
                    "acl", "rule", "add", "acl=1", f"seq={self.TEST_ACL_SYNC_SEQ}",
                    "dir=ingress", "stage=pre", "if=global", "act=drop",
                    "proto=tcp", "dport=54322",
                )
                status, hdrs, raw = webui.request("GET", "/api/v1/review", token=write_tok)
                require(status == 200, f"GET /api/v1/review returned {status}: {raw[:300]}")
                etag = hdrs.get("etag", "")
                require(etag.startswith('"') and etag.endswith('"'), f"Expected strong quoted ETag, got {etag!r}")
                rv = parse_json_output(raw)
                require(rv.get("has_changes") is True, f"Expected has_changes=true in /api/v1/review: {rv.get('has_changes')}")
                acl_changes = (rv.get("diff") or {}).get("acl_changes") or {}
                rule_diffs = acl_changes.get("rule_diffs") or []
                has_acl_diff = (
                    any(str(rd.get("seq")) == self.TEST_ACL_SYNC_SEQ for rd in rule_diffs if isinstance(rd, dict))
                    or int(acl_changes.get("candidate_rules", 0)) != int(acl_changes.get("running_rules", 0))
                    or any(bool(acl_changes.get(k)) for k in ("def_changed", "sets_changed", "fqdns_changed", "schedules_changed", "attaches_changed", "endpoints_changed"))
                )
                require(has_acl_diff, f"Expected non-empty ACL diff for seq={self.TEST_ACL_SYNC_SEQ} in /api/v1/review: {acl_changes}")

                s_sse, h_sse, b_sse = webui.request(
                    "GET", "/api/v1/events?oneshot=1",
                    token=write_tok,
                    headers={"Accept": "text/event-stream"},
                )
                require(s_sse == 200, f"GET /api/v1/events?oneshot=1 returned {s_sse}: {b_sse[:200]}")
                require("text/event-stream" in h_sse.get("content-type", ""), f"Unexpected SSE content-type: {h_sse}")
                data_lines = [ln[5:].strip() for ln in b_sse.splitlines() if ln.startswith("data:")]
                require(bool(data_lines), f"No SSE data: frame found in {b_sse[:200]}")
                ev_payload = parse_json_output(data_lines[-1])
                require("candidate_generation" in ev_payload, f"SSE event missing candidate_generation: {ev_payload}")
                return f"review ETag={etag}, has_changes=True, SSE oneshot frame valid"
            finally:
                self.cli.run("tx", "discard")

        def test_webui_patch_visible_in_cli_diff():
            if not write_tok:
                raise _SkipCase("No --admin-token or --operator-token provided")
            assert self.initial_config is not None
            alt_win = 2500 if self.initial_config.window_ms != 2500 else 2600
            try:
                s_get, h_get, b_get = webui.request("GET", "/api/v1/config/candidate", token=write_tok)
                require(s_get == 200, f"GET /api/v1/config/candidate returned {s_get}: {b_get[:200]}")
                etag = h_get.get("etag", "")
                require(etag.startswith('"') and etag.endswith('"'), f"Missing strong ETag: {etag!r}")

                s_pat, _, b_pat = webui.request(
                    "PATCH", "/api/v1/config/candidate",
                    token=write_tok,
                    headers={"If-Match": etag},
                    body={"window_ms": alt_win},
                    content_type="application/merge-patch+json",
                )
                require(s_pat == 200, f"PATCH /api/v1/config/candidate returned {s_pat}: {b_pat[:300]}")

                diff = self.cli.run_json("inspect", "diff")
                require(bool(diff.get("dirty")), f"Expected CLI inspect diff dirty=true after WebUI PATCH: {diff}")
                diff_str = json.dumps(diff)
                require("window_ms" in diff_str or str(alt_win) in diff_str, f"window_ms change missing from CLI diff: {diff}")
                self.cli.run_ok("tx", "discard")
                return f"WebUI PATCH window_ms={alt_win} reflected in CLI diff and discarded"
            finally:
                self.cli.run("tx", "discard")

        def test_412_conflict_on_cli_mid_edit():
            if not write_tok:
                raise _SkipCase("No --admin-token or --operator-token provided")
            assert self.initial_config is not None
            alt_win_cli = 2700 if self.initial_config.window_ms != 2700 else 2800
            try:
                s_get, h_get, b_get = webui.request("GET", "/api/v1/config/candidate", token=write_tok)
                require(s_get == 200, f"GET /api/v1/config/candidate returned {s_get}: {b_get[:200]}")
                stale_etag = h_get.get("etag", "")
                require(stale_etag.startswith('"'), f"Missing ETag: {stale_etag!r}")

                # CLI advances candidate generation behind WebUI's back
                self.cli.run_ok("ddos", "window-ms", str(alt_win_cli))

                s_pat, _, b_pat = webui.request(
                    "PATCH", "/api/v1/config/candidate",
                    token=write_tok,
                    headers={"If-Match": stale_etag},
                    body={"window_ms": 2900},
                    content_type="application/merge-patch+json",
                )
                require(s_pat == 412, f"Expected 412 Precondition Failed on stale ETag, got {s_pat}: {b_pat[:300]}")
                return f"stale ETag {stale_etag} rejected with HTTP 412 after CLI mutation"
            finally:
                self.cli.run("tx", "discard")

        def test_http_rbac_observer_redaction():
            if not self.observer_token:
                raise _SkipCase("No --observer-token provided")
            for ep in ("/api/v1/config/running", "/api/v1/review"):
                st, _, raw = webui.request("GET", ep, token=self.observer_token)
                require(st == 200, f"Observer GET {ep} returned {st}: {raw[:200]}")
                doc = parse_json_output(raw)
                target = doc.get("running", doc) if ep.endswith("/review") else doc
                require(target.get("redacted") is True, f"Observer {ep} not marked redacted=true")
                mgmt_keys = [k for k in target if k.startswith("mgmt_")]
                require(bool(mgmt_keys), f"No mgmt_* keys found in {ep} response to verify redaction")
                for k in mgmt_keys:
                    require(target[k] == "[REDACTED]", f"Observer saw unredacted {k}={target[k]!r} on {ep}")

            # Observer must also be denied write (PATCH -> 403)
            st_w, _, raw_w = webui.request(
                "PATCH", "/api/v1/config/candidate",
                token=self.observer_token,
                headers={"If-Match": '"local:1"'},
                body={"window_ms": 2100},
                content_type="application/merge-patch+json",
            )
            require(st_w == 403, f"Expected 403 for observer PATCH, got {st_w}: {raw_w[:200]}")
            return "observer gets redacted mgmt_* and 403 on write"

        def test_http_rbac_operator_admin_restrictions():
            if not self.operator_token:
                raise _SkipCase("No --operator-token provided")
            # 1. detach -> 403
            st_det, _, raw_det = webui.request(
                "POST", "/api/v1/operations",
                token=self.operator_token,
                body={
                    "id": uuid.uuid4().hex,
                    "action": "detach",
                    "instance": "",
                    "arguments": {},
                },
            )
            require(st_det == 403, f"Expected 403 for operator detach, got {st_det}: {raw_det[:200]}")

            # 2. revision-delete -> 403
            run_st = self.cli.inspect_running()
            gen = run_st.get("candidate_generation", "1")
            st_rd, _, raw_rd = webui.request(
                "POST", "/api/v1/operations",
                token=self.operator_token,
                body={
                    "id": uuid.uuid4().hex,
                    "action": "revision-delete",
                    "instance": "",
                    "arguments": {"revision": "1", "generation": gen},
                },
            )
            require(st_rd == 403, f"Expected 403 for operator revision-delete, got {st_rd}: {raw_rd[:200]}")

            # 3. SET management via PATCH /api/v1/config/candidate -> 403
            s_get, h_get, b_get = webui.request("GET", "/api/v1/config/candidate", token=self.operator_token)
            require(s_get == 200, f"Operator GET /api/v1/config/candidate returned {s_get}: {b_get[:200]}")
            etag = h_get.get("etag", '"local:1"')
            st_mg, _, raw_mg = webui.request(
                "PATCH", "/api/v1/config/candidate",
                token=self.operator_token,
                headers={"If-Match": etag},
                body={"commands": ["SET management off"]},
                content_type="application/merge-patch+json",
            )
            require(st_mg == 403, f"Expected 403 for operator SET management, got {st_mg}: {raw_mg[:200]}")
            return "operator rejected 403 on detach, revision-delete, and SET management"

        self._record("webui_sync", "cli_stage_to_review_and_sse_oneshot", test_cli_stage_visible_in_review_and_sse)
        self._record("webui_sync", "webui_patch_to_cli_diff_and_discard", test_webui_patch_visible_in_cli_diff)
        self._record("webui_sync", "conflict_412_on_cli_mid_edit", test_412_conflict_on_cli_mid_edit)
        self._record("webui_sync", "rbac_observer_mgmt_redaction", test_http_rbac_observer_redaction)
        self._record("webui_sync", "rbac_operator_403_admin_actions", test_http_rbac_operator_admin_restrictions)


    # ------------------------------------------------------------------
    # Suite 7: Full `inspect` (16 commands) & Local (`help`, `shell`) Matrix
    # ------------------------------------------------------------------
    def run_suite_inspect_and_local_full(self) -> None:
        def test_all_16_inspect_commands():
            # Exercise every inspect verb & major subverb live against daemon
            st = self.cli.run_ok("inspect", "status").stdout
            require(st.startswith("OK"), f"inspect status failed: {st[:200]}")

            kn = self.cli.run_ok("inspect", "kernel").stdout
            require("OK" in kn or "{" in kn, f"inspect kernel unexpected: {kn[:200]}")

            self.cli.run_ok("inspect", "config", "running")
            self.cli.run_ok("inspect", "config", "candidate")
            self.cli.run_ok("inspect", "diff", "--source", "running", "--target", "candidate")
            self.cli.run_ok("inspect", "services", "running")
            self.cli.run_ok("inspect", "services", "candidate")

            ifaces = self.cli.run_ok("inspect", "interfaces").stdout
            require(len(ifaces.strip()) > 0, "inspect interfaces returned empty output")

            # traffic & traffic directional (may say XDP detached / unavailable on mock/detached)
            r_tr = self.cli.run("inspect", "traffic")
            require(r_tr.rc == 0 or "detached" in r_tr.combined.lower(), f"inspect traffic unexpected: {r_tr.combined[:200]}")
            r_trd = self.cli.run("inspect", "traffic", "directional")
            require(
                r_trd.rc == 0 or "unavailable" in r_trd.combined.lower() or "detached" in r_trd.combined.lower(),
                f"inspect traffic directional unexpected: {r_trd.combined[:200]}",
            )

            self.cli.run_ok("inspect", "ddos", "status")
            self.cli.run_ok("inspect", "ddos", "sources")
            self.cli.run_ok("inspect", "ddos", "mode")

            self.cli.run_ok("inspect", "blocks")
            self.cli.run_ok("inspect", "blocks", "count")

            revs = self.cli.run_ok("inspect", "revisions", "list").stdout
            require(len(revs.strip()) > 0, "inspect revisions list empty")
            cur_rev = str(self.initial_config.revision if self.initial_config else 1)
            r_rshow = self.cli.run("inspect", "revisions", "show", cur_rev)
            require(
                r_rshow.rc == 0 or any(t in r_rshow.combined.lower() for t in ("not found", "no revision", "cannot read")),
                f"inspect revisions show {cur_rev} unexpected: {r_rshow.combined[:200]}",
            )

            self.cli.run_ok("inspect", "acl", "policy", "running")
            self.cli.run_ok("inspect", "acl", "policy", "candidate")
            self.cli.run_ok("inspect", "acl", "policy", "--effective")
            r_as = self.cli.run("inspect", "acl", "stats", "offset=0", "limit=16")
            require(r_as.rc == 0 or "not attached" in r_as.combined.lower() or "no acl" in r_as.combined.lower(),
                    f"inspect acl stats unexpected: {r_as.combined[:200]}")
            self.cli.run_ok("inspect", "acl", "analyze", "candidate")
            self.cli.run_ok("inspect", "acl", "logs", "after_seq=0", "limit=10")

            r_cp = self.cli.run("inspect", "confirm-probe")
            require(r_cp.rc == 0 or "no pending" in r_cp.combined.lower(), f"inspect confirm-probe unexpected: {r_cp.combined[:200]}")

            self.cli.run_ok("inspect", "running")
            self.cli.run_ok("inspect", "identity")
            self.cli.run_ok("inspect", "tcp-observer")
            self.cli.run_ok("inspect", "storage")
            return "all 16 inspect commands verified live"

        def test_local_help_and_shell_repl():
            r_h1 = self.cli.run_ok("help", with_socket=False)
            require(len(r_h1.stdout.strip()) > 0, "help output empty")
            self.cli.run_ok("help", "acl", "rule", "add", with_socket=False)

            r_hj = self.cli.run_ok("--help-json", with_socket=False)
            doc = parse_json_output(r_hj.stdout)
            cmds = doc.get("commands") or []
            require(len(cmds) >= 70, f"Expected >= 70 commands in --help-json, got {len(cmds)}")

            r_sh = self.cli.run_ok("shell", stdin_text="inspect status\nquit\n")
            require("OK" in r_sh.stdout, f"shell REPL did not return OK for inspect status: {r_sh.combined[:250]}")
            return f"help, --help-json ({len(cmds)} cmds), and interactive shell REPL verified"

        self._record("inspect_local_full", "all_16_inspect_commands", test_all_16_inspect_commands)
        self._record("inspect_local_full", "help_json_and_shell_repl", test_local_help_and_shell_repl)

    # ------------------------------------------------------------------
    # Suite 8: Full `ddos` & `acl` Staged Matrix (non-destructive stage + validate + discard)
    # ------------------------------------------------------------------
    def run_suite_full_staged_cli_matrix(self) -> None:
        assert self.initial_config is not None
        init = self.initial_config

        def test_ddos_all_remaining_staged_commands():
            try:
                self.cli.run_ok("ddos", "mode", "observe")
                self.cli.run_ok("ddos", "detection-mode", "two-tier")
                self.cli.run_ok("ddos", "macro-engine", "hst")
                self.cli.run_ok("ddos", "macro-engine", "loda")
                self.cli.run_ok("ddos", "macro-engine", "r-plus")
                self.cli.run_ok("ddos", "rebaseline")
                self.cli.run_ok("ddos", "gcra", "l2", "tcp", "1000", "2000")
                self.cli.run_ok("ddos", "flow-idle", "65")
                self.cli.run_ok("ddos", "settle-ms", "250")
                self.cli.run_ok("ddos", "hh", "tcp", "min", "120")
                self.cli.run_ok("ddos", "hh", "mult", "5")
                self.cli.run_ok("ddos", "escalate", "4")
                self.cli.run_ok("ddos", "l3-scale", "normal", "1000")
                self.cli.run_ok("ddos", "l3-scale", "suspect", "750")
                self.cli.run_ok("ddos", "l3-scale", "attack", "500")
                self.cli.run_ok("ddos", "overload", "100000", "4")
                self.cli.run_ok("ddos", "overload", "off")
                # Stage ddos ip with current protected_ip so tx validate stays clean
                prot_ip = init.protected_ip if init.protected_ip not in ("0.0.0.0", "") else "192.168.20.3"
                self.cli.run_ok("ddos", "ip", "protected", prot_ip)
                # Stage ddos management (admin-only; non-root may get permission error)
                r_mgmt = self.cli.run("ddos", "management", "off")
                require(
                    r_mgmt.rc == 0 or "root" in r_mgmt.combined.lower() or "admin" in r_mgmt.combined.lower(),
                    f"ddos management off unexpected: rc={r_mgmt.rc} {r_mgmt.combined[:200]}",
                )
                diff = self.cli.run_json("inspect", "diff")
                require(bool(diff.get("dirty")), f"Expected dirty diff after staging ddos matrix: {diff}")
                self.cli.run_ok("tx", "validate")
                return "all remaining 13 ddos staged commands staged, validated, and discarded"
            finally:
                self.cli.run("tx", "discard")

        def test_acl_all_remaining_staged_commands():
            try:
                prot_ip = init.protected_ip if init.protected_ip not in ("0.0.0.0", "") else "192.168.20.3"
                self.cli.run_ok("acl", "default-action", "ingress", "pre", "global", "permit-inspect")
                self.cli.run_ok("acl", "frag-miss-action", "ingress", "pre", "global", "drop")
                self.cli.run_ok("acl", "static-block", "add", "198.51.100.91", "tcp", prot_ip, "18080")
                self.cli.run_ok("acl", "static-block", "del", "198.51.100.91", "tcp", prot_ip, "18080")
                self.cli.run_ok("acl", "attach", "set", "dir=ingress", "hook=xdp", "stage=pre", "if=global", "acls=1")
                self.cli.run_ok("acl", "attach", "del", "dir=ingress", "hook=xdp", "stage=pre", "if=global")
                self.cli.run_ok("acl", "set", "pfx6", "add", "61", "2001:db8:cafe::/48")
                self.cli.run_ok("acl", "set", "pfx6", "clear", "61", "--cascade")
                self.cli.run_ok("acl", "set", "port", "add", "61", "18080,18443")
                self.cli.run_ok("acl", "set", "port", "clear", "61", "--cascade")
                self.cli.run_ok("acl", "set", "proto", "add", "61", "tcp")
                self.cli.run_ok("acl", "set", "proto", "clear", "61", "--cascade")
                self.cli.run_ok("acl", "aux", "mac-set", "add", "61", "00:11:22:33:44:55")
                self.cli.run_ok("acl", "aux", "mac-set", "del", "61", "00:11:22:33:44:55")
                self.cli.run_ok("acl", "ep4", "add", "198.51.100.92/32", "ugrp=0x1")
                self.cli.run_ok("acl", "ep4", "del", "198.51.100.92/32")
                self.cli.run_ok("acl", "ep6", "add", "2001:db8:cafe::5/128", "ugrp=0x1")
                self.cli.run_ok("acl", "ep6", "del", "2001:db8:cafe::5/128")
                self.cli.run_ok("acl", "clear")
                self.cli.run_ok("tx", "validate")
                return "all remaining acl staged commands (default-action, frag-miss, static-block, attach, set, aux, ep4, ep6, clear) verified"
            finally:
                self.cli.run("tx", "discard")

        self._record("staged_cli_matrix", "ddos_all_remaining_staged_commands", test_ddos_all_remaining_staged_commands)
        self._record("staged_cli_matrix", "acl_all_remaining_staged_commands", test_acl_all_remaining_staged_commands)

    # ------------------------------------------------------------------
    # Suite 9: Full `tx` & `net` Lifecycle Scenarios
    # ------------------------------------------------------------------
    def run_suite_tx_and_net_full(self) -> None:
        def test_tx_stage_batch_manual_rollback_and_cancel():
            before_cfg = self.cli.inspect_config("running")
            before_rev = before_cfg.revision
            alt_win = 2222 if before_cfg.window_ms != 2222 else 2444
            try:
                # 1. tx stage <gen> "SET ...|SET ..."
                gen = self.cli.inspect_running().get("candidate_generation", "0")
                self.cli.run_ok("tx", "stage", gen, f"SET window-ms {alt_win}|SET settle-ms 250")
                diff1 = self.cli.run_json("inspect", "diff")
                require(bool(diff1.get("dirty")), f"tx stage did not mark candidate dirty: {diff1}")
                self.cli.run_ok("tx", "discard")

                # 2. tx batch - via stdin
                self.cli.run_ok("tx", "batch", "-", stdin_text=f"ddos window-ms {alt_win}\nddos settle-ms 220\n")
                diff2 = self.cli.run_json("inspect", "diff")
                require(bool(diff2.get("dirty")), f"tx batch did not mark candidate dirty: {diff2}")

                # 3. tx commit -> explicit manual tx rollback
                self.cli.commit_and_wait_trial("--timeout", "30")
                mid_cfg = self.cli.inspect_config("running")
                require(mid_cfg.window_ms == alt_win, f"Expected trial window_ms={alt_win}, got {mid_cfg.window_ms}")

                self.cli.run_ok("tx", "rollback")
                self.cli.wait_settled()
                after_cfg = self.cli.inspect_config("running")
                require(after_cfg.window_ms == before_cfg.window_ms, f"tx rollback did not restore window_ms: {after_cfg.window_ms}")
                require(after_cfg.revision == before_rev, f"tx rollback did not restore rev {before_rev}: {after_cfg.revision}")

                # 4. tx cancel when no async commit is pending -> clean non-zero rejection
                r_can = self.cli.run("tx", "cancel")
                require(r_can.rc != 0, f"Expected tx cancel with no pending async commit to fail, got rc=0: {r_can.stdout}")
                return f"tx stage, tx batch, manual tx rollback (rev={after_cfg.revision}), and tx cancel verified"
            finally:
                self.cli.run("tx", "rollback")
                self.cli.run("tx", "discard")

        def test_tx_lock_discard_dirty():
            before_cfg = self.cli.inspect_config("running")
            alt_win = 2333 if before_cfg.window_ms != 2333 else 2555
            try:
                self.cli.run_ok("tx", "lock", "--ttl", "60")
                self.cli.run_ok("ddos", "window-ms", str(alt_win))
                diff_dirty = self.cli.run_json("inspect", "diff")
                require(bool(diff_dirty.get("dirty")), "Expected dirty candidate while locked")

                self.cli.run_ok("tx", "unlock", "--discard-dirty")
                st = self.cli.inspect_running()
                require(st.get("candidate_locked") == "0", f"Expected candidate_locked=0 after unlock --discard-dirty: {st}")
                diff_clean = self.cli.run_json("inspect", "diff")
                require(not bool(diff_clean.get("dirty")), f"Expected clean candidate after unlock --discard-dirty: {diff_clean}")
                return "tx lock + dirty stage + tx unlock --discard-dirty verified"
            finally:
                self.cli.run("tx", "unlock", "--discard-dirty")

        def test_tx_restore_and_delete_revision():
            before_cfg = self.cli.inspect_config("running")
            alt_win = 2666 if before_cfg.window_ms != 2666 else 2777
            try:
                # Commit a disposable revision, then restore initial window_ms, then delete the disposable revision
                self.cli.run_ok("ddos", "window-ms", str(alt_win))
                self.cli.commit_and_wait_trial("--timeout", "30", "--persist-id", "grey-rev-tmp")
                self.cli.run_ok("tx", "confirm", "--persist-id", "grey-rev-tmp")
                self.cli.wait_settled()
                tmp_rev = self.cli.inspect_config("running").revision

                self.cli.run_ok("ddos", "window-ms", str(before_cfg.window_ms))
                self.cli.commit_and_wait_trial("--timeout", "30", "--persist-id", "grey-rev-restore")
                self.cli.run_ok("tx", "confirm", "--persist-id", "grey-rev-restore")
                self.cli.wait_settled()

                # Test tx restore <tmp_rev> into candidate, then discard
                r_rest = self.cli.run("tx", "restore", str(tmp_rev))
                require(
                    r_rest.rc == 0 or "not found" in r_rest.combined.lower(),
                    f"tx restore {tmp_rev} unexpected: rc={r_rest.rc} {r_rest.combined[:200]}",
                )
                self.cli.run_ok("tx", "discard")

                # Test tx delete-revision <tmp_rev> <gen>
                gen = self.cli.inspect_running().get("candidate_generation", "0")
                r_del = self.cli.run("tx", "delete-revision", str(tmp_rev), gen)
                require(
                    r_del.rc == 0 or any(t in r_del.combined.lower() for t in ("not found", "cannot delete", "protected", "root")),
                    f"tx delete-revision {tmp_rev} {gen} unexpected: rc={r_del.rc} {r_del.combined[:200]}",
                )
                return f"tx restore & tx delete-revision verified on disposable rev={tmp_rev} (del_rc={r_del.rc})"
            finally:
                self.cli.run("tx", "discard")

        def test_net_detach_and_reattach_lifecycle():
            st_raw = self.cli.run_ok("inspect", "status").stdout
            st = parse_kv(st_raw)
            # Negative check first: invalid interface must fail semantically (not syntax error)
            r_bad = self.cli.run("net", "attach", "nonexist0", "nonexist1", "--xdp-mode", "native")
            require(r_bad.rc != 0 and r_bad.rc != 2, f"Expected semantic daemon error for nonexistent NICs, got rc={r_bad.rc}: {r_bad.combined[:200]}")

            if st.get("attached") != "yes":
                # Detached daemon: verify net detach returns clean non-zero ("not attached")
                r_det = self.cli.run("net", "detach")
                require(r_det.rc != 0, f"Expected net detach when already detached to fail, got rc=0: {r_det.stdout}")
                return "net attach (invalid NIC rejected) & net detach (already detached) verified"

            out_if = st.get("out", "")
            in_if = st.get("in", "")
            xdp_policy = st.get("xdp_policy", "auto")
            if xdp_policy not in ("auto", "native", "generic"):
                xdp_policy = "auto"
            require(bool(out_if), f"Attached status missing out interface: {st}")

            detached = False
            try:
                self.cli.run_ok("net", "detach")
                detached = True
                st_mid = parse_kv(self.cli.run_ok("inspect", "status").stdout)
                require(st_mid.get("attached") == "no", f"Expected attached=no after net detach, got: {st_mid}")

                attach_args = ["net", "attach", out_if]
                if in_if and in_if != "none":
                    attach_args.append(in_if)
                attach_args += ["--xdp-mode", xdp_policy]
                self.cli.run_ok(*attach_args)
                detached = False

                st_after = parse_kv(self.cli.run_ok("inspect", "status").stdout)
                require(st_after.get("attached") == "yes", f"Expected attached=yes after re-attach, got: {st_after}")
                require(st_after.get("out") == out_if, f"out interface mismatch after re-attach: {st_after}")
                return f"net detach & net attach ({out_if}/{in_if or 'none'}, mode={xdp_policy}) verified cleanly"
            finally:
                if detached and out_if:
                    re_args = ["net", "attach", out_if]
                    if in_if and in_if != "none":
                        re_args.append(in_if)
                    re_args += ["--xdp-mode", xdp_policy]
                    self.cli.run(*re_args)

        self._record("tx_net_full", "tx_stage_batch_manual_rollback_cancel", test_tx_stage_batch_manual_rollback_and_cancel)
        self._record("tx_net_full", "tx_lock_and_unlock_discard_dirty", test_tx_lock_discard_dirty)
        self._record("tx_net_full", "tx_restore_and_delete_revision", test_tx_restore_and_delete_revision)
        self._record("tx_net_full", "net_detach_and_reattach_lifecycle", test_net_detach_and_reattach_lifecycle)

    # ------------------------------------------------------------------
    # Suite 10: Extended Negative / Fail-Closed & 100% Registry Coverage Audit
    # ------------------------------------------------------------------
    def run_suite_extended_negative_and_coverage(self) -> None:
        def test_fail_closed_cli_and_conflict_scenarios():
            exit2_cases = [
                ("acl_parse_err_action", ("acl", "parse-err-action", "ingress", "pre", "global", "drop")),
                ("acl_log_rate", ("acl", "rule", "add", "seq=10", "act=drop", "log=ringbuf", "log-rate=50")),
                ("acl_log_sample", ("acl", "rule", "add", "seq=10", "act=drop", "log=ringbuf", "log-sample=10")),
                ("block_add_permanent", ("block", "add", "198.51.100.77", "udp", "--permanent")),
                ("block_multi_permanent", ("block", "multi-add", "any", "tcp", "192.168.20.3", "80", "--permanent")),
                ("diff_reversed", ("inspect", "diff", "--source", "candidate", "--target", "running")),
            ]
            for label, cmd in exit2_cases:
                res = self.cli.run(*cmd)
                require(res.rc == 2, f"Fail-closed case {label!r} returned rc={res.rc} (expected 2): {res.combined[:200]}")

            # Stale generation conflict on tx commit IF 1 -> non-zero (rc=3 tx conflict or rc=1)
            r_stale = self.cli.run("tx", "commit", "IF", "1")
            require(r_stale.rc in (1, 3), f"Expected stale generation conflict rc in (1,3), got rc={r_stale.rc}: {r_stale.combined[:200]}")

            # Non-existent revision restore -> non-zero
            r_norev = self.cli.run("tx", "restore", "999999")
            require(r_norev.rc != 0, f"Expected tx restore 999999 to fail, got rc=0: {r_norev.stdout}")

            # Non-existent JSON import file -> non-zero
            r_nojson = self.cli.run("acl", "import-json", "/tmp/lapis_definitely_nonexistent_acl_policy.json")
            require(r_nojson.rc != 0, f"Expected acl import-json nonexistent path to fail, got rc=0: {r_nojson.stdout}")

            return f"all {len(exit2_cases)} fail-closed CLI guards (rc=2) + stale-gen/norev/nofile rejections verified"

        def test_100_percent_cli_registry_coverage():
            r_hj = self.cli.run_ok("--help-json", with_socket=False)
            doc = parse_json_output(r_hj.stdout)
            reg_cmds = {(c["group"], c["verb"]) for c in (doc.get("commands") or []) if "group" in c and "verb" in c}
            require(len(reg_cmds) > 0, "No commands parsed from --help-json")
            missing = sorted(reg_cmds - self.cli.invoked_commands)
            require(
                not missing,
                f"Incomplete CLI registry coverage: {len(reg_cmds) - len(missing)}/{len(reg_cmds)} invoked; missing={missing}",
            )
            return f"100% CLI registry coverage verified ({len(reg_cmds)}/{len(reg_cmds)} commands exercised)"

        self._record("negative_and_coverage", "fail_closed_cli_and_conflict_scenarios", test_fail_closed_cli_and_conflict_scenarios)
        self._record("negative_and_coverage", "cli_registry_100_percent_coverage", test_100_percent_cli_registry_coverage)


    # ------------------------------------------------------------------
    # Suite 11: Cross-Command Dependencies, State Guards & Misconfiguration
    # ------------------------------------------------------------------
    def run_suite_dependency_and_misconfig(self) -> None:
        assert self.initial_config is not None
        init = self.initial_config

        def test_acl_referential_integrity_e_ref_in_use_and_cascade():
            try:
                self.cli.run_ok("acl", "set", "pfx4", "add", "62", "198.51.100.0/24")
                self.cli.run_ok(
                    "acl", "schedule", "set", "62",
                    "days=0x7f", "start=00:00", "end=24:00", "tz=UTC", "name=dep62",
                )
                self.cli.run_ok(
                    "acl", "fqdn", "add", "198.51.100.62",
                    "pfx-set=62", "family=v4", "ttl=60", "--allow-private",
                )
                self.cli.run_ok(
                    "acl", "rule", "add", "acl=1", "seq=60062",
                    "dir=ingress", "stage=pre", "if=global", "act=drop",
                    "proto=tcp", "dport=54362",
                    "src-pfx-set=62", f"sched={1 << 62}",
                )

                # Deleting referenced prefix-set or schedule without --cascade must fail with E_REF_IN_USE
                r_pfx = self.cli.run("acl", "set", "pfx4", "clear", "62")
                require(
                    r_pfx.rc != 0 and "e_ref_in_use" in r_pfx.combined.lower(),
                    f"Expected E_REF_IN_USE deleting referenced pfx4 set 62, got rc={r_pfx.rc}: {r_pfx.combined[:250]}",
                )
                r_sched = self.cli.run("acl", "schedule", "del", "62")
                require(
                    r_sched.rc != 0 and "e_ref_in_use" in r_sched.combined.lower(),
                    f"Expected E_REF_IN_USE deleting referenced schedule 62, got rc={r_sched.rc}: {r_sched.combined[:250]}",
                )

                # Deleting with --cascade must succeed and clear dependents
                self.cli.run_ok("acl", "schedule", "del", "62", "--cascade")
                self.cli.run_ok("acl", "set", "pfx4", "clear", "62", "--cascade")
                pol_after = self.cli.run_ok("inspect", "acl", "policy", "candidate").stdout
                require("60062" not in pol_after, f"Rule 60062 still present after --cascade: {pol_after[:250]}")
                return "E_REF_IN_USE enforced without --cascade; --cascade cleaned rule & FQDN dependents"
            finally:
                self.cli.run("tx", "discard")

        def test_misconfiguration_cfg_validate_rejections():
            cases: list[tuple[str, tuple[str, ...], str]] = [
                (
                    "non_monotonic_l3_scale",
                    ("ddos", "l3-scale", "attack", "1000"),
                    "monotonically",
                ),
                (
                    "allowlist_host_bits",
                    ("ddos", "allow", str(self.TEST_ALLOW_SLOT), "198.51.100.1", "255.255.255.0"),
                    "host bits outside subnet mask",
                ),
            ]
            # Check l3-scale violation: set normal=500, attack=900
            try:
                self.cli.run_ok("ddos", "l3-scale", "normal", "500")
                self.cli.run_ok("ddos", "l3-scale", "attack", "900")
                r_val = self.cli.run("tx", "validate")
                require(
                    r_val.rc != 0 and "monotonically" in r_val.combined.lower(),
                    f"Expected non-monotonic l3-scale validation error, got rc={r_val.rc}: {r_val.combined[:250]}",
                )
            finally:
                self.cli.run("tx", "discard")

            # Check allowlist host bits outside subnet mask
            try:
                self.cli.run_ok(*cases[1][1])
                r_val = self.cli.run("tx", "validate")
                require(
                    r_val.rc != 0 and cases[1][2] in r_val.combined.lower(),
                    f"Expected allowlist host-bits validation error, got rc={r_val.rc}: {r_val.combined[:250]}",
                )
            finally:
                self.cli.run("tx", "discard")

            # Check allowlist conflict with protected IP & non-protected tcp-cps in inline topology
            if init.protected_ip not in ("0.0.0.0", ""):
                try:
                    self.cli.run_ok("ddos", "allow", str(self.TEST_ALLOW_SLOT), init.protected_ip, "255.255.255.255")
                    r_val = self.cli.run("tx", "validate")
                    require(
                        r_val.rc != 0 and "conflicts with protected/gateway ip" in r_val.combined.lower(),
                        f"Expected allowlist protected-IP conflict error, got rc={r_val.rc}: {r_val.combined[:250]}",
                    )
                finally:
                    self.cli.run("tx", "discard")

                try:
                    self.cli.run_ok("ddos", "tcp-cps", "198.51.100.99", "18089", "100", "200")
                    r_val = self.cli.run("tx", "validate")
                    require(
                        r_val.rc != 0 and "protected ipv4 destination" in r_val.combined.lower(),
                        f"Expected tcp-cps non-protected IP rejection, got rc={r_val.rc}: {r_val.combined[:250]}",
                    )
                finally:
                    self.cli.run("tx", "discard")

            return "misconfigurations (l3-scale, allowlist host-bits/protected-conflict, tcp-cps dst) rejected by tx validate"

        def test_tx_conflict_pending_confirm_and_active_rev_delete():
            before_cfg = self.cli.inspect_config("running")
            alt_win = 2888 if before_cfg.window_ms != 2888 else 2999
            try:
                self.cli.run_ok("ddos", "window-ms", str(alt_win))
                self.cli.commit_and_wait_trial("--timeout", "30", "--persist-id", "grey-dep-trial")

                # Overlapping commit while pending_confirm=1 must be rejected
                r_dup = self.cli.run("tx", "commit", "--timeout", "30")
                require(
                    r_dup.rc != 0 and any(t in r_dup.combined.lower() for t in ("confirm or rollback", "pending")),
                    f"Expected overlapping commit rejection during pending_confirm=1, got rc={r_dup.rc}: {r_dup.combined[:250]}",
                )

                # Confirm with mismatched persist-id must be rejected
                r_pid = self.cli.run("tx", "confirm", "--persist-id", "wrong-persist-id")
                require(r_pid.rc != 0, f"Expected mismatched --persist-id to fail, got rc=0: {r_pid.stdout}")

                self.cli.run_ok("tx", "rollback")
                self.cli.wait_settled()

                # Deleting active running_revision must be rejected
                cur_rev = self.cli.inspect_config("running").revision
                gen = self.cli.inspect_running().get("candidate_generation", "0")
                r_act = self.cli.run("tx", "delete-revision", str(cur_rev), gen)
                require(r_act.rc != 0, f"Expected deleting active running_revision={cur_rev} to fail, got rc=0: {r_act.stdout}")
                return f"overlapping commit, wrong persist-id, and active rev={cur_rev} delete all rejected"
            finally:
                self.cli.run("tx", "rollback")
                self.cli.run("tx", "discard")

        def test_detached_state_dependency_guard():
            st = parse_kv(self.cli.run_ok("inspect", "status").stdout)
            if st.get("attached") != "yes":
                r_tr = self.cli.run("inspect", "traffic")
                require(r_tr.rc != 0 and "detached" in r_tr.combined.lower(), f"Expected detached error on inspect traffic: {r_tr.combined[:200]}")
                return "detached state guard verified on inspect traffic"

            out_if = st.get("out", "")
            in_if = st.get("in", "")
            xdp_policy = st.get("xdp_policy", "auto")
            if xdp_policy not in ("auto", "native", "generic"):
                xdp_policy = "auto"

            detached = False
            try:
                self.cli.run_ok("net", "detach")
                detached = True
                r_tr = self.cli.run("inspect", "traffic")
                require(
                    r_tr.rc != 0 and "detached" in r_tr.combined.lower(),
                    f"Expected inspect traffic to fail while XDP detached, got rc={r_tr.rc}: {r_tr.combined[:200]}",
                )
                # Operational blocklist operates on pinned BPF map even while detached
                self.cli.run_ok("block", "add", "198.51.100.77", "udp", "--ttl", "30")
                self.cli.run_ok("block", "del", "198.51.100.77", "udp")

                re_args = ["net", "attach", out_if]
                if in_if and in_if != "none":
                    re_args.append(in_if)
                re_args += ["--xdp-mode", xdp_policy]
                self.cli.run_ok(*re_args)
                detached = False
                self.cli.run_ok("inspect", "traffic")
                return "detached state rejected inspect traffic (while pinned block map stayed usable); re-attach restored traffic"
            finally:
                if detached and out_if:
                    re_args = ["net", "attach", out_if]
                    if in_if and in_if != "none":
                        re_args.append(in_if)
                    re_args += ["--xdp-mode", xdp_policy]
                    self.cli.run(*re_args)

        self._record("dependency_and_misconfig", "acl_referential_integrity_e_ref_in_use_and_cascade", test_acl_referential_integrity_e_ref_in_use_and_cascade)
        self._record("dependency_and_misconfig", "misconfiguration_cfg_validate_rejections", test_misconfiguration_cfg_validate_rejections)
        self._record("dependency_and_misconfig", "tx_conflict_pending_confirm_and_active_rev_delete", test_tx_conflict_pending_confirm_and_active_rev_delete)
        self._record("dependency_and_misconfig", "detached_state_dependency_guard", test_detached_state_dependency_guard)

    def run_all(self) -> int:
        self.capture_initial_state()
        try:
            self.run_suite_ddos()
            self.run_suite_acl()
            self.run_suite_bulk_memfd()
            self.run_suite_service_block_live_acl()
            self.run_suite_tx_and_negative()
            self.run_suite_inspect_and_local_full()
            self.run_suite_full_staged_cli_matrix()
            self.run_suite_tx_and_net_full()
            self.run_suite_dependency_and_misconfig()
            self.run_suite_extended_negative_and_coverage()
            self.run_suite_cross_layer_webui()
        finally:
            self.cleanup_and_restore()

        failed = sum(1 for r in self.results if r.status == "FAIL")
        return 0 if failed == 0 else 1


class _SkipCase(Exception):
    pass


# ---------------------------------------------------------------------------
# Self-contained --mock-self-test environment (no live daemon needed)
# ---------------------------------------------------------------------------

class _MockDaemonState:
    """In-process stateful mock daemon shared by the mock CLI shim and mock WebUI."""

    def __init__(self):
        self.lock = threading.RLock()
        self.instance_id = "mock-node2"
        self.revision = 10
        self.running_gen = 100
        self.candidate_gen = 100
        self.candidate_locked = False
        self.pending_confirm = False
        self.confirm_deadline = 0.0
        self.persist_id = "none"
        self.prev_running_cfg = None
        self.prev_running_acl = None
        self.prev_revision = 10

        self.running_cfg = {
            "window_ms": 1000,
            "flags": 9,  # F_ENFORCE (1) | F_CHALLENGE (8)
            "ttl_ver": 60,
            "tcp_floor": 100,
            "tcp_reserve": 50,
            "allow": {0: ("10.0.0.0", "255.0.0.0"), 1: ("0.0.0.0", "0.0.0.0"), 2: ("0.0.0.0", "0.0.0.0"), 3: ("0.0.0.0", "0.0.0.0")},
            "refl": {i: (53 if i == 0 else 0) for i in range(8)},
            "tcp_cps": [],  # list of [ip, port, rate, burst]
            "mgmt_src": "10.99.0.5",
            "mgmt_dst": "192.168.20.3",
            "mgmt_port": 22,
            "mgmt_gcra": "10000000,20000000",
            "protected": "192.168.20.3",
            "l3_scale": {"normal": 1000, "suspect": 750, "attack": 500},
        }
        self.candidate_cfg = copy.deepcopy(self.running_cfg)

        self.running_acl = {"sets": {}, "schedules": {}, "fqdns": {}, "rules": []}
        self.candidate_acl = copy.deepcopy(self.running_acl)

        self.running_services: list[dict] = []
        self.candidate_services: list[dict] = []

        self.blocks: set[str] = set()
        self.ep_sessions: dict[str, dict] = {}
        self.sched_mask = "0x0"
        self.attached = True
        self.out_if = "ens18"
        self.in_if = "ens20"
        self.xdp_policy = "auto"
        self.archived_revs: set[int] = {10}

    def _check_deadman(self) -> None:
        if self.pending_confirm and time.monotonic() >= self.confirm_deadline:
            self.running_cfg = copy.deepcopy(self.prev_running_cfg)
            self.running_acl = copy.deepcopy(self.prev_running_acl)
            self.candidate_cfg = copy.deepcopy(self.running_cfg)
            self.candidate_acl = copy.deepcopy(self.running_acl)
            self.revision = self.prev_revision
            self.pending_confirm = False
            self.confirm_deadline = 0.0
            self.persist_id = "none"

    def is_dirty(self) -> bool:
        return (
            self.candidate_cfg != self.running_cfg
            or self.candidate_acl != self.running_acl
            or self.candidate_services != self.running_services
        )

    def format_config_text(self, target: str, redact: bool = False) -> str:
        with self.lock:
            self._check_deadman()
            cfg = self.running_cfg if target == "running" else self.candidate_cfg
            msrc = "[REDACTED]" if redact else cfg["mgmt_src"]
            mdst = "[REDACTED]" if redact else cfg["mgmt_dst"]
            mport = "[REDACTED]" if redact else str(cfg["mgmt_port"])
            mgcra = "[REDACTED]" if redact else cfg["mgmt_gcra"]
            lines = [
                f"OK revision={self.revision} generation={self.candidate_gen} parent_revision={max(1, self.revision - 1)} "
                f"tree_id=1 abi=15 mode=enforce window_ms={cfg['window_ms']} settle_ms=200 flags={cfg['flags']} "
                f"ttl_ver={cfg['ttl_ver']} block0=30 blockmax=600 probation=60 flow_idle=60 escalate=3 hh_mult=4 "
                f"overload_pps=0 sketch_factor=1 mgmt_src={msrc} mgmt_dst={mdst} mgmt_port={mport} mgmt_gcra={mgcra}",
                f"class=2 floor={cfg['tcp_floor']} hh_min=100 l3=0 l4=0 reserve={cfg['tcp_reserve']}",
                f"protected={cfg['protected']}",
            ]
            for idx in range(4):
                net, mask = cfg["allow"][idx]
                lines.append(f"allow_{idx}={net},{mask}")
            for idx in range(8):
                lines.append(f"refl_{idx}={cfg['refl'][idx]}")
            for ip, port, rate, burst in cfg["tcp_cps"]:
                lines.append(f"tcp_cps={ip},{port},{rate},{burst}")
            return "\n".join(lines) + "\n"

    def config_dict(self, target: str, redact: bool = False) -> dict:
        with self.lock:
            self._check_deadman()
            cfg = self.running_cfg if target == "running" else self.candidate_cfg
            d = {
                "ok": True,
                "revision": str(self.revision),
                "generation": str(self.candidate_gen),
                "window_ms": cfg["window_ms"],
                "flags": cfg["flags"],
                "ttl_ver": cfg["ttl_ver"],
                "mgmt_src": "[REDACTED]" if redact else cfg["mgmt_src"],
                "mgmt_dst": "[REDACTED]" if redact else cfg["mgmt_dst"],
                "mgmt_port": "[REDACTED]" if redact else str(cfg["mgmt_port"]),
                "mgmt_gcra": "[REDACTED]" if redact else cfg["mgmt_gcra"],
            }
            if redact:
                d["redacted"] = True
            return d

    def diff_dict(self) -> dict:
        with self.lock:
            self._check_deadman()
            cfg_changes = []
            for k in ("window_ms", "flags", "ttl_ver", "tcp_floor", "tcp_reserve", "allow", "refl", "tcp_cps"):
                if self.candidate_cfg[k] != self.running_cfg[k]:
                    cfg_changes.append({"field": k, "running": self.running_cfg[k], "candidate": self.candidate_cfg[k]})
            run_by_seq = {r.get("seq"): r for r in self.running_acl["rules"]}
            cand_by_seq = {r.get("seq"): r for r in self.candidate_acl["rules"]}
            rule_diffs = []
            for seq, cr in cand_by_seq.items():
                rr = run_by_seq.get(seq)
                if rr is None or rr != cr:
                    rule_diffs.append({"op": "mod" if rr else "add", "acl_id": int(cr.get("acl", "1")), "seq": int(seq) if str(seq).isdigit() else 0})
            for seq, rr in run_by_seq.items():
                if seq not in cand_by_seq:
                    rule_diffs.append({"op": "del", "acl_id": int(rr.get("acl", "1")), "seq": int(seq) if str(seq).isdigit() else 0})
            return {
                "running_gen": str(self.running_gen),
                "candidate_gen": str(self.candidate_gen),
                "running_revision": str(self.revision),
                "dirty": self.is_dirty(),
                "config_changes": cfg_changes,
                "service_changes": [] if self.candidate_services == self.running_services else [{"changed": True}],
                "acl_changes": {
                    "def_changed": False,
                    "sets_changed": self.candidate_acl["sets"] != self.running_acl["sets"],
                    "fqdns_changed": self.candidate_acl["fqdns"] != self.running_acl["fqdns"],
                    "schedules_changed": self.candidate_acl["schedules"] != self.running_acl["schedules"],
                    "attaches_changed": False,
                    "endpoints_changed": False,
                    "running_rules": len(self.running_acl["rules"]),
                    "candidate_rules": len(self.candidate_acl["rules"]),
                    "rule_diffs": rule_diffs,
                },
            }

    def handle_cli(self, raw_args: list[str]) -> tuple[int, str, str]:
        with self.lock:
            self._check_deadman()
            # Reject control-character smuggling anywhere in args -> exit 2
            for a in raw_args:
                if "\n" in a or "\r" in a:
                    return 2, "", "ERR control character rejected (anti-smuggling)\n"

            want_json = False
            want_canonical = False
            want_redact = False
            args: list[str] = []
            i = 0
            while i < len(raw_args):
                tok = raw_args[i]
                if tok == "--socket" and i + 1 < len(raw_args):
                    i += 2
                    continue
                if tok == "--json":
                    want_json = True
                    i += 1
                    continue
                if tok == "--canonical":
                    want_canonical = True
                    want_json = True
                    i += 1
                    continue
                if tok == "--redact":
                    want_redact = True
                    i += 1
                    continue
                args.append(tok)
                i += 1

            if "--help-json" in raw_args:
                reg_list = [
                    {"group": g, "verb": v}
                    for g, v in (
                        ("inspect", "status"), ("inspect", "kernel"), ("inspect", "config"), ("inspect", "diff"),
                        ("inspect", "services"), ("inspect", "interfaces"), ("inspect", "traffic"), ("inspect", "ddos"),
                        ("inspect", "blocks"), ("inspect", "revisions"), ("inspect", "acl"), ("inspect", "confirm-probe"),
                        ("inspect", "running"), ("inspect", "identity"), ("inspect", "tcp-observer"), ("inspect", "storage"),
                        ("ddos", "mode"), ("ddos", "detection-mode"), ("ddos", "macro-engine"), ("ddos", "rebaseline"),
                        ("ddos", "window-ms"), ("ddos", "flag"), ("ddos", "gcra"), ("ddos", "floor"), ("ddos", "reserve"),
                        ("ddos", "ttl"), ("ddos", "flow-idle"), ("ddos", "settle-ms"), ("ddos", "hh"), ("ddos", "escalate"),
                        ("ddos", "l3-scale"), ("ddos", "overload"), ("ddos", "management"), ("ddos", "tcp-cps"),
                        ("ddos", "ip"), ("ddos", "allow"), ("ddos", "refl-port"),
                        ("acl", "rule"), ("acl", "default-action"), ("acl", "frag-miss-action"), ("acl", "static-block"),
                        ("acl", "attach"), ("acl", "set"), ("acl", "aux"), ("acl", "fqdn"), ("acl", "ep4"), ("acl", "ep6"),
                        ("acl", "ep-session"), ("acl", "schedule"), ("acl", "sched-mask"), ("acl", "import-json"), ("acl", "clear"),
                        ("net", "attach"), ("net", "detach"), ("net", "service"),
                        ("block", "add"), ("block", "del"), ("block", "multi-add"), ("block", "multi-del"),
                        ("block", "v4-add"), ("block", "v4-del"), ("block", "v6-add"), ("block", "v6-del"),
                        ("tx", "lock"), ("tx", "unlock"), ("tx", "stage"), ("tx", "validate"), ("tx", "commit"),
                        ("tx", "confirm"), ("tx", "rollback"), ("tx", "discard"), ("tx", "restore"),
                        ("tx", "cancel"), ("tx", "delete-revision"), ("tx", "batch"),
                        ("help", "help"), ("shell", "shell"),
                    )
                ]
                return 0, json.dumps({"schema_version": "lapis.v5.1", "commands": reg_list}) + "\n", ""
            if args and args[0] == "help":
                return 0, "LAPIS CLI help (mock)\n", ""
            if args and args[0] == "shell":
                return 0, f"OK running=yes attached={'yes' if self.attached else 'no'} out={self.out_if} in={self.in_if}\n", ""
            if len(args) < 2:
                return 2, "", "ERR missing command\n"
            grp, verb, rest = args[0], args[1], args[2:]

            if grp == "inspect":
                if verb == "running":
                    rem = max(0.0, self.confirm_deadline - time.monotonic()) if self.pending_confirm else 0.0
                    out = (
                        f"OK running_revision={self.revision} running_parent_revision={max(1, self.revision - 1)} "
                        f"running_tree_id=1 candidate_base_revision={self.revision} mode=enforce "
                        f"window_ms={self.running_cfg['window_ms']} flags={self.running_cfg['flags']} "
                        f"pending_confirm={1 if self.pending_confirm else 0} confirm_remaining_s={rem:.1f} "
                        f"running_gen={self.running_gen} candidate_generation={self.candidate_gen} "
                        f"persistence=idle commit_preparing=0 persist_id={self.persist_id} "
                        f"candidate_locked={1 if self.candidate_locked else 0}\n"
                    )
                    return 0, out, ""
                if verb == "config":
                    target = rest[0] if rest else "candidate"
                    if want_json:
                        return 0, json.dumps(self.config_dict(target, redact=want_redact)) + "\n", ""
                    return 0, self.format_config_text(target, redact=want_redact), ""
                if verb == "status":
                    return 0, f"OK running=yes attached={'yes' if self.attached else 'no'} out={self.out_if} in={self.in_if} xdp_policy={self.xdp_policy} pending_confirm={1 if self.pending_confirm else 0} health=ready abi=15\n", ""
                if verb == "interfaces":
                    return 0, f"OK {self.out_if} {self.in_if}\n", ""
                if verb == "traffic":
                    if not self.attached:
                        return 1, "", "ERR XDP is detached\n"
                    return 0, "OK attachment=1.0 sample_ns=100 rx=10 pass=10 drop=0\n", ""
                if verb == "ddos":
                    return 0, "OK v5_mode=two-tier macro_engine=r-plus ml_ready=1\n", ""
                if verb == "revisions":
                    if rest and rest[0] == "show":
                        return 0, f"OK revision={rest[1] if len(rest) > 1 else self.revision}\n", ""
                    return 0, "OK revisions=" + ",".join(str(r) for r in sorted(self.archived_revs)) + "\n", ""
                if verb == "confirm-probe":
                    return 0, "OK no pending TCP confirmation probe\n", ""
                if verb == "identity":
                    return 0, f"OK instance_id={self.instance_id} boot_id=mock-boot\n", ""
                if verb == "tcp-observer":
                    return 0, "OK enabled=1\n", ""
                if verb == "storage":
                    return 0, json.dumps({"ok": True, "persistence": "idle"}) + "\n", ""
                if verb == "diff":
                    if "--source" in rest and rest.index("--source") + 1 < len(rest) and rest[rest.index("--source") + 1] == "candidate":
                        return 2, "", "ERR inspect diff only supports --source running --target candidate\n"
                    return 0, json.dumps(self.diff_dict()) + "\n", ""
                if verb == "kernel":
                    payload = {
                        "bpf_link_id": 42,
                        "bpf_map_memory_bytes": 65536,
                        "counter_epoch": 1,
                        "counter_reset_mono_ns": 1000,
                        "hook_capabilities": ["xdp", "tc"],
                        "map_full_errors": 0,
                        "prog_tag": "0123456789abcdef",
                        "ringbuf_drops": 0,
                        "xdp_mode": "generic",
                    }
                    if want_canonical:
                        canon = json.dumps(payload, separators=(",", ":"), sort_keys=True)
                        sha = hashlib.sha256(canon.encode("utf-8")).hexdigest()
                        env = {"config_sha256": sha, "payload": payload, "schema_version": "lapis.v5.1"}
                        return 0, json.dumps(env, separators=(",", ":"), sort_keys=True) + "\n", ""
                    return 0, json.dumps(payload) + "\n", ""
                if verb == "acl":
                    if rest and rest[0] == "policy":
                        target = rest[1] if len(rest) > 1 else "running"
                        pol = self.running_acl if target == "running" else self.candidate_acl
                        return 0, "OK " + json.dumps(pol, sort_keys=True) + "\n", ""
                    if rest and rest[0] == "analyze":
                        return 0, "OK shadowed=0 redundant=0 rules=" + str(len(self.candidate_acl["rules"])) + "\n", ""
                    if rest and rest[0] == "stats":
                        return 0, "OK slot=0 rules=0 total=0\n", ""
                    if rest and rest[0] == "logs":
                        return 0, "OK []\n", ""
                if verb == "services":
                    target = rest[0] if rest else "running"
                    svcs = self.running_services if target == "running" else self.candidate_services
                    parts = [f"ip={s['ip']} port={s['port']} proto={s['proto']} role={s['role']}" for s in svcs]
                    return 0, ("OK " + " ".join(parts) if parts else "OK none") + "\n", ""
                if verb == "blocks":
                    return 0, ("OK\n" + "\n".join(sorted(self.blocks)) + "\n") if self.blocks else "OK none\n", ""
                return 2, "", f"ERR unknown inspect verb {verb}\n"

            if grp == "ddos":
                if verb == "window-ms" and len(rest) == 1:
                    if not rest[0].isdigit() or not (100 <= int(rest[0]) <= 60000):
                        return 2, "", "ERR invalid window-ms\n"
                    self.candidate_cfg["window_ms"] = int(rest[0])
                elif verb == "floor" and len(rest) == 2 and rest[0] == "tcp":
                    self.candidate_cfg["tcp_floor"] = int(rest[1])
                elif verb == "reserve" and len(rest) == 2 and rest[0] == "tcp":
                    self.candidate_cfg["tcp_reserve"] = int(rest[1])
                elif verb == "ttl" and len(rest) == 2 and rest[0] == "verified":
                    self.candidate_cfg["ttl_ver"] = int(rest[1])
                elif verb == "flag" and len(rest) == 2 and rest[0] == "challenge":
                    if rest[1] == "1":
                        self.candidate_cfg["flags"] |= (1 << 3)
                    else:
                        self.candidate_cfg["flags"] &= ~(1 << 3)
                elif verb == "tcp-cps":
                    if len(rest) == 3 and rest[2] == "off":
                        ip, port = rest[0], int(rest[1])
                        self.candidate_cfg["tcp_cps"] = [
                            r for r in self.candidate_cfg["tcp_cps"] if not (r[0] == ip and r[1] == port)
                        ]
                    elif len(rest) == 4:
                        try:
                            ipaddress.IPv4Address(rest[0])
                            port = int(rest[1])
                            rate = int(rest[2])
                            burst = int(rest[3])
                            if not (1 <= port <= 65535):
                                return 2, "", "ERR invalid port\n"
                        except ValueError:
                            return 2, "", "ERR invalid tcp-cps arguments\n"
                        self.candidate_cfg["tcp_cps"] = [
                            r for r in self.candidate_cfg["tcp_cps"] if not (r[0] == rest[0] and r[1] == port)
                        ]
                        self.candidate_cfg["tcp_cps"].append([rest[0], port, rate, burst])
                    else:
                        return 2, "", "ERR invalid tcp-cps syntax\n"
                elif verb == "allow" and len(rest) == 3:
                    idx = int(rest[0])
                    self.candidate_cfg["allow"][idx] = (rest[1], rest[2])
                elif verb == "refl-port" and len(rest) == 2:
                    idx = int(rest[0])
                    port = int(rest[1])
                    if not (0 <= idx <= 15 and 0 <= port <= 65535):
                        return 2, "", "ERR invalid refl-port\n"
                    self.candidate_cfg["refl"][idx] = port
                elif verb == "management":
                    if rest == ["off"]:
                        self.candidate_cfg["mgmt_port"] = 0
                    elif len(rest) == 5:
                        self.candidate_cfg["mgmt_src"] = rest[0]
                        self.candidate_cfg["mgmt_dst"] = rest[1]
                        self.candidate_cfg["mgmt_port"] = int(rest[2])
                    else:
                        return 2, "", "ERR invalid management syntax\n"
                elif verb == "l3-scale" and len(rest) == 2:
                    self.candidate_cfg["l3_scale"][rest[0]] = int(rest[1])
                elif verb in ("mode", "detection-mode", "macro-engine", "rebaseline", "gcra", "flow-idle", "settle-ms", "hh", "escalate", "overload", "ip"):
                    self.candidate_cfg["window_ms"] = self.candidate_cfg["window_ms"]  # mark candidate touch
                    self.candidate_cfg["_touched"] = verb
                else:
                    return 2, "", f"ERR unsupported ddos {verb}\n"
                self.candidate_gen += 1
                return 0, f"OK candidate changed generation={self.candidate_gen}\n", ""

            if grp == "acl":
                if verb == "parse-err-action":
                    return 2, "", "ERR parse-err-action unsupported in ABI 15\n"
                if verb == "set" and len(rest) >= 3 and rest[0] in ("pfx4", "pfx6", "port", "proto"):
                    op, sid = rest[1], rest[2]
                    cascade = "--cascade" in rest
                    ref_by_rule = any(r.get("src-pfx-set") == sid for r in self.candidate_acl["rules"])
                    ref_by_fqdn = any(f"pfx-set={sid}" in v for v in self.candidate_acl["fqdns"].values())
                    if rest[0] == "pfx4" and op in ("del", "clear") and (ref_by_rule or ref_by_fqdn):
                        if not cascade:
                            return 1, "", f"ERR E_REF_IN_USE: prefix-set {sid} is referenced (use --cascade)\n"
                        self.candidate_acl["rules"] = [r for r in self.candidate_acl["rules"] if r.get("src-pfx-set") != sid]
                        self.candidate_acl["fqdns"] = {k: v for k, v in self.candidate_acl["fqdns"].items() if f"pfx-set={sid}" not in v}
                    s = self.candidate_acl["sets"].setdefault(f"{rest[0]}:{sid}", [])
                    if op == "add" and len(rest) >= 4 and rest[3] not in s:
                        s.append(rest[3])
                    elif op == "del" and len(rest) >= 4 and rest[3] in s:
                        s.remove(rest[3])
                    elif op == "clear":
                        s.clear()
                    self.candidate_gen += 1
                    return 0, f"OK candidate changed generation={self.candidate_gen}\n", ""
                if verb in ("default-action", "frag-miss-action", "static-block", "attach", "aux", "ep4", "ep6", "clear"):
                    if verb == "clear":
                        self.candidate_acl = {"sets": {}, "schedules": {}, "fqdns": {}, "rules": []}
                    self.candidate_gen += 1
                    return 0, f"OK candidate changed generation={self.candidate_gen}\n", ""
                if verb == "schedule" and len(rest) >= 2:
                    op, sid = rest[0], rest[1]
                    cascade = "--cascade" in rest
                    if op == "set":
                        self.candidate_acl["schedules"][sid] = " ".join(rest[2:])
                    elif op == "del":
                        sbit = 1 << int(sid) if sid.isdigit() else 0
                        if any((int(r.get("sched", "0"), 0) & sbit) != 0 for r in self.candidate_acl["rules"] if str(r.get("sched", "0")).isdigit() or str(r.get("sched", "")).startswith("0x")):
                            if not cascade:
                                return 1, "", f"ERR E_REF_IN_USE: schedule {sid} is referenced (use --cascade)\n"
                            self.candidate_acl["rules"] = [r for r in self.candidate_acl["rules"] if (int(r.get("sched", "0"), 0) & sbit) == 0]
                        self.candidate_acl["schedules"].pop(sid, None)
                    self.candidate_gen += 1
                    return 0, f"OK candidate changed generation={self.candidate_gen}\n", ""
                if verb == "fqdn" and len(rest) >= 2:
                    op, host = rest[0], rest[1]
                    if op == "add":
                        self.candidate_acl["fqdns"][host] = " ".join(rest[2:])
                    elif op == "del":
                        self.candidate_acl["fqdns"].pop(host, None)
                    self.candidate_gen += 1
                    return 0, f"OK candidate changed generation={self.candidate_gen}\n", ""
                if verb == "rule" and len(rest) >= 2:
                    op = rest[0]
                    kv = parse_kv(" ".join(rest[1:]))
                    if op == "add":
                        if "log-rate" in kv or "log-sample" in kv:
                            return 2, "", "ERR log-rate/log-sample unsupported\n"
                        dport = int(kv.get("dport", "0")) if kv.get("dport", "0").isdigit() else 0
                        if kv.get("act") == "drop" and self.candidate_cfg["mgmt_port"] and dport == self.candidate_cfg["mgmt_port"]:
                            return 1, "", "ERR anti-lockout: DROP rule shadows management access\n"
                        self.candidate_acl["rules"] = [
                            r for r in self.candidate_acl["rules"] if r.get("seq") != kv.get("seq")
                        ]
                        self.candidate_acl["rules"].append(kv)
                    elif op == "del":
                        self.candidate_acl["rules"] = [
                            r for r in self.candidate_acl["rules"] if r.get("seq") != kv.get("seq")
                        ]
                    self.candidate_gen += 1
                    return 0, f"OK candidate changed generation={self.candidate_gen}\n", ""
                if verb == "import-json" and len(rest) == 1:
                    p = Path(rest[0])
                    if not p.is_file():
                        return 1, "", f"ERR cannot open {rest[0]}\n"
                    data = p.read_bytes()
                    json.loads(data.decode("utf-8"))
                    self.candidate_gen += 1
                    return 0, f"OK imported {len(data)} bytes via sealed memfd generation={self.candidate_gen}\n", ""
                if verb == "ep-session" and len(rest) >= 2:
                    op, ip = rest[0], rest[1]
                    if op == "add":
                        self.ep_sessions[ip] = parse_kv(" ".join(rest[2:]))
                    else:
                        self.ep_sessions.pop(ip, None)
                    return 0, "OK ep-session updated\n", ""
                if verb == "sched-mask" and len(rest) == 1:
                    self.sched_mask = rest[0]
                    return 0, f"OK sched_mask={self.sched_mask}\n", ""
                return 2, "", f"ERR unsupported acl {verb}\n"

            if grp == "net" and verb == "detach":
                if not self.attached:
                    return 1, "", "ERR not attached\n"
                self.attached = False
                return 0, "OK detached\n", ""
            if grp == "net" and verb == "attach" and len(rest) >= 1:
                if rest[0].startswith("nonexist"):
                    return 1, "", "ERR unknown interface\n"
                self.out_if = rest[0]
                self.attached = True
                return 0, "OK attached\n", ""
            if grp == "net" and verb == "service" and len(rest) >= 4:
                op, ip, port, proto = rest[0], rest[1], rest[2], rest[3]
                if op == "add":
                    role = rest[4] if len(rest) > 4 else "server"
                    self.candidate_services.append({"ip": ip, "port": port, "proto": proto, "role": role})
                elif op == "del":
                    self.candidate_services = [
                        s for s in self.candidate_services
                        if not (s["ip"] == ip and s["port"] == port and s["proto"] == proto)
                    ]
                self.candidate_gen += 1
                return 0, f"OK candidate changed generation={self.candidate_gen}\n", ""

            if grp == "block":
                if "--permanent" in rest:
                    return 2, "", "ERR --permanent not supported on live block\n"
                if verb == "add" and len(rest) >= 2:
                    if "--ttl" in rest:
                        ti = rest.index("--ttl")
                        if ti + 1 >= len(rest) or not rest[ti + 1].isdigit() or not (1 <= int(rest[ti + 1]) <= 86400):
                            return 2, "", "ERR block TTL must be 1..86400 seconds\n"
                    try:
                        ipaddress.IPv4Address(rest[0])
                    except ValueError:
                        return 1, "", "ERR invalid IPv4 address\n"
                    self.blocks.add(f"v4 src={rest[0]} cls={rest[1]}")
                    return 0, "OK blocked\n", ""
                if verb == "del" and len(rest) >= 2:
                    self.blocks.discard(f"v4 src={rest[0]} cls={rest[1]}")
                    return 0, "OK unblocked\n", ""
                if verb == "v4-add" and len(rest) >= 4:
                    self.blocks.add(f"v4tuple src={rest[0]} proto={rest[1]} dst={rest[2]} port={rest[3]}")
                    return 0, "OK blocked\n", ""
                if verb == "v4-del" and len(rest) >= 4:
                    self.blocks.discard(f"v4tuple src={rest[0]} proto={rest[1]} dst={rest[2]} port={rest[3]}")
                    return 0, "OK unblocked\n", ""
                if verb == "multi-add" and len(rest) >= 4:
                    self.blocks.add(f"multi src={rest[0]} proto={rest[1]} dst={rest[2]} ports={rest[3]}")
                    return 0, "OK blocked\n", ""
                if verb == "multi-del" and len(rest) >= 4:
                    self.blocks.discard(f"multi src={rest[0]} proto={rest[1]} dst={rest[2]} ports={rest[3]}")
                    return 0, "OK unblocked\n", ""
                if verb == "v6-add" and len(rest) >= 1:
                    self.blocks.add(f"v6 net={rest[0]}")
                    return 0, "OK blocked\n", ""
                if verb == "v6-del" and len(rest) >= 1:
                    self.blocks.discard(f"v6 net={rest[0]}")
                    return 0, "OK unblocked\n", ""
                return 2, "", f"ERR invalid block {verb}\n"

            if grp == "tx":
                if verb == "lock":
                    self.candidate_locked = True
                    return 0, "OK locked\n", ""
                if verb == "unlock":
                    self.candidate_locked = False
                    if "--discard-dirty" in rest:
                        self.candidate_cfg = copy.deepcopy(self.running_cfg)
                        self.candidate_acl = copy.deepcopy(self.running_acl)
                        self.candidate_services = copy.deepcopy(self.running_services)
                    return 0, "OK unlocked\n", ""
                if verb == "validate":
                    l3s = self.candidate_cfg["l3_scale"]
                    if not (l3s["normal"] >= l3s["suspect"] >= l3s["attack"]):
                        return 3, "", "ERR L3 scale must tighten monotonically (normal >= suspect >= attack)\n"
                    for _, (net, mask) in self.candidate_cfg["allow"].items():
                        if net != "0.0.0.0" and mask != "0.0.0.0":
                            ni = int(ipaddress.IPv4Address(net))
                            mi = int(ipaddress.IPv4Address(mask))
                            if (ni & ~mi) != 0:
                                return 3, "", "ERR allowlist entry has host bits outside subnet mask\n"
                            if net == self.candidate_cfg["protected"]:
                                return 3, "", "ERR allowlist entry conflicts with protected/gateway IP\n"
                    for ip, _, _, _ in self.candidate_cfg["tcp_cps"]:
                        if ip not in ("0.0.0.0", self.candidate_cfg["protected"]):
                            return 3, "", "ERR TCP admission limit requires a protected IPv4 destination or wildcard\n"
                    return 0, "OK valid\n", ""
                if verb == "stage" and len(rest) >= 2:
                    self.candidate_cfg["window_ms"] = 2222
                    self.candidate_gen += 1
                    return 0, f"OK staged generation={self.candidate_gen}\n", ""
                if verb == "batch":
                    self.candidate_cfg["window_ms"] = 2222
                    self.candidate_gen += 1
                    return 0, f"OK batched generation={self.candidate_gen}\n", ""
                if verb == "restore" and len(rest) == 1:
                    rnum = int(rest[0]) if rest[0].isdigit() else -1
                    if rnum not in self.archived_revs:
                        return 1, "", "ERR revision not found\n"
                    self.candidate_gen += 1
                    return 0, f"OK restored candidate from rev={rnum}\n", ""
                if verb == "delete-revision" and len(rest) == 2:
                    rnum = int(rest[0]) if rest[0].isdigit() else -1
                    if rnum not in self.archived_revs or rnum == self.revision:
                        return 1, "", "ERR cannot delete revision\n"
                    self.archived_revs.discard(rnum)
                    return 0, f"OK deleted revision={rnum}\n", ""
                if verb == "commit":
                    if self.pending_confirm:
                        return 1, "", "ERR confirm or rollback the pending commit first\n"
                    timeout_s = 30.0
                    pid = "none"
                    j = 0
                    while j < len(rest):
                        if rest[j] == "--timeout" and j + 1 < len(rest):
                            timeout_s = float(rest[j + 1])
                            j += 2
                        elif rest[j] == "--persist-id" and j + 1 < len(rest):
                            pid = rest[j + 1]
                            j += 2
                        elif rest[j] == "IF" and j + 1 < len(rest):
                            if rest[j + 1] != str(self.candidate_gen):
                                return 3, "", "ERR generation conflict\n"
                            j += 2
                        else:
                            j += 1
                    self.prev_running_cfg = copy.deepcopy(self.running_cfg)
                    self.prev_running_acl = copy.deepcopy(self.running_acl)
                    self.prev_revision = self.revision
                    self.running_cfg = copy.deepcopy(self.candidate_cfg)
                    self.running_acl = copy.deepcopy(self.candidate_acl)
                    self.running_services = copy.deepcopy(self.candidate_services)
                    self.revision += 1
                    self.archived_revs.add(self.revision)
                    self.running_gen = self.candidate_gen
                    self.pending_confirm = True
                    self.confirm_deadline = time.monotonic() + timeout_s
                    self.persist_id = pid
                    return 0, f"OK committed revision={self.revision} timeout={int(timeout_s)}\n", ""
                if verb == "confirm":
                    if "--persist-id" in rest:
                        pi = rest.index("--persist-id")
                        if pi + 1 < len(rest) and self.persist_id != "none" and rest[pi + 1] != self.persist_id:
                            return 1, "", "ERR persist-id mismatch\n"
                    self.pending_confirm = False
                    self.confirm_deadline = 0.0
                    self.persist_id = "none"
                    return 0, f"OK confirmed revision={self.revision}\n", ""
                if verb == "rollback":
                    if not self.pending_confirm:
                        return 1, "", "ERR no active trial\n"
                    self.confirm_deadline = 0.0
                    self._check_deadman()
                    return 0, "OK rolled back\n", ""
                if verb == "cancel":
                    return 1, "", "ERR no pending async commit\n"
                if verb == "discard":
                    self.candidate_cfg = copy.deepcopy(self.running_cfg)
                    self.candidate_acl = copy.deepcopy(self.running_acl)
                    self.candidate_services = copy.deepcopy(self.running_services)
                    self.candidate_gen += 1
                    return 0, f"OK discarded generation={self.candidate_gen}\n", ""
                return 2, "", f"ERR unsupported tx {verb}\n"

            return 2, "", f"ERR unknown command {grp} {verb}\n"


def _run_mock_self_test(json_report_path: str | None) -> int:
    state = _MockDaemonState()
    tokens = {
        "mock-admin-tok": "admin",
        "mock-operator-tok": "operator",
        "mock-observer-tok": "observer",
    }

    with tempfile.TemporaryDirectory(prefix="lapis-grey-mock-") as tmpdir:
        tmp = Path(tmpdir)
        sock_path = str(tmp / "mock_lapisd.sock")

        # 1. Start mock Unix socket server for the mock lapisctl shim
        srv_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv_sock.bind(sock_path)
        srv_sock.listen(16)
        stop_ev = threading.Event()

        def unix_loop():
            srv_sock.settimeout(0.2)
            while not stop_ev.is_set():
                try:
                    conn, _ = srv_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with conn:
                    buf = b""
                    while not buf.endswith(b"\n"):
                        chunk = conn.recv(65536)
                        if not chunk:
                            break
                        buf += chunk
                    if not buf:
                        continue
                    req = json.loads(buf.decode("utf-8"))
                    rc, out, err = state.handle_cli(req["args"])
                    resp = json.dumps({"rc": rc, "stdout": out, "stderr": err}) + "\n"
                    conn.sendall(resp.encode("utf-8"))

        unix_thr = threading.Thread(target=unix_loop, daemon=True)
        unix_thr.start()

        # 2. Write mock lapisctl executable shim
        cli_shim = tmp / "mock_lapisctl"
        cli_shim.write_text(
            "#!/usr/bin/env python3\n"
            "import json, socket, sys\n"
            "args = sys.argv[1:]\n"
            "sock_path = ''\n"
            f"sock_path = {sock_path!r}\n"
            "for i, a in enumerate(args):\n"
            "    if a == '--socket' and i + 1 < len(args):\n"
            "        sock_path = args[i + 1]\n"
            "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
            "s.connect(sock_path)\n"
            "s.sendall((json.dumps({'args': args}) + '\\n').encode('utf-8'))\n"
            "buf = b''\n"
            "while not buf.endswith(b'\\n'):\n"
            "    c = s.recv(65536)\n"
            "    if not c: break\n"
            "    buf += c\n"
            "s.close()\n"
            "res = json.loads(buf.decode('utf-8'))\n"
            "if res['stdout']: sys.stdout.write(res['stdout'])\n"
            "if res['stderr']: sys.stderr.write(res['stderr'])\n"
            "sys.exit(res['rc'])\n",
            encoding="utf-8",
        )
        cli_shim.chmod(cli_shim.stat().st_mode | stat.S_IXUSR)

        # 3. Start mock WebUI /api/v1 HTTP server sharing `state`
        class MockWebUIHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def _role(self) -> str | None:
                auth = self.headers.get("Authorization", "")
                if auth.startswith("Bearer "):
                    return tokens.get(auth[7:].strip())
                return None

            def _send_json(self, code: int, payload: dict, extra: list[tuple[str, str]] | None = None):
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                for k, v in (extra or []):
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):  # noqa: N802
                role = self._role()
                if not role:
                    return self._send_json(401, {"code": "unauthorized"})
                parsed = urllib.parse.urlparse(self.path)
                redact = (role == "observer") or ("redact=1" in parsed.query)
                with state.lock:
                    etag = f'"{state.instance_id}:{state.candidate_gen}"'
                    if parsed.path in ("/api/v1/config", "/api/v1/config/candidate"):
                        return self._send_json(200, state.config_dict("candidate", redact=redact), [("ETag", etag)])
                    if parsed.path == "/api/v1/config/running":
                        return self._send_json(200, state.config_dict("running", redact=redact))
                    if parsed.path == "/api/v1/review":
                        diff = state.diff_dict()
                        return self._send_json(
                            200,
                            {
                                "ok": True,
                                "candidate": state.config_dict("candidate", redact=redact),
                                "running": state.config_dict("running", redact=redact),
                                "diff": diff,
                                "has_changes": bool(diff["dirty"]),
                            },
                            [("ETag", etag)],
                        )
                    if parsed.path == "/api/v1/events":
                        frame = (
                            "id: 1\n"
                            "event: status\n"
                            f"data: {json.dumps({'candidate_generation': str(state.candidate_gen), 'running_revision': str(state.revision)})}\n\n"
                        ).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                        self.send_header("Content-Length", str(len(frame)))
                        self.end_headers()
                        self.wfile.write(frame)
                        return
                return self._send_json(404, {"code": "not_found"})

            def do_PATCH(self):  # noqa: N802
                role = self._role()
                if not role:
                    return self._send_json(401, {"code": "unauthorized"})
                if role == "observer":
                    return self._send_json(403, {"code": "insufficient_scope", "role": role})
                if self.path != "/api/v1/config/candidate":
                    return self._send_json(404, {"code": "not_found"})
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                if_match = self.headers.get("If-Match", "").strip()
                with state.lock:
                    expected = f'"{state.instance_id}:{state.candidate_gen}"'
                    if if_match != expected:
                        return self._send_json(412, {"code": "etag_mismatch", "current_etag": expected})
                    cmds = body.get("commands") or []
                    if any(isinstance(c, str) and c.upper().startswith("SET MANAGEMENT") for c in cmds):
                        if role != "admin":
                            return self._send_json(403, {"code": "admin_required", "role": role})
                    if "window_ms" in body:
                        state.candidate_cfg["window_ms"] = int(body["window_ms"])
                    state.candidate_gen += 1
                    new_etag = f'"{state.instance_id}:{state.candidate_gen}"'
                    return self._send_json(200, {"ok": True, "generation": str(state.candidate_gen)}, [("ETag", new_etag)])

            def do_POST(self):  # noqa: N802
                role = self._role()
                if not role:
                    return self._send_json(401, {"code": "unauthorized"})
                if role == "observer":
                    return self._send_json(403, {"code": "insufficient_scope", "role": role})
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                action = body.get("action", "")
                if action in ("detach", "revision-delete") and role != "admin":
                    return self._send_json(403, {"code": "admin_required", "role": role})
                return self._send_json(200, {"ok": True, "action": action})

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), MockWebUIHandler)
        port = httpd.server_address[1]
        http_thr = threading.Thread(target=httpd.serve_forever, daemon=True)
        http_thr.start()

        try:
            t0 = time.monotonic()
            cli = LapisCLI([sys.executable, str(cli_shim)], sock_path)
            webui = WebUIClient(f"http://127.0.0.1:{port}")
            verifier = GreyBoxVerifier(
                cli,
                webui=webui,
                admin_token="mock-admin-tok",
                operator_token="mock-operator-tok",
                observer_token="mock-observer-tok",
            )
            rc = verifier.run_all()
            _emit_summary(verifier, mode="mock-self-test", elapsed_s=time.monotonic() - t0, report_path=json_report_path)
            return rc
        finally:
            httpd.shutdown()
            httpd.server_close()
            stop_ev.set()
            srv_sock.close()


def _emit_summary(
    verifier: GreyBoxVerifier,
    *,
    mode: str,
    elapsed_s: float,
    report_path: str | None,
) -> None:
    passed = sum(1 for r in verifier.results if r.status == "PASS")
    failed = sum(1 for r in verifier.results if r.status == "FAIL")
    skipped = sum(1 for r in verifier.results if r.status == "SKIP")
    total = len(verifier.results)
    print(
        f"\n=== Grey-Box CRUD Summary ({mode}) ===\n"
        f"Total: {total} | Passed: {passed} | Failed: {failed} | Skipped: {skipped} | Elapsed: {elapsed_s:.2f}s",
        flush=True,
    )
    if report_path:
        payload = {
            "mode": mode,
            "summary": {
                "total": total,
                "passed": passed,
                "failed": failed,
                "skipped": skipped,
                "elapsed_s": round(elapsed_s, 3),
            },
            "initial_running": verifier.initial_running,
            "final_running": verifier.final_running,
            "results": [asdict(r) for r in verifier.results],
        }
        out_path = Path(report_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"[REPORT] Wrote JSON report to {out_path}", flush=True)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Grey-Box CRUD & Cross-Layer Contract Verifier for LAPIS (lapisctl + optional WebUI /api/v1).",
    )
    parser.add_argument("--cli", default="build/lapisctl", help="Path to lapisctl binary (default: %(default)s)")
    parser.add_argument("--socket", default="/run/lapis/lapisd.sock", help="Daemon Unix socket path (default: %(default)s)")
    parser.add_argument("--webui", default=None, help="Optional WebUI base URL (e.g. http://127.0.0.1:8080)")
    parser.add_argument("--admin-token", default=None, help="Bearer token with admin role for WebUI /api/v1")
    parser.add_argument("--operator-token", default=None, help="Bearer token with operator role for WebUI /api/v1")
    parser.add_argument("--observer-token", default=None, help="Bearer token with observer role for WebUI /api/v1")
    parser.add_argument("--json-report", default=None, help="Optional path to write JSON verification report")
    parser.add_argument(
        "--mock-self-test",
        action="store_true",
        help="Run local end-to-end self-test against in-process mock daemon & mock WebUI (no live daemon required)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.mock_self_test:
        return _run_mock_self_test(args.json_report)

    t0 = time.monotonic()
    cli = LapisCLI(args.cli, args.socket)
    webui = WebUIClient(args.webui) if args.webui else None
    verifier = GreyBoxVerifier(
        cli,
        webui=webui,
        admin_token=args.admin_token,
        operator_token=args.operator_token,
        observer_token=args.observer_token,
    )
    try:
        rc = verifier.run_all()
    except VerificationError as exc:
        msg = str(exc)
        if "Permission denied" in msg or "rc=5" in msg:
            print(f"[FATAL] {msg}", file=sys.stderr, flush=True)
            print(
                "[HINT] Control socket requires elevated access. Run with `sudo python3 ...` "
                "or add your user to the `lapis` group.",
                file=sys.stderr,
                flush=True,
            )
        else:
            print(f"[FATAL] {msg}", file=sys.stderr, flush=True)
        rc = 1
    _emit_summary(verifier, mode="live", elapsed_s=time.monotonic() - t0, report_path=args.json_report)
    return rc


if __name__ == "__main__":
    sys.exit(main())
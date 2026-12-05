"""HTTP request handler, CSRF/CSP3 enforcement, and server entrypoint for LAPIS WebUI."""

import argparse
import getpass
import hmac
import html
import http.server
import ipaddress
import json
import os
import re
import secrets
import stat
import sys
import tempfile
import threading
import time
import traceback
import urllib.parse
from collections import OrderedDict
from functools import lru_cache
from pathlib import Path

from .daemon_client import (
    DaemonChanged,
    BIND_DEFAULT,
    CONTROL_LINE_BYTES,
    COOKIE_NAME,
    LAPIS_SOCK_DEFAULT,
    MAX_BODY_BYTES,
    SESSION_SECONDS,
    VERSION,
    LapisSocket,
    _build_status_dict,
    _local_interfaces,
    _parse_blocked,
    _parse_config_response,
    _parse_flags_bitmask,
    _parse_interfaces,
    _parse_kv,
    _parse_mode,
    _parse_revisions,
    _parse_revisions_json,
    _parse_services,
    _parse_storage_response,
    _read_self_rss_mb,
    initialize_admin,
    password_hash,
    topology_error,
)
from .telemetry_log import (
    _find_probe_report,
    _find_telemetry_log,
    _read_history,
    _read_recent_events,
    _read_service_probe,
    verdict_breakdown,
)
from .telemetry_hub import (
    HOST_RESOURCES,
    INTERFACE_RATES,
    collect_services,
    collect_dashboard_payload,
    collect_host_info,
    parse_tcp_observer,
    parse_active_blocks,
    parse_v5_sources,
    parse_v5_status,
)
from .daemon_manager import attachment_operation, daemon_status, restart_daemon, start_daemon, stop_daemon
from .operations import OperationsStore, OP_ID, RANGES
import sqlite3

from .templates import ASSET_VERSION, STATIC_ASSETS, _APP_HTML, _APP_SHELL_HTML, _LOGIN_HTML

LOGIN_WINDOW = 60
LOGIN_ATTEMPTS = 10
LOGIN_PEERS = 256
SESSION_ROLE_CAP = 64
DUMMY_SALT = secrets.token_hex(16)
DUMMY_DIGEST = secrets.token_hex(64)
MAX_JSON_DEPTH = 32


def _json_within_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> bool:
    """Return True when JSON brackets/braces stay within ``max_depth``."""
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                return False
        elif ch in "}]":
            depth -= 1
    return True


class LapisHandler(http.server.BaseHTTPRequestHandler):
    TOKEN: str = ""
    OBSERVER_TOKEN: str = ""
    ADMIN = None
    TRUST_TAILSCALE_SERVE = False
    TAILSCALE_ROLES: dict = {}
    login_attempts = OrderedDict()
    login_lock = threading.Lock()
    login_inflight = set()
    # Three scrypt workers use about 96 MiB in the 192 MiB service.
    login_worker = threading.BoundedSemaphore(3)
    SOCK_PATH: str = LAPIS_SOCK_DEFAULT
    SECURE_COOKIE: bool = False
    GRAFANA_URL: str = ""
    GRAFANA_ORIGIN: str = ""
    TELEMETRY_LOG: str = ""
    PROBE_REPORT: str = ""
    OPERATIONS: OperationsStore | None = None
    sampler_lock = threading.Lock()
    sampler_cache: dict = {}
    sampler_epoch: dict = {}
    protocol_version = "HTTP/1.1"
    sessions = {}
    sessions_lock = threading.Lock()

    def log_message(self, fmt, *args):  # noqa: D102
        msg = fmt % args
        msg = re.sub(r"([?&]token=)[^&\s\"']+", r"\1[REDACTED]", msg)
        sys.stderr.write(f"[{self.log_date_time_string()}] {msg}\n")

    def _safe_write(self, data: bytes):
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True

    def _send_security_headers(self, nonce: str = "", frame_origin: str = "", cache_control: str = "no-store"):
        if nonce:
            csp = (
                f"default-src 'none'; "
                f"script-src 'nonce-{nonce}' 'self'; "
                f"style-src 'nonce-{nonce}' 'self'; "
                f"connect-src 'self'; "
                f"img-src 'self' data:; "
                f"font-src 'self'; "
                f"base-uri 'none'; "
                f"form-action 'self'; "
                f"frame-ancestors 'none'"
            )
        else:
            csp = "default-src 'none'; frame-ancestors 'none'"
        if frame_origin:
            csp += f"; frame-src {frame_origin}"
        self.send_header("Content-Security-Policy", csp)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
        host_hdr = (self.headers.get("Host", "") or "").lower()
        if self.SECURE_COOKIE or host_hdr.startswith(("localhost", "127.0.0.1", "[::1]")):
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cache-Control", cache_control)
        self.send_header("Connection", "close")
        self.close_connection = True

    def _cookie_attrs(self) -> str:
        attrs = "HttpOnly; SameSite=Strict; Path=/"
        if self.SECURE_COOKIE:
            attrs += "; Secure"
        return attrs

    def _send_json(self, data: dict, status: int = 200, extra_headers=None, *, media_type="application/json"):
        if getattr(self, "_operation_capture", False):
            self._operation_response = data, status
            return
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self._send_security_headers()
        self.send_header("Content-Type", f"{media_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self._safe_write(body)

    def _send_html(self, template: str, status: int = 200, extra_headers=None):
        nonce = secrets.token_urlsafe(16)
        page = template.replace("__NONCE__", nonce).replace("__VERSION__", VERSION).replace("__ASSET_VER__", ASSET_VERSION)
        frame_origin = ""
        if template is _APP_SHELL_HTML:
            page = page.replace("__GRAFANA_URL__", html.escape(self.GRAFANA_URL, quote=True))
            frame_origin = self.GRAFANA_ORIGIN
        elif template is _LOGIN_HTML:
            token_login = self.ADMIN is None
            page = page.replace("__USERNAME_VISIBILITY__", "hidden" if token_login else "")
            page = page.replace("__CREDENTIAL_LABEL__", "Access token" if token_login else "Password")
        body = page.encode("utf-8")
        self.send_response(status)
        self._send_security_headers(nonce=nonce, frame_origin=frame_origin)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self._safe_write(body)

    def _send_static(self, path: str):
        asset = STATIC_ASSETS.get(path)
        if not asset:
            self._send_json({"ok": False, "error": "Not found"}, 404)
            return
        raw, content_type, etag = asset
        if self.headers.get("If-None-Match", "").strip() == etag:
            self.send_response(304)
            self._send_security_headers(cache_control="private, no-cache")
            self.send_header("ETag", etag)
            self.end_headers()
            return
        self.send_response(200)
        self._send_security_headers(cache_control="private, no-cache")
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("ETag", etag)
        self.end_headers()
        self._safe_write(raw)

    def _token_matches(self, candidate: str) -> bool:
        return bool(candidate.isascii() and candidate and self.TOKEN and hmac.compare_digest(candidate, self.TOKEN))

    def _observer_token_matches(self, candidate: str) -> bool:
        return bool(
            candidate.isascii()
            and candidate
            and self.OBSERVER_TOKEN
            and hmac.compare_digest(candidate, self.OBSERVER_TOKEN)
        )

    def _session_cookie(self) -> str:
        for part in self.headers.get("Cookie", "").split(";"):
            key, _, value = part.strip().partition("=")
            if key == COOKIE_NAME:
                return value
        return ""

    @staticmethod
    def _session_expiry(entry) -> float:
        if isinstance(entry, dict):
            return float(entry.get("exp", 0))
        if isinstance(entry, (int, float)):
            return float(entry)
        return 0.0

    def _new_session(self, user: str = "", role: str = "operator") -> str | None:
        session = secrets.token_urlsafe(32)
        now = time.monotonic()
        norm_role = "observer" if role == "observer" else "operator"
        with self.sessions_lock:
            for key, entry in list(self.sessions.items()):
                if self._session_expiry(entry) <= now:
                    del self.sessions[key]
            current = self._session_cookie()
            entry = self.sessions.get(current)
            if entry and (entry["user"], entry["role"]) == (user, norm_role):
                del self.sessions[current]
            if sum(entry["role"] == norm_role for entry in self.sessions.values()) >= SESSION_ROLE_CAP:
                return None
            self.sessions[session] = {"exp": now + SESSION_SECONDS, "user": user, "role": norm_role}
        return session

    def _tailscale_identity(self) -> tuple[str, str]:
        try:
            address = ipaddress.ip_address(self.client_address[0])
        except ValueError:
            return "", "operator"
        if not (self.TRUST_TAILSCALE_SERVE and address.is_loopback):
            return "", "operator"
        identities = self.headers.get_all("Tailscale-User-Login", [])
        if len(identities) != 1:
            return "", "operator"
        identity = identities[0].strip()
        if not (re.fullmatch(r"[!-~]{1,254}", identity) and "," not in identity):
            return "", "operator"
        login = identity.lower()
        role_hdr = self.headers.get("Tailscale-User-Role", "").strip().lower()
        if role_hdr in ("observer", "read-only", "readonly"):
            return login, "observer"
        if isinstance(self.TAILSCALE_ROLES, dict) and self.TAILSCALE_ROLES.get(login) == "observer":
            return login, "observer"
        admin = self.ADMIN
        if isinstance(admin, dict):
            observers = [str(u).lower() for u in admin.get("observers", ()) if isinstance(u, str)]
            ts_roles = admin.get("tailscale_roles")
            if login in observers or (isinstance(ts_roles, dict) and ts_roles.get(login) == "observer"):
                return login, "observer"
        return login, "operator"

    def _auth_context(self) -> tuple[bool, str, str]:
        hdr_tok = self.headers.get("X-Lapis-Token", "").strip()
        ts_user, ts_role = self._tailscale_identity()
        if self._token_matches(hdr_tok):
            return True, ts_user, (ts_role if ts_user else "operator")
        if self._observer_token_matches(hdr_tok):
            return True, (ts_user or "observer"), "observer"
        now = time.monotonic()
        with self.sessions_lock:
            entry = self.sessions.get(self._session_cookie())
            if self._session_expiry(entry) <= now:
                return False, "", ""
            if isinstance(entry, dict):
                sess_user = str(entry.get("user") or "")
                sess_role = "observer" if entry.get("role") == "observer" else "operator"
            else:
                sess_user = ""
                sess_role = "operator"
        eff_user = ts_user or sess_user
        eff_role = "observer" if (sess_role == "observer" or (ts_user and ts_role == "observer")) else "operator"
        return True, eff_user, eff_role

    def _auth_ok(self) -> bool:
        return self._auth_context()[0]

    def _csrf_ok(self) -> bool:
        site = self.headers.get("Sec-Fetch-Site", "").lower()
        if site and site not in ("same-origin", "none"):
            return False
        origin = self.headers.get("Origin")
        if origin is not None:
            scheme = "https" if self.SECURE_COOKIE else "http"
            return hmac.compare_digest(origin.encode(), f"{scheme}://{self.headers.get('Host', '')}".encode())
        return not self._session_cookie() or self.headers.get("X-Requested-With") == "lapis-webui"

    def _login_peer(self) -> tuple[str, str]:
        address = ipaddress.ip_address(self.client_address[0])
        login, _ = self._tailscale_identity()
        peer = str(getattr(address, "ipv4_mapped", None) or address)
        return (peer, login) if login else ("ip", peer)

    def _reserve_login_attempt(self, peer: tuple[str, str]) -> bool:
        now = time.monotonic()
        with self.login_lock:
            attempts = [t for t in self.login_attempts.get(peer, ()) if now - t < LOGIN_WINDOW]
            if len(attempts) >= LOGIN_ATTEMPTS:
                return False
            if peer not in self.login_attempts and len(self.login_attempts) >= LOGIN_PEERS:
                self.login_attempts.popitem(last=False)
            self.login_attempts[peer] = [*attempts, now]
            self.login_attempts.move_to_end(peer)
        return True

    def _verify_login(self, body: dict) -> tuple[bool, str, str]:
        ts_user, ts_role = self._tailscale_identity()
        admin = self.ADMIN
        if admin is None:
            token = body.get("token")
            if not isinstance(token, str):
                return False, "", ""
            tok = token.strip()
            if self._token_matches(tok):
                return True, ts_user, (ts_role if ts_user else "operator")
            if self._observer_token_matches(tok):
                return True, (ts_user or "observer"), "observer"
            return False, "", ""
        username, password = body.get("username"), body.get("password")
        if not isinstance(username, str) or not isinstance(password, str):
            return False, "", ""
        try:
            if len(password.encode("utf-8")) > 1024:
                return False, "", ""
            auth_file = getattr(self, "AUTH_FILE", None)
            if auth_file:
                info = os.stat(auth_file)
                accounts = _cached_accounts(auth_file, info.st_dev, info.st_ino, info.st_ctime_ns)
            else:
                accounts = _index_accounts(admin)
            account = accounts.get(username)
            digest = password_hash(password, account["salt"] if account else DUMMY_SALT)
            matched = hmac.compare_digest(digest, account["hash"] if account else DUMMY_DIGEST)
            if not matched or account is None:
                return False, "", ""
            role = "observer" if "observer" in (account.get("role"), ts_role) else "operator"
            return True, ts_user or username, role
        except (OSError, ValueError):
            return False, "", ""

    def _handle_login(self, body: dict):
        peer = self._login_peer()
        if not self._reserve_login_attempt(peer):
            self._send_json({"ok": False, "error": "Too many login attempts. Try again in a minute."},
                            429, [("Retry-After", str(LOGIN_WINDOW))])
            return
        with self.login_lock:
            reserved = peer not in self.login_inflight and self.login_worker.acquire(blocking=False)
            if reserved:
                self.login_inflight.add(peer)
        if not reserved:
            self._send_json({"ok": False, "error": "Login is busy. Try again shortly."},
                            503, [("Retry-After", "1")])
            return
        try:
            valid, login_user, login_role = self._verify_login(body)
        finally:
            with self.login_lock:
                self.login_inflight.remove(peer)
                self.login_worker.release()
        if not valid:
            message = "Invalid username or password" if self.ADMIN else "Invalid access token"
            self._send_json({"ok": False, "error": message}, 401)
            return
        session = self._new_session(user=login_user, role=login_role)
        if session is None:
            self._send_json({"ok": False, "error": "Session quota reached. Close an existing session."}, 429)
            return
        self._send_json({"ok": True, "role": login_role, "user": login_user}, extra_headers=[
            ("Set-Cookie", f"{COOKIE_NAME}={session}; Max-Age={SESSION_SECONDS}; {self._cookie_attrs()}")
        ])

    def _lapis(self, actor: str = "") -> LapisSocket:
        return LapisSocket(self.SOCK_PATH, actor=actor)

    def _read_json_body(self):
        if self.headers.get("Transfer-Encoding") is not None or len(self.headers.get_all("Content-Length", [])) > 1:
            return None, 400, "Invalid request framing"
        length_header = self.headers.get("Content-Length", "0").strip(" \t")
        if not re.fullmatch(r"[0-9]+", length_header):
            return None, 400, "Invalid Content-Length"
        try:
            length = int(length_header)
        except ValueError:
            return None, 400, "Invalid Content-Length"
        if length > MAX_BODY_BYTES:
            return None, 413, "Payload too large"
        if length == 0:
            return {}, 200, ""
        if self.headers.get_content_type() != "application/json":
            return None, 415, "Expected application/json"
        raw = self.rfile.read(length)
        if len(raw) != length:
            return None, 400, "Incomplete request body"
        try:
            text = raw.decode("utf-8")
            if not _json_within_depth(text):
                return None, 400, "Malformed JSON body"
            data = json.loads(text)
        except (ValueError, RecursionError):
            return None, 400, "Malformed JSON body"
        if not isinstance(data, dict):
            return None, 400, "JSON body must be an object"
        return data, 200, ""

    # -- GET ---------------------------------------------------------------

    def do_GET(self):  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/health":
            self._send_json({"ok": True, "service": "lapis-webui", "version": VERSION, "rss_mb": _read_self_rss_mb()})
            return

        if path == "/favicon.ico":
            icon = (
                b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" '
                b'stroke="#829eff" stroke-width="1.75" stroke-linejoin="round">'
                b'<path d="M12 3l8 5v8l-8 5-8-5V8z"/><path d="M4 8l8 4 8-4M12 12v9"/></svg>'
            )
            self.send_response(200)
            self._send_security_headers(cache_control="public, max-age=86400")
            self.send_header("Content-Type", "image/svg+xml")
            self.send_header("Content-Length", str(len(icon)))
            self.end_headers()
            self._safe_write(icon)
            return

        if path in ("/", "/index.html", "/admin"):
            self._send_html(_APP_SHELL_HTML if self._auth_ok() else _LOGIN_HTML)
            return

        if path == "/static/login-earth.webp" or (
            path.startswith("/static/fonts/ibm-plex-sans-") and path.endswith(".woff2")
        ):
            self._send_static(path)
            return

        authed, auth_user, auth_role = self._auth_context()
        if not authed:
            self._send_json({"ok": False, "error": "Unauthorized"}, 401)
            return

        if path.startswith("/static/"):
            self._send_static(path)
            return

        lapis = self._lapis(actor=auth_user)

        if path.startswith("/api/v2/"):
            self._get_v2(path, parsed.query, lapis, auth_user, auth_role)
        elif path == "/api/dashboard":
            self._handle_dashboard(lapis, auth_user=auth_user, auth_role=auth_role)
        elif path == "/api/v5":
            self._handle_v5(lapis)
        elif path == "/api/snapshot":
            self._handle_snapshot(lapis, auth_user=auth_user, auth_role=auth_role)
        elif path == "/api/events":
            self._handle_events(lapis, parsed.query)
        elif path == "/api/scaler":
            self._handle_scaler(lapis)
        elif path == "/api/status":
            self._send_json(_build_status_dict(lapis, self.SOCK_PATH))
        elif path == "/api/storage":
            storage = _parse_storage_response(lapis.send("GET storage json"))
            self._send_json(storage, 200 if storage["ok"] else 503)
        elif path == "/api/ready":
            status = _build_status_dict(lapis, self.SOCK_PATH)
            ready = status.get("attached") and status.get("health") == "ready"
            self._send_json({"ok": ready, "health": status.get("health", "unavailable")}, 200 if ready else 503)
        elif path == "/api/config":
            self._handle_config(lapis)
        elif path == "/api/confirm-probe":
            if auth_role != "operator":
                self._send_json({"ok": False, "error": "Operator role required"}, 403)
                return
            reply = lapis.ok("GET confirm-probe")
            self._send_json({**reply, **({"probe": _parse_kv(reply["data"])} if reply["ok"] else {})})
        elif path == "/api/review":
            try:
                self._handle_review(lapis)
            except DaemonChanged:
                self._problem(409, "review_changed", "The daemon changed while loading the policy review.")
        elif path == "/api/revision":
            self._handle_revision(lapis, parsed.query)
        elif path == "/api/interfaces":
            self._handle_interfaces(lapis)
        elif path == "/api/blocked":
            self._handle_blocked(lapis)
        elif path == "/api/services":
            self._handle_services(lapis)
        elif path == "/api/mode":
            self._handle_mode(lapis)
        elif path == "/api/daemon":
            self._send_json(daemon_status(self.SOCK_PATH))
        elif path == "/api/history":
            self._handle_history(parsed.query)
        else:
            self._send_json({"ok": False, "error": "Not found"}, 404)

    def _problem(self, status, code, detail):
        return self._send_json({"ok": False, "type": "about:blank", "status": status, "title": code,
                                "code": code, "detail": detail, "error": detail}, status,
                               media_type="application/problem+json")

    def _sample(self, name, period, reader, *, epoch=None, timed=False):
        # A mutation invalidates in-flight samples as well as completed values.
        key = (self.SOCK_PATH, name)

        def result(stamp, value):
            return (value, max(0, round((time.monotonic() - stamp) * 1000))) if timed else value

        with self.sampler_lock:
            current = self.sampler_epoch.get(self.SOCK_PATH, 0)
            if epoch is None:
                epoch = current
            if current != epoch:
                return result(0, None)
            stamp, value, pending = self.sampler_cache.get(key, (0.0, None, None))
            if value is not None and time.monotonic() - stamp <= period:
                return result(stamp, value)
            leader = pending is None
            if leader:
                pending = threading.Event()
                self.sampler_cache[key] = (stamp, value, pending)
        if not leader:
            pending.wait(2)
            with self.sampler_lock:
                if self.sampler_epoch.get(self.SOCK_PATH, 0) != epoch:
                    return result(0, None)
                stamp, value, _ = self.sampler_cache.get(key, (0.0, None, None))
                return result(stamp, value if time.monotonic() - stamp <= period else None)
        newest = None
        started = time.monotonic()
        try:
            newest = reader()
        finally:
            with self.sampler_lock:
                current = self.sampler_cache.get(key)
                valid = current is not None and current[2] is pending
                if valid:
                    self.sampler_cache[key] = (started, newest, None)
                pending.set()
        return result(started, newest if valid else None)

    def _invalidate_samples(self):
        with self.sampler_lock:
            self.sampler_epoch[self.SOCK_PATH] = self.sampler_epoch.get(self.SOCK_PATH, 0) + 1
            for key in tuple(self.sampler_cache):
                if key[0] == self.SOCK_PATH:
                    _, _, pending = self.sampler_cache.pop(key)
                    if pending:
                        pending.set()

    @staticmethod
    def _daemon_identity(lapis):
        identity = lapis.ok("GET identity")
        fields = _parse_kv(identity["data"]) if identity["ok"] else {}
        key = fields.get("instance_id", "")
        return (key, fields.get("direction_counters") == "1") if OP_ID.fullmatch(key) else ("", False)

    def _read_v2_status(self, lapis):
        lapis.pin_snapshot_peer()
        snapshot = _build_status_dict(lapis, self.SOCK_PATH)
        if snapshot.get("running"):
            key, directional = self._daemon_identity(lapis)
            snapshot.update(instance_id=key, directional_verdicts=directional)
        snapshot["observed_ms"] = time.time_ns() // 1_000_000
        return snapshot

    def _read_v2_threats(self, lapis):
        lapis.pin_snapshot_peer()
        key, _ = self._daemon_identity(lapis)
        return {
            "instance_id": key,
            "blocks": parse_active_blocks(lapis.send("GET blocked")),
            "v5_sources": parse_v5_sources(lapis.send("GET v5-sources")),
            "observed_ms": time.time_ns() // 1_000_000,
        }

    def _read_v2_live(self, lapis, status):
        if status.get("instance_id"):
            lapis.pin_snapshot_peer()
            key, _ = self._daemon_identity(lapis)
            if key != status["instance_id"]:
                raise DaemonChanged
        payload = self._collect_events(lapis, status)
        directional = None
        if status.get("directional_verdicts") and status.get("attached"):
            reply = lapis.ok("GET directional-traffic")
            if reply["ok"]:
                try:
                    parsed = json.loads(reply["data"])
                except ValueError:
                    parsed = {}
                if (isinstance(parsed, dict) and parsed.get("instance_id") == status.get("instance_id")
                        and parsed.get("attachment") == (payload.get("traffic") or {}).get("attachment")):
                    directional = parsed
        return {**payload, "status": status, "directional": directional}

    def _get_v2(self, path, query, lapis, user, role):
        try:
            return self._get_v2_resource(path, query, lapis, user, role)
        except DaemonChanged:
            self._invalidate_samples()
            return self._problem(503, "daemon_changed", "The daemon changed while reading this view.")
        except ValueError:
            return self._problem(400, "invalid_query", "The read request is not valid.")
        except (OSError, sqlite3.Error):
            return self._problem(503, "read_unavailable", "The requested data source is unavailable.")

    def _get_v2_resource(self, path, query, lapis, user, role):
        store = self.OPERATIONS
        if path == "/api/v2/operations":
            return self._send_json({"ok": True, "available": store is not None,
                                    "operations": store.recent_operations(show_actor=role == "operator") if store else []})
        if path.startswith("/api/v2/operations/"):
            op = path.removeprefix("/api/v2/operations/")
            operation = store.operation(op, show_actor=role == "operator") if store and OP_ID.fullmatch(op) else None
            return self._send_json({"ok": True, "operation": operation}) if operation else self._problem(
                404, "operation_not_found", "This operation is outside the available journal.")
        if path == "/api/v2/history":
            qs = urllib.parse.parse_qs(query, max_num_fields=8)
            span = qs.get("range", ["15m"])[0]
            vector = qs.get("vector", [""])[0]
            selected = qs.get("event", [""])[0]
            kind = qs.get("kind", [""])[0]
            side = qs.get("side", [""])[0]
            end = qs.get("end", [""])[0]
            session = qs.get("session", [""])[0]
            if (span not in RANGES or side not in ("", "outside", "inside")
                    or kind not in ("", "window", "mode", "block", "v5_src", "operation", "start") or (vector and vector not in ("arp", "icmp", "tcp", "udp", "dns"))
                    or (selected and not OP_ID.fullmatch(selected)) or (end and not re.fullmatch(r"[0-9]{1,15}", end))
                    or (session not in ("", "utc") and not OP_ID.fullmatch(session))):
                return self._problem(400, "bad_history_query", "Choose a supported time range and filter.")
            replay = store.replay(span, int(end) if end else None, vector or None, selected or None,
                                  kind or None, side or None, session or None) if store else {}
            return self._send_json({"ok": True, "available": False, **replay})
        with self.sampler_lock:
            epoch = self.sampler_epoch.get(self.SOCK_PATH, 0)
        if path == "/api/v2/links":
            status = self._sample("status", 1.5, lambda: self._read_v2_status(lapis), epoch=epoch)
            if not status:
                return self._problem(503, "status_pending", "The daemon status is still being read.")
            return self._send_json({"ok": True, "rates": INTERFACE_RATES.sample(status), "status": status})
        if path == "/api/v2/readiness":
            readiness = self._sample("readiness", 10, lambda: {
                "v5": parse_v5_status(lapis.send("GET v5-status")),
                "service_probe": _read_service_probe(
                    _find_probe_report(self.PROBE_REPORT, self.TELEMETRY_LOG),
                    follow_symlinks=bool(self.PROBE_REPORT),
                ),
            }, epoch=epoch)
            return self._send_json({"ok": True, **readiness}) if readiness else self._problem(
                503, "readiness_pending", "Daemon readiness is still being read.")
        if path == "/api/v2/threats":
            threats = self._sample("threats", 2, lambda: self._read_v2_threats(lapis), epoch=epoch)
            return self._send_json({"ok": True, **threats}) if threats else self._problem(
                503, "inventory_pending", "The active threat inventory is still being read.")
        if path not in ("/api/v2/status", "/api/v2/live", "/api/v2/overview"):
            return self._problem(404, "not_found", "Unknown read endpoint.")
        status, age_ms = self._sample("status", 1.5, lambda: self._read_v2_status(lapis), epoch=epoch, timed=True)
        if status is None:
            return self._problem(503, "status_pending", "The daemon status is still being read.")
        session = {"auth_user": user, "auth_role": role, "operations_ready": store is not None}
        if path == "/api/v2/status":
            return self._send_json({"ok": True, "status": {**status, "sample_age_ms": age_ms}, **session})
        live = self._sample("live", 1.5, lambda: self._read_v2_live(lapis, status), epoch=epoch)
        if live is None:
            return self._problem(503, "live_pending", "The live sample is still being read.")
        if live["status"].get("instance_id") != status.get("instance_id"):
            raise DaemonChanged
        if path == "/api/v2/live":
            return self._send_json({**live, **session})
        overview = self._sample("overview", 10, lambda: collect_dashboard_payload(
            lapis, self.SOCK_PATH, telemetry_log=self.TELEMETRY_LOG, probe_report=self.PROBE_REPORT,
            live=live, include_inventory=False,
        ), epoch=epoch)
        if overview and overview["status"].get("instance_id") != status.get("instance_id"):
            raise DaemonChanged
        return self._send_json({**overview, **session}) if overview else self._problem(
            503, "overview_pending", "Overview data is still being read.")

    def _post_operation(self, lapis, actor, role, body):
        kinds = {"stage", "block", "unblock", "attach", "detach", "mode", "commit", "confirm", "rollback",
                 "discard", "cancel-commit", "daemon/start", "daemon/stop", "daemon/restart"}
        action, op, instance, args = (body.get(key) for key in ("action", "id", "instance", "arguments"))
        if (not isinstance(action, str) or action not in kinds or not isinstance(op, str) or not OP_ID.fullmatch(op)
                or not isinstance(instance, str) or not isinstance(args, dict)):
            return self._problem(400, "invalid_operation", "Send a supported action with its operation ID and arguments.")
        lifecycle = action.startswith("daemon/")
        if action != "daemon/start" and not OP_ID.fullmatch(instance):
            return self._problem(409, "instance_required", "Reconnect to an updated daemon before making a change.")

        store = self.OPERATIONS
        outcome = "unavailable"
        if store:
            try:
                outcome, operation = store.reserve(op, actor, action, instance, args)
            except (OSError, sqlite3.Error):
                pass
        if outcome == "unavailable" and action not in ("rollback", "cancel-commit"):
            return self._problem(503, "journal_unavailable", "The operation journal is unavailable. No change was sent.")
        if outcome == "conflict":
            return self._problem(409, "operation_conflict", "The operation ID belongs to a different action.")
        if outcome == "existing":
            if operation["state"] == "rejected":
                return self._send_json({"ok": False, "operation": operation, "replayed": True,
                                        "code": "operation_rejected", "error": "The previous request was rejected."}, 409)
            return self._send_json({"ok": True, "operation": operation, "replayed": True},
                                   202 if operation["state"] in ("pending", "unknown") else 200)

        if not lifecycle:
            lapis.operation = (instance, op)
        on_complete = (lambda phase: self._record_lifecycle(store, op, phase)) if lifecycle else None
        self._operation_capture = True
        self._operation_response = ({"ok": False}, 500)
        try:
            self._dispatch_mutation("/api/" + action, args, lapis, role, instance=instance if lifecycle else "",
                                    on_complete=on_complete)
        finally:
            self._operation_capture = False
        result, status = self._operation_response
        detail = result.get("error") or result.get("data")
        if action == "confirm" and detail in ("kernel confirmed; persistence pending", "confirmed persistence=pending"):
            result = {**result, "ok": True, "persistence": "pending"}
        if action == "rollback" and detail == "rolled-back recovery=pending":
            result = {**result, "recovery": "pending"}
        if detail in ("daemon instance changed", "draft or trial changed; reload review", "draft changed; reload review",
                      "draft changed; reload the current values"):
            result["code"] = "state_changed"
            status = 409
        uncertain = lapis.delivery_uncertain or status == 500
        state = "unknown" if uncertain else "accepted" if result.get("ok") else "rejected"
        journal_available = outcome == "new"
        if journal_available:
            try:
                if action == "rollback" and result.get("recovery") == "pending":
                    store.finish(op, state, stage="rollback:restoring")
                else:
                    store.finish(op, state)
            except (OSError, sqlite3.Error):
                journal_available = False
        self._invalidate_samples()
        operation = {"id": op, "action": action, "state": state}
        if uncertain:
            result, status = {"ok": True}, 202
        return self._send_json({**result, "operation": operation, "journal_available": journal_available}, status)

    def _record_lifecycle(self, store, operation, phase):
        try:
            store.finish_lifecycle(operation, phase)
        except (OSError, sqlite3.Error):
            pass
        self._invalidate_samples()

    def _handle_history(self, query_str: str):
        qs = urllib.parse.parse_qs(query_str)
        rng = (qs.get("range") or ["15m"])[0]
        window_s = {"15m": 900, "1h": 3600, "6h": 21600, "24h": 86400}.get(rng, 900)
        log_path = _find_telemetry_log(self.TELEMETRY_LOG)
        self._send_json(_read_history(log_path, window_s=window_s,
                                      follow_symlinks=bool(self.TELEMETRY_LOG)))

    def _collect_events(self, lapis: LapisSocket, status=None):
        st = status if status is not None else _build_status_dict(lapis, self.SOCK_PATH)
        modes = []
        traffic = None
        if st.get("attached"):
            reply = lapis.ok("GET traffic")
            if reply["ok"]:
                sample = _parse_kv(reply["data"])
                if sample.get("attachment") and all(
                    re.fullmatch(r"[0-9]+", sample.get(key, "")) for key in ("sample_ns", "rx", "pass", "drop")
                ):
                    traffic = sample
        if st.get("running"):
            raw_mode = lapis.send("GET mode")
            if not raw_mode.startswith("ERR"):
                modes = _parse_mode(raw_mode)
        log_path = _find_telemetry_log(self.TELEMETRY_LOG)
        recent = _read_recent_events(log_path, limit=16, follow_symlinks=bool(self.TELEMETRY_LOG))
        payload = {
            "ok": True,
            "ts": round(time.time(), 3),
            "running": st.get("running"),
            "attached": st.get("attached"),
            "topology": st.get("topology"),
            "active_topology": st.get("active_topology"),
            "out_if": st.get("out_if", ""),
            "in_if": st.get("in_if", ""),
            "xdp_out": st.get("xdp_out"),
            "xdp_in": st.get("xdp_in"),
            "xdp_policy": st.get("xdp_policy"),
            "health": st.get("health", "unknown"),
            "health_reason": st.get("health_reason"),
            "running_mode": st.get("running_mode", ""),
            "window_ms": st.get("window_ms", ""),
            "running_gen": st.get("running_gen", ""),
            "interface_rates": INTERFACE_RATES.sample(st),
            "verdict_breakdown": verdict_breakdown(recent, traffic, st.get("window_ms", "")),
            "pending_confirm": st.get("pending_confirm", False),
            "confirm_remaining_s": st.get("confirm_remaining_s", 0.0),
            "modes": modes,
            "traffic": traffic,
            "recent_events": recent,
        }
        return payload

    def _handle_events(self, lapis: LapisSocket, query_str: str):
        qs = urllib.parse.parse_qs(query_str)
        payload = self._collect_events(lapis)
        accept = (self.headers.get("Accept", "") or "").lower()
        want_sse = "text/event-stream" in accept or (qs.get("stream") == ["1"]) or (qs.get("format") == ["sse"])
        if want_sse:
            frame = f"retry: 2000\nevent: telemetry\ndata: {json.dumps(payload)}\n\n".encode("utf-8")
            self.send_response(200)
            self._send_security_headers(cache_control="no-cache")
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("X-Accel-Buffering", "no")
            self.send_header("Content-Length", str(len(frame)))
            self.end_headers()
            self._safe_write(frame)
            return
        self._send_json(payload)

    def _handle_dashboard(self, lapis: LapisSocket, auth_user: str = "", auth_role: str = "operator"):
        payload = collect_dashboard_payload(
            lapis,
            self.SOCK_PATH,
            auth_user=auth_user,
            auth_role=auth_role,
            telemetry_log=self.TELEMETRY_LOG,
            probe_report=self.PROBE_REPORT,
        )
        self._send_json(payload)

    def _handle_v5(self, lapis: LapisSocket):
        self._send_json({
            "ok": True,
            "v5": parse_v5_status(lapis.send("GET v5-status")),
            "v5_sources": parse_v5_sources(lapis.send("GET v5-sources")),
            "tcp_observer": parse_tcp_observer(lapis.send("GET tcp-observer")),
        })

    def _handle_scaler(self, lapis: LapisSocket):
        raw = lapis.send("GET scaler json")
        if raw.startswith("OK "):
            try:
                data = json.loads(raw[3:].strip())
                if isinstance(data, dict):
                    self._send_json({"ok": True, **data})
                    return
            except ValueError:
                pass
        self._send_json({"ok": False, "error": raw})

    def _handle_snapshot(self, lapis: LapisSocket, auth_user: str = "", auth_role: str = "operator"):
        st = _build_status_dict(lapis, self.SOCK_PATH)
        modes = []
        blocked_count = None
        traffic = None
        if st.get("attached"):
            reply = lapis.ok("GET traffic")
            if reply["ok"]:
                sample = _parse_kv(reply["data"])
                if sample.get("attachment") and all(
                    re.fullmatch(r"[0-9]+", sample.get(key, "")) for key in ("sample_ns", "rx", "pass", "drop")
                ):
                    traffic = sample
        if st.get("running"):
            raw_mode = lapis.send("GET mode")
            if not raw_mode.startswith("ERR"):
                modes = _parse_mode(raw_mode)
            raw_blk = lapis.send("GET blocked-count").strip()
            if re.fullmatch(r"OK [0-9]{1,10}", raw_blk):
                blocked_count = int(raw_blk[3:])
        self._send_json({
            "ok": True,
            "auth_user": auth_user,
            "auth_role": auth_role,
            "status": st,
            "modes": modes,
            "blocked_count": blocked_count,
            "traffic": traffic,
            "storage": _parse_storage_response(lapis.send("GET storage json")) if st.get("running") else None,
            "service_probe": _read_service_probe(
                _find_probe_report(self.PROBE_REPORT, self.TELEMETRY_LOG),
                follow_symlinks=bool(self.PROBE_REPORT),
            ),
            "host": collect_host_info(lapis, bool(st.get("running"))),
        })

    @staticmethod
    def _config(lapis: LapisSocket, command: str):
        reply = lapis.ok(command)
        if not reply["ok"]:
            return {"ok": False, "error": reply["data"], "classes": [], "flags_parsed": {}}
        cfg = _parse_config_response(reply["raw"])
        cfg["ok"] = True
        cfg["flags_parsed"] = _parse_flags_bitmask(cfg.get("flags", 0))
        return cfg

    def _handle_config(self, lapis: LapisSocket):
        self._send_json(self._config(lapis, "GET config"))

    def _handle_review(self, lapis: LapisSocket):
        lapis.pin_snapshot_peer()
        initial = lapis.ok("GET running")
        initial_running = _parse_kv(initial["data"]) if initial["ok"] else {}
        candidate = self._config(lapis, "GET config")
        if not candidate.get("generation"):
            self._send_json({"ok": False, "error": candidate.get("error", "This editor requires a matching daemon build.")}, 503)
            return
        running = self._config(lapis, "GET running-config")
        active_services = lapis.ok("GET services")
        draft_services = lapis.ok("GET candidate-services")
        revs_json = _parse_revisions_json(lapis.send("GET revisions json"))
        revs_raw = "" if revs_json["supported"] else lapis.send("REVISIONS")
        latest = self._config(lapis, "GET config")
        status = _build_status_dict(lapis, self.SOCK_PATH)
        if not (initial_running.get("running_revision") and status.get("running_revision") and
                running["ok"] and active_services["ok"] and draft_services["ok"] and status["running"]):
            self._send_json({"ok": False, "error": "Active or draft policy unavailable."}, 503)
            return
        initial_running.setdefault("running_tree_id", initial_running.get("running_revision", ""))
        identity = ("running_gen", "running_revision", "running_tree_id")
        if (candidate["generation"] != latest.get("generation") or
                any(initial_running.get(key) != status.get(key) for key in identity)):
            self._send_json({"ok": False, "code": "review_changed",
                             "error": "The effective policy or candidate changed while loading. Refresh review."}, 409)
            return
        if revs_json["supported"]:
            revs = revs_json["revisions"]
            revs_supported = True
            current_tree_id = revs_json.get("current_tree_id") or running.get("tree_id") or running.get("revision", "")
            cand_base_rev = revs_json.get("candidate_base_revision") or status.get("candidate_base_revision") or running.get("revision", "")
            cand_base_tree = revs_json.get("candidate_base_tree_id") or current_tree_id
        else:
            legacy = _parse_revisions(revs_raw)
            revs = []
            for idx, item in enumerate(legacy):
                nxt = legacy[idx + 1]["revision"] if idx + 1 < len(legacy) else ""
                revs.append({**item, "rev": int(item["revision"]), "tree_id": item["revision"], "parent_rev": nxt, "label": ""})
            revs_supported = revs_raw.startswith("OK revisions=")
            current_tree_id = running.get("tree_id") or running.get("revision", "")
            cand_base_rev = status.get("candidate_base_revision") or running.get("revision", "")
            cand_base_tree = current_tree_id
        status["instance_id"], _ = self._daemon_identity(lapis)
        self._send_json({"ok": True, "candidate": candidate, "running": running, "status": status,
                         "running_services": _parse_services(active_services["raw"]),
                         "candidate_services": _parse_services(draft_services["raw"]),
                         "revisions": revs,
                         "revisions_supported": revs_supported,
                         "revision_retention_limit": revs_json.get("retention_limit"),
                         "current_tree_id": current_tree_id,
                         "candidate_base_revision": cand_base_rev,
                         "candidate_base_tree_id": cand_base_tree})

    def _handle_revision(self, lapis: LapisSocket, query_str: str):
        qs = urllib.parse.parse_qs(query_str)
        rev = (qs.get("rev") or [""])[0].strip()
        if not re.fullmatch(r"[0-9]{1,20}", rev) or int(rev) < 1:
            self._send_json({"ok": False, "error": "Valid revision number required"}, 400)
            return
        cfg = self._config(lapis, f"GET revision {rev}")
        svcs = lapis.ok(f"GET revision-services {rev}")
        if not cfg.get("ok") or not svcs.get("ok"):
            self._send_json({"ok": False, "error": cfg.get("error") or svcs.get("data") or "Saved revision not found"}, 404)
            return
        revs_json = _parse_revisions_json(lapis.send("GET revisions json"))
        meta = next((item for item in revs_json.get("revisions", []) if item.get("revision") == rev), None)
        if not meta:
            meta = {
                "revision": rev,
                "rev": int(rev),
                "parent_rev": cfg.get("parent_revision", ""),
                "tree_id": cfg.get("tree_id") or rev,
                "mtime": 0,
                "mode": cfg.get("mode", "observe"),
                "label": "",
            }
        self._send_json({
            "ok": True,
            "revision": rev,
            "meta": meta,
            "config": cfg,
            "services": _parse_services(svcs["raw"]),
        })

    def _handle_interfaces(self, lapis: LapisSocket):
        raw = lapis.send("GET interfaces json")
        if raw.startswith("ERR"):
            self._send_json({"ok": False, "error": raw, "interfaces": _local_interfaces()})
            return
        self._send_json({"ok": True, "interfaces": _parse_interfaces(raw)})

    def _handle_blocked(self, lapis: LapisSocket):
        raw = lapis.send("GET blocked")
        if raw.startswith("ERR"):
            self._send_json({"ok": False, "error": raw, "blocked": []})
            return
        self._send_json({"ok": True, "blocked": _parse_blocked(raw)})

    def _handle_services(self, lapis: LapisSocket):
        self._send_json(collect_services(lapis))

    def _handle_mode(self, lapis: LapisSocket):
        raw = lapis.send("GET mode")
        if raw.startswith("ERR"):
            self._send_json({"ok": False, "error": raw, "classes": []})
            return
        self._send_json({"ok": True, "classes": _parse_mode(raw)})

    # -- POST --------------------------------------------------------------

    def do_POST(self):  # noqa: N802
        if not self._csrf_ok():
            self._send_json({"ok": False, "error": "CSRF check failed"}, 403)
            return

        path = urllib.parse.urlparse(self.path).path
        body, status, err = self._read_json_body()
        if body is None:
            self._send_json({"ok": False, "error": err}, status)
            return

        if path == "/api/login":
            self._handle_login(body)
            return

        if path == "/api/logout":
            with self.sessions_lock:
                self.sessions.pop(self._session_cookie(), None)
            self._send_json({"ok": True}, extra_headers=[
                ("Set-Cookie", f"{COOKIE_NAME}=; Max-Age=0; {self._cookie_attrs()}")
            ])
            return

        authed, auth_user, auth_role = self._auth_context()
        if not authed:
            self._send_json({"ok": False, "error": "Unauthorized"}, 401)
            return

        if path.startswith("/static/"):
            self._send_static(path)
            return

        if auth_role == "observer":
            self._send_json({"ok": False, "error": "Observer role is read-only", "role": "observer"}, 403)
            return

        lapis = self._lapis(actor=auth_user)

        if path == "/api/v2/operations":
            self._post_operation(lapis, auth_user, auth_role, body)
            return
        self._dispatch_mutation(path, body, lapis, auth_role)

    def _dispatch_mutation(self, path, body, lapis, auth_role, *, instance="", on_complete=None):
        callback = {"on_complete": on_complete} if on_complete is not None else {}
        try:
            if path == "/api/set":
                self._post_set(lapis, body)
            elif path == "/api/mode":
                if auth_role != "operator":
                    self._send_json({"ok": False, "error": "Operator role required"}, 403)
                    return
                with attachment_operation() as available:
                    if available:
                        response = self._mode_reply(lapis, body)
                    else:
                        response = {"ok": False, "error": "Wait for the current engine operation to finish."}, 409
                self._send_json(*response)
            elif path == "/api/v5/config":
                self._post_v5_config(lapis, body)
            elif path == "/api/daemon/start":
                res, code = start_daemon(self.SOCK_PATH, body, **callback)
                self._send_json(res, code)
            elif path == "/api/daemon/stop":
                res, code = stop_daemon(self.SOCK_PATH, instance, **callback) if instance else stop_daemon(self.SOCK_PATH, **callback)
                self._send_json(res, code)
            elif path == "/api/daemon/restart":
                res, code = (restart_daemon(self.SOCK_PATH, body or None, instance, **callback) if instance
                             else restart_daemon(self.SOCK_PATH, body or None, **callback))
                self._send_json(res, code)
            elif path == "/api/stage":
                self._post_stage(lapis, body)
            elif path in ("/api/attach", "/api/detach"):
                with attachment_operation() as available:
                    if not available:
                        response = {"ok": False, "error": "An engine operation is in progress. Wait for it to finish and refresh the packet path."}, 409
                    elif path == "/api/attach":
                        response = self._attach_reply(lapis, body)
                    else:
                        response = self._attachment_reply(lapis.ok("DETACH", include_actor=True))
                self._send_json(*response)
            elif path == "/api/block":
                self._post_block(lapis, body)
            elif path == "/api/block-preview":
                self._post_block(lapis, body, preview=True)
            elif path == "/api/unblock":
                self._post_unblock(lapis, body)
            elif path == "/api/validate":
                self._post_validate(lapis, body)
            elif path == "/api/promote-scaler":
                cls_name = str(body.get("class", "all")).strip() or "all"
                if cls_name not in ("all", "arp", "icmp", "tcp", "udp", "dns"):
                    self._send_json({"ok": False, "error": "Invalid class for scaler promotion"}, 400)
                    return
                cmd = "PROMOTE-SCALER" if cls_name == "all" else f"PROMOTE-SCALER {cls_name}"
                self._send_json(lapis.ok(cmd, include_actor=True))
            elif path == "/api/commit":
                secs = body.get("seconds", 30)
                generation = body.get("generation")
                label = body.get("label", "")
                if type(secs) is not int or not 1 <= secs <= 3600 or not self._valid_generation(generation):
                    self._send_json({"ok": False, "error": "Provide a 1–3600 second timeout and the current draft generation."}, 400)
                    return
                if not isinstance(label, str) or len(label) > 95 or any(ch in label for ch in "\r\n\0|"):
                    self._send_json({"ok": False, "error": "Commit note must be a single line under 96 characters."}, 400)
                    return
                clean_label = re.sub(r"[\x00-\x1f\x7f]+", "", label).strip()
                cmd = f"COMMIT {secs} IF {generation}"
                if clean_label:
                    cmd += f" LABEL {clean_label}"
                with attachment_operation() as available:
                    if available:
                        reply = lapis.ok(cmd, include_actor=True)
                if available:
                    self._send_json(reply)
                else:
                    self._send_json({"ok": False, "code": "engine_operation_pending",
                                     "error": "Wait for the current engine operation to finish."}, 409)
            elif path == "/api/revision-delete":
                revision = body.get("revision")
                generation = body.get("generation")
                if (not self._valid_generation(revision) or not 0 < int(revision) < 2**64
                        or not self._valid_generation(generation)):
                    self._send_json({"ok": False, "error": "Provide a saved revision and reload the draft review."}, 400)
                    return
                reply = lapis.ok(f"DELETE-REVISION {revision} IF {generation}", include_actor=True)
                if not reply["ok"]:
                    reply["error"] = reply["data"]
                self._send_json(reply, 200 if reply["ok"] else 409)
            elif path in ("/api/confirm", "/api/rollback", "/api/discard", "/api/cancel-commit"):
                generation = body.get("generation")
                if not self._valid_generation(generation):
                    self._send_json({"ok": False, "error": "Reload the current draft review."}, 400)
                    return
                self._send_json(lapis.ok(f"{path.rsplit('/', 1)[1].upper()} IF {generation}", include_actor=True))
            else:
                self._send_json({"ok": False, "error": "Not found"}, 404)
        except Exception:  # noqa: BLE001
            traceback.print_exc()
            self._send_json({"ok": False, "error": "Internal WebUI error"}, 500)

    @staticmethod
    def _valid_generation(value):
        return isinstance(value, str) and re.fullmatch(r"[0-9]{1,20}", value) is not None

    def _post_validate(self, lapis: LapisSocket, body: dict):
        if "generation" not in body:
            self._send_json(lapis.ok("VALIDATE", include_actor=True))
            return
        generation = body["generation"]
        if not self._valid_generation(generation) or not 0 <= int(generation) < 2**64:
            self._send_json({"ok": False, "error": "Provide the current candidate generation."}, 400)
            return
        reply = lapis.ok(f"VALIDATE IF {generation}", include_actor=True)
        result = reply["data"].strip()
        if not reply["ok"]:
            if result == "candidate_changed":
                self._send_json({"ok": False, "code": "candidate_changed",
                                 "error": "The candidate changed. Refresh review and validate again."}, 409)
            elif result == "unknown command":
                self._send_json({"ok": False, "code": "guarded_validation_unavailable",
                                 "error": "Update the LAPIS daemon to enable generation-checked validation."}, 503)
            else:
                self._send_json(reply, 422)
            return
        if _parse_kv(result).get("generation") != str(int(generation)):
            self._send_json({"ok": False, "code": "guarded_validation_unavailable",
                             "error": "The daemon did not verify the requested candidate generation."}, 503)
            return
        self._send_json({**reply, "generation": generation})

    def _post_v5_config(self, lapis: LapisSocket, body: dict):
        generation = body.get("generation")
        if not self._valid_generation(generation):
            self._send_json({"ok": False, "error": "Provide the current draft generation."}, 400)
            return
        commands = []
        v5_mode = body.get("v5_mode")
        if v5_mode is not None:
            if v5_mode not in ("macro-only", "two-tier", "shadow"):
                self._send_json({"ok": False, "error": "v5_mode must be macro-only, two-tier, or shadow."}, 400)
                return
            commands.append(f"SET v5-mode {v5_mode}")
        macro_engine = body.get("macro_engine")
        if macro_engine is not None:
            if macro_engine not in ("r-plus", "hst", "loda"):
                self._send_json({"ok": False, "error": "macro_engine must be r-plus, hst, or loda."}, 400)
                return
            commands.append(f"SET macro-engine {macro_engine}")
        if body.get("rebaseline") is True:
            commands.append("SET v5-rebaseline")
        if not commands:
            self._send_json({"ok": False, "error": "Specify v5_mode, macro_engine, or rebaseline."}, 400)
            return
        self._post_stage(lapis, {"generation": generation, "commands": commands})

    def _post_stage(self, lapis: LapisSocket, body):
        commands = body.get("commands")
        generation = body.get("generation")
        if (not self._valid_generation(generation) or not isinstance(commands, list) or not 1 <= len(commands) <= 40 or
                any(not isinstance(cmd, str) or not re.fullmatch(r"SET [ -~]+", cmd) or "|" in cmd for cmd in commands)):
            self._send_json({"ok": False, "error": "Invalid draft or command format."}, 400)
            return
        command = f"STAGE {generation} " + "|".join(commands)
        if len(command) >= CONTROL_LINE_BYTES:
            self._send_json({"ok": False, "error": "Draft changes exceed the request limit."}, 400)
            return
        reply = lapis.ok(command, include_actor=True)
        if not reply["ok"]:
            reply["error"] = reply["data"]
        self._send_json(reply)

    def _post_set(self, lapis: LapisSocket, body: dict):
        cmd = str(body.get("cmd", "")).strip()
        generation = body.get("generation")
        if not cmd or not self._valid_generation(generation):
            self._send_json({"ok": False, "error": "Provide a command and the current draft generation."}, 400)
            return
        if any(ch in cmd for ch in "\r\n\0|"):
            self._send_json({"ok": False, "error": "Invalid character in command"}, 400)
            return
        if not re.fullmatch(r"(SET|GET) [ -~]+", cmd) or len(cmd.encode("utf-8")) >= CONTROL_LINE_BYTES:
            self._send_json({"ok": False, "error": "Only bounded SET/GET commands allowed via /api/set"}, 400)
            return
        if cmd.startswith("SET "):
            self._post_stage(lapis, {"generation": generation, "commands": [cmd]})
        else:
            self._send_json(lapis.ok(cmd))

    def _mode_reply(self, lapis: LapisSocket, body: dict):
        mode = str(body.get("mode", "")).strip().lower()
        if mode not in ("observe", "enforce"):
            return {"ok": False, "error": "Mode must be observe or enforce."}, 400
        if lapis.operation:
            return self._direct_mode_reply(lapis, mode, body.get("generation"))

        status = _build_status_dict(lapis, self.SOCK_PATH)
        if not status.get("running"):
            return {"ok": False, "error": status.get("daemon_error") or "Daemon is offline."}, 409
        if status.get("attached") is not True:
            return {"ok": False, "error": "Attach an XDP interface in Network → XDP Attachment first."}, 409
        if status.get("pending_confirm") or status.get("commit_preparing"):
            return {"ok": False, "error": "Finish or cancel the active commit trial first."}, 409
        if status.get("mode_commit") != "1":
            return {"ok": False, "error": "The running daemon predates the mode switch. Restart LAPIS with the rebuilt binary from Network → Daemon or its launch command."}, 409
        if status.get("confirm_probe") != "not_required":
            error = ("Configure the daemon's TCP confirmation probe first." if status.get("confirm_probe") == "unconfigured"
                     else "Change mode in Policy and use Commit to verify the TCP confirmation probe.")
            return {"ok": False, "error": error}, 409

        commit_res = lapis.ok(f"COMMIT MODE {mode}", include_actor=True)
        if not commit_res["ok"]:
            return {"ok": False, "error": commit_res["data"] or "Failed to apply mode."}, 409
        if commit_res["data"] == "unchanged":
            return {"ok": True, "mode": mode, "unchanged": True}, 200
        trial_generation = _parse_kv(commit_res["data"]).get("generation")
        if not self._valid_generation(trial_generation):
            return {"ok": False, "error": "Could not verify the mode trial. Check Commit."}, 409
        if commit_res["data"].startswith("preparing-commit "):
            active = self._wait_mode_commit(lapis, "commit_preparing")
            if not active or active.get("pending_confirm") != "1" or active.get("mode") != mode:
                return {"ok": False, "error": "The mode trial did not become active. Check Commit."}, 409

        confirm_res = lapis.ok(f"CONFIRM IF {trial_generation}", include_actor=True)
        if not confirm_res["ok"]:
            return {"ok": False, "error": confirm_res["data"] or "Failed to confirm mode."}, 409
        if _parse_kv(confirm_res["data"]).get("persistence") == "pending":
            active = self._wait_mode_commit(lapis, "pending_confirm")
            if not active or active.get("mode") != mode:
                return {"ok": False, "error": "Mode was confirmed, but saving has not completed. Check Commit."}, 409
        return {"ok": True, "mode": mode, "generation": str(int(trial_generation) + 1)}, 200

    def _direct_mode_reply(self, lapis: LapisSocket, mode: str, generation):
        if not self._valid_generation(generation):
            return {"ok": False, "error": "Refresh the running mode and try again."}, 400
        lapis.pin_snapshot_peer()
        reply = lapis.ok(f"COMMIT MODE {mode} IF {generation}", include_actor=True)
        if not reply["ok"]:
            return {"ok": False, "error": reply["data"] or "Failed to apply mode."}, 409
        if reply["data"] == "unchanged":
            return {"ok": True, "mode": mode, "unchanged": True}, 200
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline:
            raw = lapis.send("GET running", deadline=deadline)
            if not raw.startswith("OK "):
                break
            status = _parse_kv(raw)
            if status.get("commit_preparing") == "0":
                if status.get("commit_preparation") in ("failed", "cancelled", "timeout"):
                    return {"ok": False, "error": "The daemon could not apply the protection mode."}, 409
                if status.get("pending_confirm") == "0" and status.get("mode") == mode:
                    return {"ok": True, "mode": mode}, 200
            time.sleep(0.05)
        lapis.delivery_uncertain = True
        return {"ok": False, "error": "The mode switch is still being verified."}, 503

    @staticmethod
    def _wait_mode_commit(lapis: LapisSocket, field: str):
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            raw = lapis.send("GET running", deadline=deadline)
            if not raw.startswith("OK "):
                break
            status = _parse_kv(raw)
            if status.get(field) == "0":
                return status
            time.sleep(0.05)
        return None

    def _attach_reply(self, lapis: LapisSocket, body: dict):
        out = str(body.get("out", "")).strip()
        inn = str(body.get("in", "")).strip()
        mode = body.get("mode", "auto")
        if mode not in ("auto", "native", "generic"):
            return {"ok": False, "error": "XDP mode must be Auto, Native, or Generic"}, 400
        if not out or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", out):
            return {"ok": False, "error": "Invalid interface name"}, 400
        st = _build_status_dict(lapis, self.SOCK_PATH)
        if not st.get("running"):
            return {"ok": False, "error": "The engine is unavailable. Open Network → Daemon and check the control connection."}, 503
        topology = st.get("topology", "inline")
        requested = body.get("topology", topology)
        if requested not in ("host", "inline"):
            return {"ok": False, "error": "Select Host or Inline to attach XDP."}, 400
        if requested != topology:
            target = "Host" if requested == "host" else "Inline"
            return {"ok": False, "error": f"Switching to {target} requires a daemon restart. Apply the target topology from Network → Daemon."}, 409
        is_host = topology == "host"
        # Omitting Auto also works with daemon builds that predate explicit modes.
        suffix = "" if mode == "auto" else f" {mode}"
        if is_host:
            if inn:
                return {"ok": False, "error": "Host topology attaches one interface"}, 400
            reply = lapis.ok(f"ATTACH {out}{suffix}", include_actor=True)
        else:
            if not inn:
                return {"ok": False, "error": "Select an Outside and an Inside interface for Inline."}, 400
            if out == inn:
                return {"ok": False, "error": "Select different Outside and Inside interfaces for Inline."}, 400
            if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", inn):
                return {"ok": False, "error": "Invalid interface name"}, 400
            reply = lapis.ok(f"ATTACH {out} {inn}{suffix}", include_actor=True)
        if reply["ok"]:
            reply["native_fallback"] = _parse_kv(reply["data"]).get("native_fallback", "0") in ("1", "2", "3")
        return self._attachment_reply(reply)

    @staticmethod
    def _attachment_reply(reply: dict):
        code = 200
        if not reply["ok"]:
            detail = reply["data"]
            reply["error"] = topology_error(detail)
            if detail in ("root privileges required", "scheduler privileges required") or detail.startswith("permission denied"):
                code = 403
                if detail == "root privileges required":
                    reply["error"] = "Detaching XDP requires root. Run lapisctl DETACH from a root shell."
            elif detail.startswith(("socket not found", "connection refused", "daemon response timed out")):
                code = 503
        return reply, code

    def _post_block(self, lapis: LapisSocket, body: dict, preview=False):
        ttl = body.get("ttl", 60)
        if type(ttl) is not int or not 1 <= ttl <= 86400:
            self._send_json({"ok": False, "error": "Block duration must be 1–86400 seconds."}, 400)
            return
        if preview:
            self._post_ingress_block(lapis, body, None, "", ttl)
        else:
            self._post_acl(lapis, body, "BLOCK", f" {ttl}")

    def _post_unblock(self, lapis: LapisSocket, body: dict):
        if "ipv6" not in body:
            self._post_acl(lapis, body, "UNBLOCK")
            return
        source = body["ipv6"]
        try:
            if set(body) != {"ipv6"} or not isinstance(source, str) or "%" in source:
                raise ValueError
            net = ipaddress.IPv6Network(source, strict=False)
            if net.prefixlen not in (64, 128) or net.network_address.is_unspecified or (
                net.network_address.is_loopback or net.network_address.is_multicast
            ):
                raise ValueError
        except ValueError:
            self._send_json({"ok": False, "error": "Choose a unicast IPv6 address or /64 prefix."}, 400)
            return
        self._send_json(lapis.ok(f"UNBLOCK-IPV6 {net}", include_actor=True))

    def _post_acl(self, lapis: LapisSocket, body: dict, action, suffix=""):
        if "protocol" in body:
            self._post_ingress_block(lapis, body, action, suffix)
            return
        cls = body.get("class", "all")
        ip = body.get("ip")
        if "dport" in body or "dst" in body:
            dport, dst = body.get("dport"), body.get("dst")
            if cls not in ("tcp", "udp") or type(dport) is not int or not 1 <= dport <= 65535:
                self._send_json({"ok": False, "error": "Choose TCP or UDP and a destination port from 1 to 65535."}, 400)
                return
            try:
                if not isinstance(dst, str) or not isinstance(ip, str):
                    raise ValueError
                target = ipaddress.IPv4Address(dst)
                if ip != "any":
                    source = ipaddress.IPv4Address(ip)
                    if not int(source):
                        raise ValueError
                if not int(target):
                    raise ValueError
            except ValueError:
                self._send_json({"ok": False, "error": "Provide a destination IPv4 and a source IPv4 or 'any'."}, 400)
                return
            self._send_json(lapis.ok(f"{action}-PORT {ip} {cls} {target} {dport}{suffix}", include_actor=True))
            return
        try:
            if not isinstance(ip, str):
                raise ValueError
            addr = ipaddress.IPv4Address(ip)
        except ValueError:
            self._send_json({"ok": False, "error": "Invalid IPv4 address."}, 400)
            return
        if cls not in ("tcp", "udp", "icmp", "dns", "all"):
            self._send_json({"ok": False, "error": "Invalid protocol class."}, 400)
            return
        self._send_json(lapis.ok(f"{action} {addr} {cls}{suffix}", include_actor=True))

    @staticmethod
    def _block_network(value):
        if not isinstance(value, str) or not re.fullmatch(r"[0-9.]+(?:/[0-9.]+)?", value):
            raise ValueError
        network = ipaddress.IPv4Network(value, strict=False)
        _, _, mask = value.partition("/")
        if "." in mask and mask != str(network.netmask):
            raise ValueError
        return network

    def _post_ingress_block(self, lapis: LapisSocket, body: dict, action, suffix, ttl=None):
        proto, port = body.get("protocol"), body.get("dport")
        multi = "ports" in body
        if ("class" in body or (not multi and "dport" not in body) or
                proto not in ("tcp", "udp", "tcp-udp", "icmp-echo") or
                (port is not None and (multi or proto == "icmp-echo" or type(port) is not int or not 1 <= port <= 65535))):
            self._send_json({"ok": False, "error": "Choose TCP, UDP, TCP + UDP or ICMP Echo Request and a compatible port selector."}, 400)
            return
        if multi:
            try:
                ports = self._block_ports(body["ports"])
                if proto == "icmp-echo" and ports != "any":
                    raise ValueError
            except ValueError:
                self._send_json({"ok": False, "error": "Use up to 8 ports or ranges (1–65535), for example 80,443,8000-8100."}, 400)
                return
        try:
            src, dst = body.get("ip"), body.get("dst")
            source = self._block_network(src) if src != "any" else None
            target = self._block_network(dst)
            first, last = target.network_address.packed[0], target.broadcast_address.packed[0]
            if first == 0 or first <= 127 <= last or last >= 224:
                raise ValueError
            if source and source.prefixlen == 32 and not int(source.network_address):
                raise ValueError
        except ValueError:
            self._send_json({"ok": False, "error": "Use an IPv4 host, CIDR, or contiguous netmask. The destination must be a specific unicast host or subnet."}, 400)
            return
        src = ("any" if not source or source.prefixlen == 0 else
               str(source.network_address) if source.prefixlen == 32 else str(source))
        dst = str(target.network_address) if target.prefixlen == 32 else str(target)
        if action is None:
            rule = {"ip": src, "dst": dst, "protocol": proto, "dport": port, "ttl": ttl}
            if multi:
                rule["ports"] = ports
            self._send_json({"ok": True, "uses_prefix": "/" in src or "/" in dst, "rule": rule})
            return
        selector = ports if multi else port if port is not None else "any"
        verb = f"{action}-MULTI" if multi else f"{action}-IPV4"
        self._send_json(lapis.ok(f"{verb} {src} {proto} {dst} {selector}{suffix}", include_actor=True))

    @staticmethod
    def _block_ports(value):
        if value == "any":
            return value
        if not isinstance(value, str) or len(value) > 120:
            raise ValueError
        pieces = value.split(",")
        if len(pieces) > 8:
            raise ValueError
        ranges = []
        for piece in pieces:
            match = re.fullmatch(r"([0-9]{1,5})(?:\s*-\s*([0-9]{1,5}))?", piece.strip())
            if not match:
                raise ValueError
            low, high = int(match[1]), int(match[2] or match[1])
            if not 1 <= low <= high <= 65535:
                raise ValueError
            ranges.append((low, high))
        merged = []
        for low, high in sorted(ranges):
            if merged and low <= merged[-1][1] + 1:
                merged[-1] = (merged[-1][0], max(high, merged[-1][1]))
            else:
                merged.append((low, high))
        return ",".join(str(low) if low == high else f"{low}-{high}" for low, high in merged)


# CLI Entrypoint

def _parse_bind(bind_str: str):
    if bind_str.startswith("["):
        idx = bind_str.index("]")
        return bind_str[1:idx], int(bind_str[idx + 2:])
    parts = bind_str.rsplit(":", 1)
    return parts[0], (int(parts[1]) if len(parts) == 2 else 8080)


def _parse_grafana_url(value: str) -> tuple[str, str]:
    if not value:
        return "", ""
    try:
        if len(value) > 2048 or any(not "!" <= ch <= "~" or ch == "\\" for ch in value):
            raise ValueError
        url = urllib.parse.urlsplit(value)
        if url.scheme not in ("http", "https") or not url.hostname or url.username is not None or url.fragment:
            raise ValueError
        host = url.hostname
        if url.netloc.startswith("["):
            host = f"[{ipaddress.IPv6Address(host)}]"
        elif not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", host, re.ASCII):
            raise ValueError
        if "%" in host or url.port == 0:
            raise ValueError
        if not re.fullmatch(r"(?:/[a-zA-Z0-9._~-]+)*/d/[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_-]+)?/?", url.path):
            raise ValueError
        if any(segment in (".", "..") for segment in url.path.split("/")):
            raise ValueError
        query = urllib.parse.parse_qsl(url.query, strict_parsing=True, max_num_fields=16)
        if any(key not in ("orgId", "from", "to", "timezone", "refresh", "theme", "var-datasource", "var-source") for key, _ in query):
            raise ValueError
        origin = f"{url.scheme}://{host}" + (f":{url.port}" if url.port is not None else "")
        dashboard_url = origin + url.path + (f"?{urllib.parse.urlencode(query)}" if query else "")
        return dashboard_url, origin
    except ValueError:
        raise ValueError("Grafana URL must be an HTTP(S) dashboard URL (/d/<uid>) without credentials or tokens") from None


def _read_admin(stream):
    admin = json.load(stream)
    fields = {"username": r"[A-Za-z0-9_.-]{1,64}", "salt": r"[a-f0-9]{32}", "hash": r"[a-f0-9]{128}"}
    if not isinstance(admin, dict) or not all(isinstance(admin.get(key), str) and re.fullmatch(pattern, admin[key])
                                              for key, pattern in fields.items()):
        raise ValueError("Invalid administrator credentials file")
    if "role" in admin and admin["role"] not in ("operator", "observer"):
        raise ValueError("Invalid administrator role")
    if "users" in admin:
        if not isinstance(admin["users"], list):
            raise ValueError("Invalid users list in credentials file")
        for user in admin["users"]:
            if not isinstance(user, dict) or not all(isinstance(user.get(k), str) and re.fullmatch(p, user[k])
                                                     for k, p in fields.items()):
                raise ValueError("Invalid user entry in credentials file")
            if user.get("role", "operator") not in ("operator", "observer"):
                raise ValueError("Invalid user role in credentials file")
    return admin


def _reset_admin_password(path: Path):
    """Replace the primary account hash without changing roles or other users."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "r", encoding="utf-8") as stream:
        metadata = os.fstat(stream.fileno())
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError("Administrator credentials must be a regular file")
        admin = _read_admin(stream)

    password = getpass.getpass("New password (at least 12 characters): ")
    if len(password) < 12 or len(password.encode("utf-8")) > 1024:
        raise ValueError("Password must contain at least 12 characters and at most 1024 bytes")
    if password != getpass.getpass("Confirm password: "):
        raise ValueError("Passwords do not match")

    salt = secrets.token_hex(16)
    admin["salt"] = salt
    admin["hash"] = password_hash(password, salt)
    temp_fd, temporary = tempfile.mkstemp(prefix=".lapis-admin-", dir=path.parent)
    try:
        os.fchmod(temp_fd, stat.S_IMODE(metadata.st_mode))
        os.fchown(temp_fd, metadata.st_uid, metadata.st_gid)
        with os.fdopen(temp_fd, "w", encoding="utf-8") as stream:
            json.dump(admin, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise
    print(f"Password updated for {admin['username']}. Restart the WebUI process.")


def _index_accounts(admin):
    accounts = {}
    for entry in [admin, *admin.get("users", [])]:
        accounts.setdefault(entry["username"], entry)
    return accounts


@lru_cache(maxsize=4)
def _cached_accounts(path, device, inode, changed_ns):
    with open(path, encoding="utf-8") as stream:
        return _index_accounts(_read_admin(stream))


def _default_operations_db():
    state_home = Path(os.environ.get("XDG_STATE_HOME", ""))
    if not state_home.is_absolute():
        state_home = Path.home() / ".local" / "state"
    return state_home / "lapis" / "operations.sqlite3"


def main():
    parser = argparse.ArgumentParser(description="LAPIS WebUI")
    parser.add_argument("--bind", default=BIND_DEFAULT, help="Loopback or Tailscale IPv4 address (default: %(default)s)")
    parser.add_argument("--socket", default=LAPIS_SOCK_DEFAULT, help="LAPIS control socket (default: %(default)s)")
    parser.add_argument("--auth-file", type=Path, default=Path.home() / ".config/lapis/admin.json", help="Administrator credentials (default: %(default)s)")
    parser.add_argument("--init-admin", action="store_true", help="Create an administrator account, then exit")
    parser.add_argument("--reset-admin", action="store_true", help="Reset the existing primary administrator password, then exit")
    parser.add_argument("--token-file", help=argparse.SUPPRESS)
    parser.add_argument("--secure-cookie", action="store_true", help="Require HTTPS at the local reverse proxy")
    parser.add_argument("--trust-tailscale-serve", action="store_true",
                        help="Use Tailscale Serve identity and roles on a trusted loopback HTTPS backend")
    parser.add_argument("--grafana-url", default=os.environ.get("LAPIS_GRAFANA_URL", ""),
                        help="Optional external Grafana dashboard URL for History (also LAPIS_GRAFANA_URL)")
    parser.add_argument("--operations-db", type=Path, default=None,
                        help="SQLite replay and operation journal (default: $XDG_STATE_HOME/lapis/operations.sqlite3 "
                             "or ~/.local/state/lapis/operations.sqlite3)")
    parser.add_argument("--audit-log", default=os.environ.get("LAPIS_AUDIT_LOG", ""),
                        help="Daemon audit JSONL for native History")
    parser.add_argument("--history-days", type=int, choices=range(1, 31), metavar="1..30", default=7)
    parser.add_argument("--telemetry-log", default=os.environ.get("LAPIS_TELEMETRY_LOG", ""),
                        help="LAPIS JSONL telemetry log for built-in History (auto-detected if omitted)")
    parser.add_argument("--probe-report", default=os.environ.get("LAPIS_PROBE_REPORT", ""),
                        help="Optional application service probe JSON for Overview service success rate")
    args = parser.parse_args()

    if args.init_admin and args.reset_admin:
        parser.error("Choose either --init-admin or --reset-admin")

    if args.init_admin:
        try:
            initialize_admin(args.auth_file)
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
        return

    if args.reset_admin:
        try:
            _reset_admin_password(args.auth_file)
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
        return

    try:
        grafana_url, grafana_origin = _parse_grafana_url(args.grafana_url)
        host, port = _parse_bind(args.bind)
        address = ipaddress.IPv4Address(host)
        if not (address.is_loopback or address in ipaddress.IPv4Network("100.64.0.0/10")) or not 1 <= port <= 65535:
            parser.error("--bind requires a loopback or Tailscale IPv4 address and a valid port")
        if args.trust_tailscale_serve and not (address.is_loopback and args.secure_cookie):
            parser.error("--trust-tailscale-serve requires a loopback bind and --secure-cookie")
        token = ""
        if args.token_file:
            with open(args.token_file, encoding="utf-8") as stream:
                token = stream.read(1024).strip()
            if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token):
                parser.error("Invalid legacy access token")
        else:
            if not args.auth_file.exists() and sys.stdin.isatty():
                print("First startup: create your LAPIS administrator account.")
                initialize_admin(args.auth_file)
            with args.auth_file.open(encoding="utf-8") as stream:
                LapisHandler.ADMIN = _read_admin(stream)
            LapisHandler.AUTH_FILE = args.auth_file
    except FileNotFoundError:
        parser.error("Create your administrator first with --init-admin and the same --auth-file")
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    LapisHandler.TOKEN = token
    if token:
        print("Legacy token mode enabled; use --init-admin to create a password login.", file=sys.stderr)
    LapisHandler.SOCK_PATH = args.socket
    LapisHandler.SECURE_COOKIE = args.secure_cookie
    LapisHandler.TRUST_TAILSCALE_SERVE = args.trust_tailscale_serve
    LapisHandler.GRAFANA_URL = grafana_url
    LapisHandler.GRAFANA_ORIGIN = grafana_origin
    LapisHandler.TELEMETRY_LOG = args.telemetry_log
    LapisHandler.PROBE_REPORT = args.probe_report
    db_path = args.operations_db or _default_operations_db()
    stop_index = threading.Event()
    journal_error = None

    def open_journal():
        nonlocal journal_error
        try:
            LapisHandler.OPERATIONS = OperationsStore(db_path, retention_days=args.history_days)
            if journal_error is not None:
                print("LAPIS operations journal is available again", file=sys.stderr)
            journal_error = None
        except (OSError, sqlite3.Error) as error:
            if str(error) != journal_error:
                print(f"LAPIS operations journal unavailable: {error}", file=sys.stderr)
                journal_error = str(error)

    open_journal()

    def index_history():
        while not stop_index.is_set():
            if LapisHandler.OPERATIONS is None:
                open_journal()
            if LapisHandler.OPERATIONS is not None:
                try:
                    LapisHandler.OPERATIONS.ingest(args.telemetry_log, args.audit_log)
                except (OSError, sqlite3.Error) as error:
                    print(f"LAPIS history indexing failed: {error}", file=sys.stderr)
            stop_index.wait(3)

    indexer = threading.Thread(target=index_history, daemon=True, name="lapis-history")
    indexer.start()
    print(f"LAPIS WebUI {VERSION} listening on {host}:{port}", file=sys.stderr)

    class _Server(http.server.ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True
        slots = threading.BoundedSemaphore(12)

        def process_request(self, request, address):
            if not self.slots.acquire(blocking=False):
                self.shutdown_request(request)
                return
            request.settimeout(10)
            try:
                super().process_request(request, address)
            except BaseException:
                self.slots.release()
                raise

        def process_request_thread(self, request, address):
            try:
                super().process_request_thread(request, address)
            finally:
                self.slots.release()

    server = _Server((host, port), LapisHandler)
    HOST_RESOURCES.sample()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.", file=sys.stderr)
    finally:
        stop_index.set()
        server.server_close()
        indexer.join(timeout=2)



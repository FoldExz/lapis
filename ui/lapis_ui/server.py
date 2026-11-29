"""HTTP request handler, CSRF/CSP3 enforcement, and server entrypoint for LAPIS WebUI."""

import argparse
import hmac
import html
import http.server
import ipaddress
import json
import os
import platform
import re
import secrets
import sys
import threading
import time
import traceback
import urllib.parse
from collections import OrderedDict
from functools import lru_cache
from pathlib import Path

from .daemon_client import (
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
    _operating_system,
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
    _read_loadavg_1m,
    _read_self_rss_mb,
    initialize_admin,
    password_hash,
)
from .telemetry_log import (
    _find_probe_report,
    _find_telemetry_log,
    _read_history,
    _read_recent_events,
    _read_service_probe,
)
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

    def _send_json(self, data: dict, status: int = 200, extra_headers=None):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self._send_security_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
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
                b'stroke="#94baff" stroke-width="1.75" stroke-linejoin="round">'
                b'<path d="M12 3l8 5v8l-8 5-8-5V8z"/><path d="M4 8l8 4 8-4M12 12v9"/></svg>'
            )
            self.send_response(200)
            self._send_security_headers(cache_control="public, max-age=86400")
            self.send_header("Content-Type", "image/svg+xml")
            self.send_header("Content-Length", str(len(icon)))
            self.end_headers()
            self._safe_write(icon)
            return

        if path in ("/", "/index.html"):
            if not self._auth_ok():
                self._send_html(_LOGIN_HTML)
                return

            self._send_html(_APP_SHELL_HTML)
            return

        authed, auth_user, auth_role = self._auth_context()
        if not authed:
            self._send_json({"ok": False, "error": "Unauthorized"}, 401)
            return

        if path.startswith("/static/"):
            self._send_static(path)
            return

        lapis = self._lapis(actor=auth_user)

        if path == "/api/snapshot":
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
            self._handle_review(lapis)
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
        elif path == "/api/history":
            self._handle_history(parsed.query)
        else:
            self._send_json({"ok": False, "error": "Not found"}, 404)

    def _handle_history(self, query_str: str):
        qs = urllib.parse.parse_qs(query_str)
        rng = (qs.get("range") or ["15m"])[0]
        window_s = {"15m": 900, "1h": 3600, "6h": 21600, "24h": 86400}.get(rng, 900)
        log_path = _find_telemetry_log(self.TELEMETRY_LOG)
        self._send_json(_read_history(log_path, window_s=window_s,
                                      follow_symlinks=bool(self.TELEMETRY_LOG)))

    def _handle_events(self, lapis: LapisSocket, query_str: str):
        qs = urllib.parse.parse_qs(query_str)
        st = _build_status_dict(lapis, self.SOCK_PATH)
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
            "health": st.get("health", "unknown"),
            "running_mode": st.get("running_mode", ""),
            "pending_confirm": st.get("pending_confirm", False),
            "confirm_remaining_s": st.get("confirm_remaining_s", 0.0),
            "modes": modes,
            "traffic": traffic,
            "recent_events": recent,
        }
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
            "host": {
                "webui_rss_mb": _read_self_rss_mb(),
                "load_1m": _read_loadavg_1m(),
                "os": _operating_system(),
                "kernel": platform.release(),
            },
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
        candidate = self._config(lapis, "GET config")
        if not candidate.get("generation"):
            self._send_json({"ok": False, "error": candidate.get("error", "This editor requires a matching daemon build.")}, 503)
            return
        running = self._config(lapis, "GET running-config")
        active_services = lapis.ok("GET services")
        draft_services = lapis.ok("GET candidate-services")
        revs_json = _parse_revisions_json(lapis.send("GET revisions json"))
        revs_raw = "" if revs_json["supported"] else lapis.send("REVISIONS")
        status = _build_status_dict(lapis, self.SOCK_PATH)
        latest = self._config(lapis, "GET config")
        if not (running["ok"] and active_services["ok"] and draft_services["ok"] and status["running"]):
            self._send_json({"ok": False, "error": "Active or draft policy unavailable."}, 503)
            return
        if candidate["generation"] != latest.get("generation"):
            self._send_json({"ok": False, "error": "The draft changed while loading. Reload the page."}, 409)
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
        raw = lapis.send("GET services")
        if raw.startswith("ERR"):
            self._send_json({"ok": False, "error": raw, "services": []})
            return
        self._send_json({"ok": True, "services": _parse_services(raw)})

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

        try:
            if path == "/api/set":
                self._post_set(lapis, body)
            elif path == "/api/stage":
                self._post_stage(lapis, body)
            elif path == "/api/attach":
                self._post_attach(lapis, body)
            elif path == "/api/detach":
                reply = lapis.ok("DETACH", include_actor=True)
                if reply["data"] == "root privileges required":
                    reply["error"] = "Detach XDP requires root. Run lapisctl DETACH from a root shell."
                    self._send_json(reply, 403)
                else:
                    self._send_json(reply)
            elif path == "/api/block":
                self._post_block(lapis, body)
            elif path == "/api/block-preview":
                self._post_block(lapis, body, preview=True)
            elif path == "/api/unblock":
                self._post_unblock(lapis, body)
            elif path == "/api/validate":
                self._send_json(lapis.ok("VALIDATE", include_actor=True))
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
                self._send_json(lapis.ok(cmd, include_actor=True))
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

    def _post_attach(self, lapis: LapisSocket, body: dict):
        out = str(body.get("out", "")).strip()
        inn = str(body.get("in", "")).strip()
        mode = body.get("mode", "auto")
        if mode not in ("auto", "native", "generic"):
            self._send_json({"ok": False, "error": "XDP mode must be Auto, Native, or Generic"}, 400)
            return
        if not out or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", out):
            self._send_json({"ok": False, "error": "Invalid interface name"}, 400)
            return
        st = _build_status_dict(lapis, self.SOCK_PATH)
        is_host = st.get("topology") == "host"
        if not is_host and not st.get("running") and body.get("topology") == "host":
            is_host = True
        # Omitting Auto also works with daemon builds that predate explicit modes.
        suffix = "" if mode == "auto" else f" {mode}"
        if is_host:
            if inn:
                self._send_json({"ok": False, "error": "Host topology attaches one interface"}, 400)
                return
            reply = lapis.ok(f"ATTACH {out}{suffix}", include_actor=True)
        else:
            if not inn:
                self._send_json({"ok": False, "error": "out and in required"}, 400)
                return
            if out == inn or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", inn):
                self._send_json({"ok": False, "error": "Invalid interface name"}, 400)
                return
            reply = lapis.ok(f"ATTACH {out} {inn}{suffix}", include_actor=True)
        if reply["ok"]:
            reply["native_fallback"] = _parse_kv(reply["data"]).get("native_fallback", "0") in ("1", "2", "3")
        self._send_json(reply)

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
        self._post_acl(lapis, body, "UNBLOCK")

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


def _index_accounts(admin):
    accounts = {}
    for entry in [admin, *admin.get("users", [])]:
        accounts.setdefault(entry["username"], entry)
    return accounts


@lru_cache(maxsize=4)
def _cached_accounts(path, device, inode, changed_ns):
    with open(path, encoding="utf-8") as stream:
        return _index_accounts(_read_admin(stream))


def main():
    parser = argparse.ArgumentParser(description="LAPIS WebUI")
    parser.add_argument("--bind", default=BIND_DEFAULT, help="Loopback or Tailscale IPv4 address (default: %(default)s)")
    parser.add_argument("--socket", default=LAPIS_SOCK_DEFAULT, help="LAPIS control socket (default: %(default)s)")
    parser.add_argument("--auth-file", type=Path, default=Path.home() / ".config/lapis/admin.json", help="Administrator credentials (default: %(default)s)")
    parser.add_argument("--init-admin", action="store_true", help="Create an administrator account, then exit")
    parser.add_argument("--token-file", help=argparse.SUPPRESS)
    parser.add_argument("--secure-cookie", action="store_true", help="Require HTTPS at the local reverse proxy")
    parser.add_argument("--trust-tailscale-serve", action="store_true",
                        help="Use Tailscale Serve identity and roles on a trusted loopback HTTPS backend")
    parser.add_argument("--grafana-url", default=os.environ.get("LAPIS_GRAFANA_URL", ""),
                        help="Optional external Grafana dashboard URL for History (also LAPIS_GRAFANA_URL)")
    parser.add_argument("--telemetry-log", default=os.environ.get("LAPIS_TELEMETRY_LOG", ""),
                        help="LAPIS JSONL telemetry log for built-in History (auto-detected if omitted)")
    parser.add_argument("--probe-report", default=os.environ.get("LAPIS_PROBE_REPORT", ""),
                        help="Optional application service probe JSON for Overview service success rate")
    args = parser.parse_args()

    if args.init_admin:
        try:
            initialize_admin(args.auth_file)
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
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.", file=sys.stderr)
        server.server_close()



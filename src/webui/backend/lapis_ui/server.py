"""HTTP request handler, RFC 9457/7951/6750 enforcement, SSE isolation, and server entrypoint for LAPIS WebUI."""

import argparse
import getpass  # noqa: F401 - exposed for tests patching lapis_ui.server.getpass.getpass
import html
import http.server
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import urllib.parse
from collections import OrderedDict
from pathlib import Path

from . import auth as _auth_mod
try:
    from . import cli_console as _cli_console
except ImportError:
    _cli_console = None
from .auth import (  # noqa: F401
    DUMMY_DIGEST,
    DUMMY_SALT,
    LOGIN_ATTEMPTS,
    LOGIN_PEERS,
    LOGIN_WINDOW,
    SESSION_ROLE_CAP,
    AuthMixin,
    _cached_accounts,
    _index_accounts,
    _read_admin,
    _read_bearer_tokens,
    _reset_admin_password,
    hash_bearer_token,
    parse_trusted_proxies,
)
from .daemon_client import (
    BIND_DEFAULT,
    COOKIE_NAME,
    LAPIS_SOCK_DEFAULT,
    MAX_BODY_BYTES,
    SESSION_SECONDS,
    VERSION,
    DaemonChanged,
    LapisSocket,
    _build_status_dict,
    _parse_kv,
    _parse_storage_response,
    _read_self_rss_mb,
    initialize_admin,
    password_hash,
)
from . import daemon_manager as _daemon_manager
from .daemon_manager import daemon_status, systemd_lifecycle  # noqa: F401
from .mutations import MAX_PATCH_OPS, MutationMixin
from .operations import OperationsStore
from .queries import QueryMixin
from .telemetry_hub import HOST_RESOURCES
from .templates import ASSET_VERSION, STATIC_ASSETS, _APP_HTML, _APP_SHELL_HTML, _LOGIN_HTML  # noqa: F401

MAX_JSON_DEPTH = 16

_STATUS_TITLES = {
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    409: "Conflict",
    412: "Precondition Failed",
    413: "Content Too Large",
    415: "Unsupported Media Type",
    421: "Misdirected Request",
    422: "Unprocessable Content",
    428: "Precondition Required",
    429: "Too Many Requests",
    500: "Internal Server Error",
    501: "Not Implemented",
    502: "Bad Gateway",
    503: "Service Unavailable",
}

_INTERNAL_PATH_RE = re.compile(r"(?:/[A-Za-z0-9._-]+){2,}")
_ERRNO_RE = re.compile(r"\[Errno\s+\d+\]\s*", re.IGNORECASE)
_SQLITE_LEAK_RE = re.compile(r"(?:sqlite3?\.|OperationalError|IntegrityError|no such table:|database disk image|SQL logic error)", re.IGNORECASE)


def _sanitize_detail(detail: str) -> str:
    """Prevent stack traces, errno, sqlite internals, or filesystem paths from leaking into RFC 9457 responses."""
    text = str(detail or "").strip()
    if not text:
        return "Request failed."
    if "Traceback (most recent call last)" in text or "\n  File " in text:
        return "Internal WebUI error."
    if _SQLITE_LEAK_RE.search(text):
        return "Operation journal database error."
    # Keep single line, strip [Errno N], and redact internal filesystem paths
    text = text.splitlines()[0].strip()
    text = _ERRNO_RE.sub("", text).strip()
    if any(prefix in text for prefix in ("/" + "working_dir/", "/" + "home/", "/usr/", "/var/", "/etc/", "/tmp/", "/run/", "/root/", "/opt/", "/proc/", "/sys/", "/srv/")):
        text = _INTERNAL_PATH_RE.sub("<redacted>", text)
    return (text or "Request failed.")[:512]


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


_THREAD_SLOT_CTX = threading.local()


class LapisHTTPServer(http.server.ThreadingHTTPServer):
    """Threading HTTP server with isolated SSE connection quota separate from main request slots."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address, RequestHandlerClass, *, main_slots: int = 12, sse_slots: int = 8):
        self.slots = threading.BoundedSemaphore(main_slots)
        self.sse_slots = threading.BoundedSemaphore(sse_slots)
        super().__init__(server_address, RequestHandlerClass)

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
        released = False

        def release_main():
            nonlocal released
            if not released:
                released = True
                self.slots.release()

        _THREAD_SLOT_CTX.release_main = release_main
        try:
            super().process_request_thread(request, address)
        finally:
            _THREAD_SLOT_CTX.release_main = None
            release_main()


class LapisHandler(AuthMixin, QueryMixin, MutationMixin, http.server.BaseHTTPRequestHandler):
    TOKEN: str = ""
    OBSERVER_TOKEN: str = ""
    BEARER_TOKENS: dict = {}
    ALLOWED_HOSTS: set[str] = set()
    ALLOWED_ORIGINS: tuple[str, ...] = ()
    TRUSTED_PROXIES: tuple = ()
    ENABLE_LIFECYCLE_API: bool = False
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
    BROWSER_SSH_URL: str = ""
    BROWSER_SSH_NETWORK: str = "local"
    TELEMETRY_LOG: str = ""
    PROBE_REPORT: str = ""
    OPERATIONS: OperationsStore | None = None
    SSE_SLOTS = threading.BoundedSemaphore(8)
    CLI_RATE_LIMITER = (
        _auth_mod.ApiRateLimiter(max_requests=60, window_seconds=60.0)
        if getattr(_auth_mod, 'ApiRateLimiter', None) is not None
        else None
    )
    CLI_STREAM_RATE_LIMITER = _auth_mod.ApiRateLimiter(max_requests=30, window_seconds=60.0)
    MUTATION_RATE_LIMITER = (
        _auth_mod.ApiRateLimiter(max_requests=120, window_seconds=60.0)
        if getattr(_auth_mod, "ApiRateLimiter", None) is not None
        else None
    )
    sampler_lock = threading.Lock()
    sampler_cache: dict = {}
    sampler_epoch: dict = {}
    protocol_version = "HTTP/1.1"
    sessions = {}
    sessions_lock = threading.Lock()

    def _release_main_slot(self):
        cb = getattr(_THREAD_SLOT_CTX, "release_main", None)
        if callable(cb):
            cb()

    def _correlation_id(self) -> str:
        cid = getattr(self, "_req_correlation_id", None)
        if not cid:
            cid = secrets.token_hex(8)
            self._req_correlation_id = cid
        return cid

    def log_message(self, fmt, *args):  # noqa: D102
        msg = fmt % args
        msg = re.sub(r"([?&]token=)[^&\s\"']+", r"\1[REDACTED]", msg)
        msg = re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", msg)
        sys.stderr.write(f"[{self.log_date_time_string()}] {msg}\n")

    def _safe_write(self, data: bytes):
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, OSError):
            self.close_connection = True

    def _send_security_headers(self, nonce: str = "", frame_origin: str = "", cache_control: str = "no-store",
                               ssh_origin: str = ""):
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
        frame_sources = " ".join(source for source in (frame_origin, ssh_origin) if source)
        if frame_sources:
            csp += f"; frame-src {frame_sources}"
        self.send_header("Content-Security-Policy", csp)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        permissions = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
        if ssh_origin:
            parsed_ssh_origin = urllib.parse.urlsplit(ssh_origin)
            permission_origin = f"{parsed_ssh_origin.scheme}://{parsed_ssh_origin.netloc}"
            permissions += (f', clipboard-read=(self "{permission_origin}"),'
                            f' clipboard-write=(self "{permission_origin}")')
        if ssh_origin and self.BROWSER_SSH_NETWORK != "public":
            permission = "loopback-network" if self.BROWSER_SSH_NETWORK == "loopback" else "local-network"
            permissions += (f', {permission}=(self "{permission_origin}"),'
                            f' local-network-access=(self "{permission_origin}")')
        self.send_header("Permissions-Policy", permissions)
        host_hdr = (self.headers.get("Host", "") or "").lower()
        if self.SECURE_COOKIE:
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if self.SECURE_COOKIE or host_hdr.startswith(("localhost", "127.0.0.1", "[::1]")):
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cache-Control", cache_control)
        self.send_header("X-Correlation-Id", self._correlation_id())
        self.send_header("Connection", "close")
        self.close_connection = True

    def _send_json(self, data: dict, status: int = 200, extra_headers=None, *,
                   media_type="application/json", cache_control: str = "no-store"):
        if status >= 400 and media_type != "application/problem+json":
            code = str(data.get("code") or _STATUS_TITLES.get(status, "error").lower().replace(" ", "_"))
            detail = _sanitize_detail(data.get("detail") or data.get("error") or data.get("data") or _STATUS_TITLES.get(status, "Error"))
            extra = {k: v for k, v in data.items()
                     if k not in ("ok", "type", "title", "status", "detail", "code", "error", "correlation_id")}
            data = {
                "ok": False,
                "type": f"urn:lapis:problem:{code}",
                "title": _STATUS_TITLES.get(status, code),
                "status": status,
                "detail": detail,
                "instance": urllib.parse.urlparse(getattr(self, "path", "") or "").path or "/",
                "code": code,
                "correlation_id": self._correlation_id(),
                "error": detail,
                **extra,
            }
            media_type = "application/problem+json"
        if getattr(self, "_operation_capture", False):
            self._operation_response = (data, status, media_type, extra_headers)
            return
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self._send_security_headers(cache_control=cache_control)
        self.send_header("Content-Type", f"{media_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self._safe_write(body)

    def _send_html(self, template: str, status: int = 200, extra_headers=None, *, ssh_url: str = ""):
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
        ssh_origin = ssh_url.rstrip("/") if template is _APP_SHELL_HTML else ""
        self._send_security_headers(nonce=nonce, frame_origin=frame_origin, ssh_origin=ssh_origin)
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
            self._problem(404, "not_found", "Static asset not found.")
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

    def _lapis(self, actor: str = "") -> LapisSocket:
        return LapisSocket(self.SOCK_PATH, actor=actor)

    def _read_json_body(self, allowed_types=("application/json",), *, allow_list: bool = False):
        if self.headers.get("Transfer-Encoding") is not None or len(self.headers.get_all("Content-Length", [])) > 1:
            return None, 400, "Invalid request framing", ""
        length_header = self.headers.get("Content-Length", "0").strip(" \t")
        if not re.fullmatch(r"[0-9]+", length_header):
            return None, 400, "Invalid Content-Length", ""
        try:
            length = int(length_header)
        except ValueError:
            return None, 400, "Invalid Content-Length", ""
        if length > MAX_BODY_BYTES:
            return None, 413, "Payload too large", ""
        ct = self.headers.get_content_type()
        if length == 0:
            return ({} if not allow_list else None), (200 if not allow_list else 400), ("" if not allow_list else "Empty patch body"), ct
        if ct not in allowed_types:
            return None, 415, f"Expected {' or '.join(allowed_types)}", ct
        raw = self.rfile.read(length)
        if len(raw) != length:
            return None, 400, "Incomplete request body", ct
        try:
            text = raw.decode("utf-8")
            if not _json_within_depth(text, MAX_JSON_DEPTH):
                return None, 400, f"JSON nesting exceeds maximum depth of {MAX_JSON_DEPTH}", ct
            data = json.loads(text)
        except (ValueError, RecursionError):
            return None, 400, "Malformed JSON body", ct
        if allow_list:
            if not isinstance(data, (dict, list)):
                return None, 400, "JSON body must be an object or array", ct
        elif not isinstance(data, dict):
            return None, 400, "JSON body must be an object", ct
        return data, 200, "", ct

    def _problem(self, status: int, code: str, detail: str, *, extra: dict | None = None, extra_headers=None):
        safe = _sanitize_detail(detail)
        payload = {
            "ok": False,
            "type": f"urn:lapis:problem:{code}",
            "title": _STATUS_TITLES.get(status, code),
            "status": status,
            "detail": safe,
            "instance": urllib.parse.urlparse(getattr(self, "path", "") or "").path or "/",
            "code": code,
            "correlation_id": self._correlation_id(),
            "error": safe,
        }
        if extra:
            for k, v in extra.items():
                payload.setdefault(k, v)
        return self._send_json(payload, status, extra_headers=extra_headers, media_type="application/problem+json")

    def _preflight_host_cors(self) -> bool:
        self._req_correlation_id = secrets.token_hex(8)
        if not self._host_ok():
            self._problem(421, "invalid_host", "Host header is not permitted.")
            return False
        if not self._cors_ok():
            self._problem(403, "cors_denied", "Cross-origin requests are denied.")
            return False
        return True

    def send_error(self, code, message=None, explain=None):  # noqa: D102
        status = int(code) if isinstance(code, int) and 400 <= code <= 599 else 500
        err_code = _STATUS_TITLES.get(status, "error").lower().replace(" ", "_")
        detail = _sanitize_detail(message or _STATUS_TITLES.get(status, "Request failed."))
        self._problem(status, err_code, detail)

    def _method_not_allowed(self):
        if not self._preflight_host_cors():
            return
        self._problem(405, "method_not_allowed", f"Method {self.command} is not allowed.",
                      extra_headers=[("Allow", "GET, POST, PATCH, OPTIONS")])

    def do_PUT(self):  # noqa: N802
        self._method_not_allowed()

    def do_DELETE(self):  # noqa: N802
        self._method_not_allowed()

    def do_HEAD(self):  # noqa: N802
        self._method_not_allowed()

    # -- OPTIONS -----------------------------------------------------------

    def do_OPTIONS(self):  # noqa: N802
        if not self._preflight_host_cors():
            return
        self.send_response(204)
        self._send_security_headers()
        self.send_header("Allow", "GET, POST, PATCH, OPTIONS")
        self.send_header("Content-Length", "0")
        self.end_headers()

    # -- GET ---------------------------------------------------------------

    def _browser_ssh_url_for(self, role: str, scopes: frozenset[str]) -> str:
        """Advertise only a separate terminal origin available to this session."""
        if not self.BROWSER_SSH_URL or not self._is_admin(role, scopes):
            return ""
        target = urllib.parse.urlsplit(self.BROWSER_SSH_URL)
        request_host = (self.headers.get("Host") or "").strip()
        name = _auth_mod._parse_host_header(request_host)
        if not name:
            return ""
        request_port = urllib.parse.urlsplit(f"//{request_host}").port
        target_port = target.port or (443 if target.scheme == "https" else 80)
        if name == target.hostname and (
            request_port == target_port or (request_port is None and target_port in (80, 443))
        ):
            return ""
        if target.scheme == "http" and (
            self.SECURE_COOKIE or not _is_loopback_host(name) or not _is_loopback_host(self.client_address[0])
        ):
            return ""
        return self.BROWSER_SSH_URL

    def do_GET(self):  # noqa: N802
        if not self._preflight_host_cors():
            return

        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/v1/health":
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
            authed, _, role, _, scopes = self._auth_details()
            self._send_html(_APP_SHELL_HTML if authed else _LOGIN_HTML,
                            ssh_url=self._browser_ssh_url_for(role, scopes) if authed else "")
            return

        if path == "/static/login_earth.webp" or (
            path.startswith("/static/fonts/ibm-plex-sans-") and path.endswith(".woff2")
        ):
            self._send_static(path)
            return

        # Polling endpoints and SSE streams do not renew idle browser sessions.
        authed, auth_user, auth_role, _scheme, scopes = self._auth_details(
            touch=not path.startswith("/api/v1/") and path != "/metrics"
        )
        if not authed:
            self._problem(401, "unauthorized", "Authentication required.",
                          extra_headers=[("WWW-Authenticate", 'Bearer realm="lapis-api"')])
            return

        if path == "/api/v1/browser-ssh":
            url = self._browser_ssh_url_for(auth_role, scopes)
            config = {"url": url, "network": self.BROWSER_SSH_NETWORK} if url else {}
            return self._send_json({"ok": True, "available": bool(url), **config})

        if path == "/terminal/ssh":
            if not self._require_admin(auth_role, scopes, "the browser SSH launcher"):
                return
            url = self._browser_ssh_url_for(auth_role, scopes)
            if not url:
                return self._problem(404, "browser_ssh_unavailable", "No browser SSH terminal is available for this origin.")
            self.send_response(303)
            self._send_security_headers()
            self.send_header("Location", url)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if path.startswith("/static/"):
            self._send_static(path)
            return

        if path == "/api/v1/auth/sessions":
            if self._require_admin(auth_role, scopes, "active sessions"):
                self._send_json({"ok": True, "sessions": self._active_sessions()})
            return
        if path == "/api/v1/audit" and not self._require_admin(auth_role, scopes, "the audit log"):
            return

        lapis = self._lapis(actor=auth_user)

        if path == "/metrics":
            if not (self._has_scope(scopes, "metrics") or self._has_scope(scopes, "read")):
                self._problem(403, "insufficient_scope", "Metrics scope required.")
                return
            self._handle_metrics(lapis)
            return

        if path.startswith("/api/v1/"):
            if not self._has_scope(scopes, "read"):
                self._problem(403, "insufficient_scope", "Read scope required.")
                return
            self._auth_scheme = _scheme
            self._get_v1(path, parsed.query, lapis, auth_user, auth_role, scopes=scopes)
            return

        self._problem(404, "not_found", "Endpoint not found.")

    # -- POST --------------------------------------------------------------

    def do_POST(self):  # noqa: N802
        if not self._preflight_host_cors():
            return
        if not self._csrf_ok():
            self._problem(403, "csrf_failed", "CSRF check failed.")
            return

        path = urllib.parse.urlparse(self.path).path
        if path != "/api/v1/auth/login":
            authed, auth_user, auth_role, _scheme, scopes = self._auth_details()
            if not authed:
                self.close_connection = True
                self._problem(401, "unauthorized", "Authentication required.",
                              extra_headers=[("WWW-Authenticate", 'Bearer realm="lapis-api"')])
                return
        body, status, err, _ = self._read_json_body()
        if body is None:
            code = "payload_too_large" if status == 413 else "unsupported_media_type" if status == 415 else "invalid_body"
            self._problem(status, code, err)
            return

        if path == "/api/v1/auth/login":
            self._handle_login(body)
            return

        if path == "/api/v1/auth/logout":
            if body:
                self._problem(422, "unknown_field", f"Unexpected field(s): {', '.join(sorted(body))}.")
                return
            with self.sessions_lock:
                self.sessions.pop(self._session_cookie(), None)
            self._send_json({"ok": True}, extra_headers=[
                ("Set-Cookie", f"{COOKIE_NAME}=; Max-Age=0; {self._cookie_attrs()}")
            ])
            return

        if path == "/api/v1/auth/sessions/revoke":
            if not self._require_admin(auth_role, scopes, "session revocation"):
                return
            if not self._check_mutation_rate_limit(auth_user):
                return
            session_id = body.get("id")
            if set(body) != {"id"} or not isinstance(session_id, str) or not re.fullmatch(
                _auth_mod.SESSION_ID_PATTERN, session_id
            ):
                return self._problem(422, "invalid_session_id", "Supply one active session ID.")
            if not self._revoke_session(session_id):
                return self._problem(404, "session_not_found", "The session is no longer active.")
            return self._send_json({"ok": True})

        if path == "/api/v1/blocks/preview":
            if not self._has_scope(scopes, "read"):
                self._problem(403, "insufficient_scope", "Read scope required.", extra={"role": auth_role})
                return
            self._post_block_preview(self._lapis(actor=auth_user), body)
            return

        if path == "/api/v1/cli/execute":
            if not self._has_scope(scopes, "read"):
                self._problem(403, "insufficient_scope", "Read scope required.", extra={"role": auth_role})
                return
            self._auth_scheme = _scheme
            self._handle_cli_execute(body, auth_user=auth_user, auth_role=auth_role, auth_scheme=_scheme, scopes=scopes)
            return

        if auth_role == "observer" or not self._has_scope(scopes, "write"):
            self._problem(403, "insufficient_scope", "Write privileges required.", extra={"role": auth_role})
            return

        lapis = self._lapis(actor=auth_user)
        if path == "/api/v1/lock":
            return self._post_lock(lapis, body)

        if path in ("/api/v1/operations", "/api/v1/daemon/lifecycle", "/api/v1/daemon/startup-config"):
            if not self._check_mutation_rate_limit(auth_user):
                return

        if path == "/api/v1/operations":
            self._post_operation(lapis, auth_user, auth_role, body, scopes=scopes)
            return

        if path == "/api/v1/daemon/lifecycle":
            self._post_daemon_lifecycle(body, auth_role, scopes)
            return

        if path == "/api/v1/daemon/startup-config":
            self._post_daemon_startup_config(body, auth_role, scopes)
            return

        self._problem(404, "not_found", "Endpoint not found.")

    def _check_mutation_rate_limit(self, auth_user: str) -> bool:
        limiter = getattr(self, "MUTATION_RATE_LIMITER", None)
        if limiter is None:
            return True
        client_ip = self._client_ip()
        rate_key = f"{auth_user or 'anon'}:{client_ip}"
        allowed, retry_after = limiter.check(rate_key)
        if not allowed:
            wait_s = max(1, int(retry_after))
            self._problem(
                429,
                "rate_limited",
                "Too many mutation requests. Wait before retrying.",
                extra={"retry_after": wait_s},
                extra_headers=[("Retry-After", str(wait_s))],
            )
            return False
        return True

    def _handle_cli_execute(self, body: dict, *, auth_user: str, auth_role: str, auth_scheme: str, scopes: frozenset[str]):
        limiter = getattr(self, "CLI_RATE_LIMITER", None)
        if limiter is not None:
            client_ip = self._client_ip()
            rate_key = f"{auth_user or 'anon'}:{client_ip}"
            allowed, retry_after = limiter.check(rate_key)
            if not allowed:
                wait_s = max(1, int(retry_after))
                self._problem(
                    429,
                    "rate_limited",
                    "Too many CLI requests. Wait before retrying.",
                    extra={"retry_after": wait_s},
                    extra_headers=[("Retry-After", str(wait_s))],
                )
                return
        mod = _cli_console
        if mod is None:
            try:
                from . import cli_console as mod
            except ImportError:
                mod = None
        exec_fn = getattr(mod, "execute_cli_command", None) if mod is not None else None
        cli_err_cls = getattr(mod, "CliError", None) if mod is not None else None
        if not callable(exec_fn):
            self._problem(503, "cli_unavailable", "Web CLI engine is unavailable.")
            return
        auth_info = {
            "user": auth_user,
            "role": auth_role,
            "scheme": auth_scheme,
            "scopes": scopes,
        }
        try:
            status, payload = exec_fn(self, body, auth_info=auth_info)
        except Exception as exc:  # noqa: BLE001
            if cli_err_cls is not None and isinstance(exc, cli_err_cls):
                extra = getattr(exc, "extra", None)
                self._problem(
                    int(getattr(exc, "status", 400)),
                    str(getattr(exc, "code", "cli_error")),
                    str(getattr(exc, "detail", "CLI command failed.")),
                    extra=extra if isinstance(extra, dict) else None,
                )
                return
            self._problem(500, "internal_error", "Internal WebUI error.")
            return
        self._send_json(payload, status)

    # -- PATCH -------------------------------------------------------------

    def do_PATCH(self):  # noqa: N802
        if not self._preflight_host_cors():
            return
        if not self._csrf_ok():
            self._problem(403, "csrf_failed", "CSRF check failed.")
            return

        path = urllib.parse.urlparse(self.path).path
        authed, auth_user, auth_role, _scheme, scopes = self._auth_details()
        if not authed:
            self.close_connection = True
            self._problem(401, "unauthorized", "Authentication required.",
                          extra_headers=[("WWW-Authenticate", 'Bearer realm="lapis-api"')])
            return
        if auth_role == "observer" or not self._has_scope(scopes, "write"):
            self.close_connection = True
            self._problem(403, "insufficient_scope", "Write privileges required.", extra={"role": auth_role})
            return

        lapis = self._lapis(actor=auth_user)

        if path in ("/api/v1/config/candidate", "/api/v1/v5/config"):
            if not self._check_mutation_rate_limit(auth_user):
                return

        if path == "/api/v1/config/candidate":
            body, status, err, ct = self._read_json_body(
                allowed_types=("application/merge-patch+json", "application/json-patch+json"),
                allow_list=True,
            )
            if body is None:
                code = "payload_too_large" if status == 413 else "unsupported_media_type" if status == 415 else "invalid_body"
                self._problem(status, code, err)
                return
            self._patch_candidate(lapis, body, ct, auth_role=auth_role, scopes=scopes)
            return

        if path == "/api/v1/v5/config":
            body, status, err, _ = self._read_json_body(
                allowed_types=("application/merge-patch+json",),
            )
            if body is None:
                code = "payload_too_large" if status == 413 else "unsupported_media_type" if status == 415 else "invalid_body"
                self._problem(status, code, err)
                return
            self._patch_v5_config(lapis, body, auth_role=auth_role, scopes=scopes)
            return

        self._problem(404, "not_found", "Endpoint not found.")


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


def _default_operations_db():
    state_home = Path(os.environ.get("XDG_STATE_HOME", ""))
    if not state_home.is_absolute():
        state_home = Path.home() / ".local" / "state"
    return state_home / "lapis" / "operations.sqlite3"


def _is_loopback_host(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _parse_browser_ssh_url(value: str, network: str = "local") -> str:
    if network not in ("local", "public", "loopback"):
        raise ValueError("Browser SSH network must be local, public, or loopback.")
    if not value:
        return ""
    if not re.fullmatch(r"https?://(?:\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]+)(?::[0-9]{1,5})?/?", value, re.ASCII):
        raise ValueError("Browser SSH URL must be a dedicated HTTP(S) origin, without a path or credentials.")
    url = urllib.parse.urlsplit(value)
    host = _auth_mod._parse_host_header(url.netloc)
    if not host or (":" not in host and not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label, re.ASCII)
        for label in host.split(".")
    )):
        raise ValueError("Browser SSH URL has an invalid host or port.")
    loopback = _is_loopback_host(host)
    if (network == "loopback" and not loopback) or (url.scheme == "http" and (network != "loopback" or not loopback)):
        raise ValueError("Browser SSH requires HTTPS, except HTTP on localhost in loopback mode.")
    authority = f"[{host}]" if ":" in host else host
    port = url.port
    if port is not None and port != (443 if url.scheme == "https" else 80):
        authority += f":{port}"
    return f"{url.scheme}://{authority}/"


def main():
    parser = argparse.ArgumentParser(description="LAPIS WebUI")
    parser.add_argument("--bind", default=BIND_DEFAULT, help="Loopback or Tailscale IPv4 address (default: %(default)s)")
    parser.add_argument("--socket", default=LAPIS_SOCK_DEFAULT, help="LAPIS control socket (default: %(default)s)")
    parser.add_argument("--auth-file", type=Path, default=Path.home() / ".config/lapis/admin.json", help="Administrator credentials (default: %(default)s)")
    parser.add_argument("--bearer-tokens-file", type=Path, default=None, help="JSON file with SHA-256 hashed scoped Bearer tokens")
    parser.add_argument("--allowed-host", action="append", default=[], help="Additional allowed Host header value (repeatable)")
    parser.add_argument(
        "--trusted-proxy",
        action="append",
        default=[],
        help="Trusted reverse-proxy IP or CIDR allowed to supply X-Forwarded-For and X-Forwarded-Proto (repeatable)",
    )
    parser.add_argument("--enable-lifecycle-api", action="store_true", help="Opt-in to POST /api/v1/daemon/lifecycle (default: off)")
    parser.add_argument("--init-admin", action="store_true", help="Create an administrator account, then exit")
    parser.add_argument("--reset-admin", action="store_true", help="Reset the existing primary administrator password, then exit")
    parser.add_argument("--token-file", help=argparse.SUPPRESS)
    parser.add_argument("--secure-cookie", action="store_true", help="Require HTTPS at the local reverse proxy")
    parser.add_argument("--trust-tailscale-serve", action="store_true",
                        help="Use Tailscale Serve identity and roles on a trusted loopback HTTPS backend")
    parser.add_argument("--grafana-url", default=os.environ.get("LAPIS_GRAFANA_URL", ""),
                        help="Optional external Grafana dashboard URL for History (also LAPIS_GRAFANA_URL)")
    parser.add_argument("--browser-ssh-url", default=os.environ.get("LAPIS_BROWSER_SSH_URL", ""),
                        help="Optional dedicated browser SSH origin for WebUI admins")
    parser.add_argument("--browser-ssh-network", choices=("local", "public", "loopback"),
                        default=os.environ.get("LAPIS_BROWSER_SSH_NETWORK", "local"),
                        help="Terminal network for browser permissions (default: %(default)s)")
    parser.add_argument("--operations-db", type=Path, default=None,
                        help="SQLite replay and operation journal (default: $XDG_STATE_HOME/lapis/operations.sqlite3 "
                             "or ~/.local/state/lapis/operations.sqlite3)")
    parser.add_argument("--audit-log", default=os.environ.get("LAPIS_AUDIT_LOG", ""),
                        help="Daemon audit JSONL for native History")
    parser.add_argument("--history-days", type=int, choices=range(1, 31), metavar="1..30", default=7)
    parser.add_argument("--telemetry-log", default=os.environ.get("LAPIS_TELEMETRY_LOG", ""),
                        help="LAPIS JSONL telemetry log for built-in History (auto-detected if omitted)")
    parser.add_argument("--latency-metrics-file", default=os.environ.get("LAPIS_LATENCY_METRICS_FILE"),
                        help="Optional Prometheus bucket export file for the local exporter")
    parser.add_argument("--benchmark-history-dir", type=Path,
                        default=os.environ.get("LAPIS_BENCHMARK_HISTORY_DIR"),
                        help="Optional directory of benchmark telemetry JSONL files for History")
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
        if args.bearer_tokens_file:
            with args.bearer_tokens_file.open(encoding="utf-8") as stream:
                LapisHandler.BEARER_TOKENS = _read_bearer_tokens(stream)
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
    LapisHandler.BENCHMARK_HISTORY_DIR = args.benchmark_history_dir
    LapisHandler.PROBE_REPORT = args.probe_report
    LapisHandler.ENABLE_LIFECYCLE_API = bool(args.enable_lifecycle_api)
    _daemon_manager.ENABLE_LIFECYCLE_API = bool(args.enable_lifecycle_api)
    try:
        LapisHandler.BROWSER_SSH_URL = _parse_browser_ssh_url(args.browser_ssh_url, args.browser_ssh_network)
        LapisHandler.BROWSER_SSH_NETWORK = args.browser_ssh_network
    except ValueError as exc:
        parser.error(str(exc))
    try:
        LapisHandler.TRUSTED_PROXIES = parse_trusted_proxies(args.trusted_proxy)
    except ValueError as exc:
        parser.error(f"Invalid --trusted-proxy value: {exc}")
    if args.allowed_host:
        LapisHandler.ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1", host, *args.allowed_host}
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
        from .latency_archive import capture

        next_latency_sample = 0.0
        while not stop_index.is_set():
            if LapisHandler.OPERATIONS is None:
                open_journal()
            if LapisHandler.OPERATIONS is not None:
                try:
                    LapisHandler.OPERATIONS.ingest(args.telemetry_log, args.audit_log, args.benchmark_history_dir)
                except (OSError, sqlite3.Error) as error:
                    print(f"LAPIS history indexing failed: {error}", file=sys.stderr)
                stamp = time.monotonic()
                if stamp >= next_latency_sample:
                    next_latency_sample = stamp + 15
                    try:
                        capture(LapisHandler.OPERATIONS, LapisSocket(LapisHandler.SOCK_PATH), args.latency_metrics_file)
                    except (OSError, sqlite3.Error) as error:
                        print(f"LAPIS latency archive unavailable: {error}", file=sys.stderr)
            stop_index.wait(3)

    indexer = threading.Thread(target=index_history, daemon=True, name="lapis-history")
    indexer.start()
    print(f"LAPIS WebUI {VERSION} listening on {host}:{port}", file=sys.stderr)

    server = LapisHTTPServer((host, port), LapisHandler)
    HOST_RESOURCES.sample()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.", file=sys.stderr)
    finally:
        stop_index.set()
        server.server_close()
        indexer.join(timeout=2)

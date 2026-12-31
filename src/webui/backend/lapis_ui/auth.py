"""Authentication, CSRF, Bearer token, Host/CORS, session, rate-limiting, and admin credential helpers for LAPIS WebUI."""

import getpass
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import secrets
import stat
import tempfile
import threading
import time
from collections import OrderedDict, deque
from functools import lru_cache
from pathlib import Path

from .daemon_client import COOKIE_NAME, SESSION_SECONDS, password_hash

SESSION_IDLE_SECONDS = 3600
LOGIN_WINDOW = 60
LOGIN_ATTEMPTS = 10
LOGIN_PEERS = 256
SESSION_ROLE_CAP = 64
DUMMY_SALT = secrets.token_hex(16)
DUMMY_DIGEST = secrets.token_hex(64)

VALID_SCOPES = frozenset({"read", "write", "metrics", "admin"})
ROLE_DEFAULT_SCOPES = {
    "observer": frozenset({"read", "metrics"}),
    "operator": frozenset({"read", "write", "metrics"}),
    "admin": frozenset({"read", "write", "metrics", "admin"}),
}
SESSION_ID_PATTERN = r"^[0-9a-f]{64}$"
_SHA256_RE = re.compile(SESSION_ID_PATTERN)
_HOSTNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$", re.ASCII)


class ApiRateLimiter:
    """Bounded, thread-safe sliding-window rate limiter keyed by client or token identifier."""

    def __init__(self, max_requests: int = 120, window_seconds: float = 60.0, max_keys: int = 256):
        self.max_requests = max(1, int(max_requests))
        self.window_seconds = float(window_seconds)
        self.max_keys = max(1, int(max_keys))
        self._lock = threading.Lock()
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()

    def check(self, key: str, *, limit: int | None = None) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds); retry_after_seconds is 0 when allowed and >= 1 when denied."""
        eff_limit = self.max_requests if limit is None else int(limit)
        if eff_limit <= 0:
            return False, max(1, int(math.ceil(self.window_seconds)))
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is not None:
                while bucket and bucket[0] <= cutoff:
                    bucket.popleft()
                if not bucket:
                    del self._buckets[key]
                    bucket = None
            if bucket is not None and len(bucket) >= eff_limit:
                self._buckets.move_to_end(key)
                oldest_relevant = bucket[len(bucket) - eff_limit]
                retry_after = max(1, int(math.ceil(self.window_seconds - (now - oldest_relevant))))
                return False, retry_after
            if bucket is None:
                while len(self._buckets) >= self.max_keys:
                    self._buckets.popitem(last=False)
                bucket = deque()
                self._buckets[key] = bucket
            bucket.append(now)
            self._buckets.move_to_end(key)
            return True, 0

    def reset(self) -> None:
        """Clear all rate-limiter buckets."""
        with self._lock:
            self._buckets.clear()


def hash_bearer_token(raw_token: str) -> str:
    """Return the lowercase SHA-256 hex digest of a raw Bearer token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _server_cfg():
    from . import server as _server

    return _server


def session_remaining_seconds(cookie_val: str) -> int | None:
    """Return remaining valid seconds for a session cookie, or None if invalid or expired."""
    if not isinstance(cookie_val, str) or not cookie_val:
        return None
    cfg = _server_cfg()
    handler = getattr(cfg, "LapisHandler", None)
    if handler is None:
        return None
    now = time.monotonic()
    with handler.sessions_lock:
        for key, item in list(handler.sessions.items()):
            if AuthMixin._session_remaining(item, now) <= 0:
                del handler.sessions[key]
        entry = handler.sessions.get(cookie_val)
        if entry is None:
            return None
        rem = AuthMixin._session_remaining(entry, now)
        if rem <= 0:
            handler.sessions.pop(cookie_val, None)
            return None
        return max(0, int(rem))


def _normalize_bearer_entries(entries) -> dict[str, dict]:
    if not isinstance(entries, list):
        raise ValueError("bearer_tokens must be a JSON array")
    result: dict[str, dict] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("Invalid bearer token entry")
        digest = entry.get("sha256")
        if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest.lower()):
            raise ValueError("Bearer token entry requires a 64-character hex sha256 digest")
        user = entry.get("user") or entry.get("name") or "automation"
        if not isinstance(user, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", user):
            raise ValueError("Invalid bearer token user name")
        role = entry.get("role", "observer")
        if role not in ("observer", "operator", "admin"):
            raise ValueError("Invalid bearer token role")
        raw_scopes = entry.get("scopes")
        if raw_scopes is None:
            scopes = ROLE_DEFAULT_SCOPES[role]
        else:
            if not isinstance(raw_scopes, list) or not all(isinstance(s, str) and s in VALID_SCOPES for s in raw_scopes):
                raise ValueError("Invalid bearer token scopes")
            scopes = frozenset(raw_scopes)
        result[digest.lower()] = {"user": user, "role": role, "scopes": scopes}
    return result


def _read_bearer_tokens(stream) -> dict[str, dict]:
    data = json.load(stream)
    if isinstance(data, dict) and "tokens" in data:
        return _normalize_bearer_entries(data["tokens"])
    return _normalize_bearer_entries(data)


def _read_admin(stream):
    admin = json.load(stream)
    fields = {"username": r"[A-Za-z0-9_.-]{1,64}", "salt": r"[a-f0-9]{32}", "hash": r"[a-f0-9]{128}"}
    if not isinstance(admin, dict) or not all(isinstance(admin.get(key), str) and re.fullmatch(pattern, admin[key])
                                              for key, pattern in fields.items()):
        raise ValueError("Invalid administrator credentials file")
    if "role" in admin and admin["role"] not in ("operator", "observer", "admin"):
        raise ValueError("Invalid administrator role")
    if "users" in admin:
        if not isinstance(admin["users"], list):
            raise ValueError("Invalid users list in credentials file")
        for user in admin["users"]:
            if not isinstance(user, dict) or not all(isinstance(user.get(k), str) and re.fullmatch(p, user[k])
                                                     for k, p in fields.items()):
                raise ValueError("Invalid user entry in credentials file")
            if user.get("role", "operator") not in ("operator", "observer", "admin"):
                raise ValueError("Invalid user role in credentials file")
    if "bearer_tokens" in admin:
        _normalize_bearer_entries(admin["bearer_tokens"])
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
    admin["hash"] = _server_cfg().password_hash(password, salt)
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
    primary = dict(admin)
    if primary.get("role") not in ("observer", "operator", "admin"):
        primary["role"] = "admin"
    accounts[primary["username"]] = primary
    for entry in admin.get("users", []):
        user_entry = dict(entry)
        if user_entry.get("role") not in ("observer", "operator", "admin"):
            user_entry["role"] = "operator"
        accounts.setdefault(user_entry["username"], user_entry)
    return accounts


@lru_cache(maxsize=4)
def _cached_accounts(path, device, inode, changed_ns):
    with open(path, encoding="utf-8") as stream:
        return _index_accounts(_read_admin(stream))


def _parse_host_header(raw_host: str) -> str | None:
    """Return normalized lowercase host (without port) or None if malformed."""
    if not raw_host or any(ch.isspace() or ch in "/\\@?" for ch in raw_host):
        return None
    if raw_host.startswith("["):
        end = raw_host.find("]")
        if end < 2:
            return None
        addr_part = raw_host[1:end]
        rest = raw_host[end + 1:]
        if rest:
            if not rest.startswith(":") or not rest[1:].isdigit():
                return None
            port = int(rest[1:])
            if not 1 <= port <= 65535:
                return None
        try:
            return str(ipaddress.IPv6Address(addr_part))
        except ValueError:
            return None
    if raw_host.count(":") > 1:
        return None
    host_part, sep, port_part = raw_host.partition(":")
    if sep:
        if not port_part.isdigit():
            return None
        port = int(port_part)
        if not 1 <= port <= 65535:
            return None
    host_lower = host_part.lower()
    try:
        return str(ipaddress.IPv4Address(host_lower))
    except ValueError:
        pass
    if _HOSTNAME_RE.fullmatch(host_lower):
        return host_lower
    return None


def parse_trusted_proxies(values) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """Parse trusted reverse-proxy IPs or CIDRs into immutable network objects."""
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for raw in values or ():
        if isinstance(raw, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            nets.append(raw)
            continue
        text = str(raw).strip()
        if not text:
            continue
        nets.append(ipaddress.ip_network(text, strict=False))
    return tuple(nets)


def _normalize_ip(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        addr = ipaddress.ip_address(str(raw).strip())
    except ValueError:
        return None
    mapped = getattr(addr, "ipv4_mapped", None)
    return mapped if mapped is not None else addr


def _ip_in_networks(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...],
) -> bool:
    if addr is None or not networks:
        return False
    for net in networks:
        if addr.version == net.version and addr in net:
            return True
    return False


class AuthMixin:
    TRUSTED_PROXIES: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()

    def _trusted_proxy_networks(self) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
        raw = getattr(self, "TRUSTED_PROXIES", ()) or ()
        if not raw:
            return ()
        try:
            return parse_trusted_proxies(raw)
        except ValueError:
            return ()

    def _peer_ip(self) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
        client = getattr(self, "client_address", None)
        if not client:
            return None
        return _normalize_ip(client[0])

    def _is_trusted_proxy(self) -> bool:
        return _ip_in_networks(self._peer_ip(), self._trusted_proxy_networks())

    def _client_ip(self) -> str:
        """Return effective client IP, honoring X-Forwarded-For only from configured trusted proxies."""
        peer = self._peer_ip()
        if peer is None:
            return "unknown"
        nets = self._trusted_proxy_networks()
        if not _ip_in_networks(peer, nets):
            return str(peer)
        xff_headers = self.headers.get_all("X-Forwarded-For", [])
        if not xff_headers:
            return str(peer)
        hops: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        for hdr in xff_headers:
            for part in hdr.split(","):
                parsed = _normalize_ip(part)
                if parsed is not None:
                    hops.append(parsed)
        if not hops:
            return str(peer)
        # Walk right-to-left skipping configured trusted proxy hops to defeat spoofed left-hand entries.
        for candidate in reversed(hops):
            if not _ip_in_networks(candidate, nets):
                return str(candidate)
        return str(hops[0])

    def _cookie_attrs(self) -> str:
        attrs = "HttpOnly; SameSite=Strict; Path=/"
        if self.SECURE_COOKIE:
            attrs += "; Secure"
        return attrs

    def _host_ok(self) -> bool:
        hosts = self.headers.get_all("Host", [])
        if len(hosts) != 1:
            return False
        raw_host = hosts[0].strip()
        parsed_host = _parse_host_header(raw_host)
        if parsed_host is None:
            return False
        allowed = getattr(self, "ALLOWED_HOSTS", None)
        if allowed:
            norm_allowed = set()
            for item in allowed:
                h = _parse_host_header(str(item).strip())
                if h is not None:
                    norm_allowed.add(h)
                norm_allowed.add(str(item).strip().lower())
            return parsed_host in norm_allowed or raw_host.lower() in norm_allowed
        default_hosts = {"127.0.0.1", "localhost", "::1"}
        server = getattr(self, "server", None)
        if server is not None:
            bind_host = getattr(server, "server_address", ("", 0))[0]
            if bind_host:
                default_hosts.add(str(bind_host).lower())
        return parsed_host in default_hosts

    def _cors_ok(self) -> bool:
        origin = self.headers.get("Origin")
        if origin is None:
            return True
        host = (self.headers.get("Host", "") or "").strip()
        if self.SECURE_COOKIE:
            schemes: tuple[str, ...] = ("https",)
        elif self._is_trusted_proxy():
            fwd_proto = (self.headers.get("X-Forwarded-Proto", "") or "").split(",")[0].strip().lower()
            schemes = ("https", "http") if fwd_proto == "https" else ("http",)
        else:
            schemes = ("http",)
        if any(hmac.compare_digest(origin.encode(), f"{s}://{host}".encode()) for s in schemes):
            return True
        allowed_origins = getattr(self, "ALLOWED_ORIGINS", ()) or ()
        return any(hmac.compare_digest(origin.encode(), str(o).encode()) for o in allowed_origins)

    def _token_matches(self, candidate: str) -> bool:
        return bool(candidate.isascii() and candidate and self.TOKEN and hmac.compare_digest(candidate, self.TOKEN))

    def _observer_token_matches(self, candidate: str) -> bool:
        return bool(
            candidate.isascii()
            and candidate
            and self.OBSERVER_TOKEN
            and hmac.compare_digest(candidate, self.OBSERVER_TOKEN)
        )

    def _bearer_auth(self) -> tuple[bool, str, str, frozenset[str]]:
        auth_hdr = (self.headers.get("Authorization") or "").strip()
        if not auth_hdr:
            return False, "", "", frozenset()
        scheme, _, token = auth_hdr.partition(" ")
        if scheme.lower() != "bearer":
            return False, "", "", frozenset()
        raw = token.strip()
        if not raw or not raw.isascii() or len(raw) > 512:
            return False, "", "", frozenset()
        digest = hash_bearer_token(raw)
        tokens = getattr(self, "BEARER_TOKENS", None) or {}
        if not tokens and isinstance(self.ADMIN, dict) and "bearer_tokens" in self.ADMIN:
            try:
                tokens = _normalize_bearer_entries(self.ADMIN["bearer_tokens"])
            except ValueError:
                tokens = {}
        matched_entry = None
        for stored_hash, entry in tokens.items():
            if hmac.compare_digest(digest, str(stored_hash).lower()):
                matched_entry = entry
        if matched_entry is None:
            return False, "", "", frozenset()
        role = str(matched_entry.get("role", "observer"))
        if role not in ("observer", "operator", "admin"):
            role = "observer"
        scopes = frozenset(matched_entry.get("scopes", ROLE_DEFAULT_SCOPES[role]))
        user = str(matched_entry.get("user", "automation"))
        return True, user, role, scopes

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

    @staticmethod
    def _session_remaining(entry, now: float) -> float:
        if isinstance(entry, dict):
            if "created" in entry:
                abs_rem = (float(entry["created"]) + SESSION_SECONDS) - now
                if "exp" in entry:
                    abs_rem = min(abs_rem, float(entry["exp"]) - now)
            else:
                abs_rem = float(entry.get("exp", 0)) - now
            if "last_seen" in entry:
                idle_rem = (float(entry["last_seen"]) + SESSION_IDLE_SECONDS) - now
            else:
                idle_rem = abs_rem
            return min(abs_rem, idle_rem)
        if isinstance(entry, (int, float)):
            return float(entry) - now
        return -1.0

    def session_remaining_seconds(self, cookie_val: str | None = None) -> int | None:
        """Return remaining valid seconds for a session cookie, or None if invalid or expired."""
        token = self._session_cookie() if cookie_val is None else cookie_val
        if not isinstance(token, str) or not token:
            return None
        now = time.monotonic()
        with self.sessions_lock:
            for key, item in list(self.sessions.items()):
                if self._session_remaining(item, now) <= 0:
                    del self.sessions[key]
            entry = self.sessions.get(token)
            if entry is None:
                return None
            rem = self._session_remaining(entry, now)
            if rem <= 0:
                self.sessions.pop(token, None)
                return None
            return max(0, int(rem))

    def _new_session(self, user: str = "", role: str = "operator") -> str | None:
        cfg = _server_cfg()
        role_cap = cfg.SESSION_ROLE_CAP
        session = secrets.token_urlsafe(32)
        now = time.monotonic()
        norm_role = role if role in ("observer", "operator", "admin") else "operator"
        with self.sessions_lock:
            for key, entry in list(self.sessions.items()):
                if self._session_remaining(entry, now) <= 0:
                    del self.sessions[key]
            current = self._session_cookie()
            if current in self.sessions:
                del self.sessions[current]
            if user not in ("", "observer"):
                same_user = [k for k, v in self.sessions.items()
                             if (v.get("user"), v.get("role")) == (user, norm_role)]
                user_cap = max(1, min(role_cap, 8))
                while len(same_user) >= user_cap:
                    del self.sessions[same_user.pop(0)]
            if sum(entry["role"] == norm_role for entry in self.sessions.values()) >= role_cap:
                return None
            self.sessions[session] = {
                "created": now,
                "last_seen": now,
                "exp": now + SESSION_SECONDS,
                "user": user,
                "role": norm_role,
            }
        return session

    def _active_sessions(self):
        now = time.monotonic()
        current = self._session_cookie()
        items = []
        with self.sessions_lock:
            for cookie, entry in self.sessions.items():
                remaining = self._session_remaining(entry, now)
                if remaining <= 0:
                    continue
                metadata = entry if isinstance(entry, dict) else {}
                items.append({
                    "id": hash_bearer_token(cookie),
                    "user": metadata.get("user", ""),
                    "role": metadata.get("role", "operator"),
                    "expires_in_s": max(1, int(remaining)),
                    "current": cookie == current,
                })
        return items

    def _revoke_session(self, session_id):
        now = time.monotonic()
        with self.sessions_lock:
            for cookie, entry in self.sessions.items():
                # Only the digest leaves the server; it cannot be used as a session cookie.
                if secrets.compare_digest(hash_bearer_token(cookie), session_id):
                    del self.sessions[cookie]
                    return self._session_remaining(entry, now) > 0
        return False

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
        def is_observer(roles):
            return isinstance(roles, dict) and any(
                isinstance(key, str) and key.lower() == login and value == "observer"
                for key, value in roles.items()
            )
        if is_observer(self.TAILSCALE_ROLES):
            return login, "observer"
        admin = self.ADMIN
        if isinstance(admin, dict):
            observers = [str(u).lower() for u in admin.get("observers", ()) if isinstance(u, str)]
            ts_roles = admin.get("tailscale_roles")
            if login in observers or is_observer(ts_roles):
                return login, "observer"
        return login, "operator"

    def _auth_details(self, *, touch: bool = True) -> tuple[bool, str, str, str, frozenset[str]]:
        # 1. Scoped Bearer token (RFC 6750, SHA-256 hashed, independent of Cookie+CSRF)
        auth_hdr = (self.headers.get("Authorization") or "").strip()
        if auth_hdr.lower().startswith("bearer "):
            ok, b_user, b_role, b_scopes = self._bearer_auth()
            if ok:
                return True, b_user, b_role, "bearer", b_scopes
            return False, "", "", "bearer", frozenset()

        # 2. Legacy X-Lapis-Token header
        hdr_tok = self.headers.get("X-Lapis-Token", "").strip()
        ts_user, ts_role = self._tailscale_identity()
        if self._token_matches(hdr_tok):
            eff_role = ts_role if ts_user else "operator"
            return True, ts_user, eff_role, "token", ROLE_DEFAULT_SCOPES.get(eff_role, ROLE_DEFAULT_SCOPES["operator"])
        if self._observer_token_matches(hdr_tok):
            return True, (ts_user or "observer"), "observer", "token", ROLE_DEFAULT_SCOPES["observer"]

        # 3. Session cookie (WebUI browser auth)
        now = time.monotonic()
        cookie_val = self._session_cookie()
        with self.sessions_lock:
            for key, item in list(self.sessions.items()):
                if self._session_remaining(item, now) <= 0:
                    del self.sessions[key]
            entry = self.sessions.get(cookie_val)
            if entry is None:
                return False, "", "", "", frozenset()
            if isinstance(entry, dict):
                if touch:
                    entry["last_seen"] = now
                sess_user = str(entry.get("user") or "")
                sess_role = entry.get("role") if entry.get("role") in ("observer", "operator", "admin") else "operator"
            else:
                sess_user = ""
                sess_role = "operator"
        eff_user = sess_user or ts_user
        eff_role = "observer" if (sess_role == "observer" or (not sess_user and ts_user and ts_role == "observer")) else sess_role
        return True, eff_user, eff_role, "session", ROLE_DEFAULT_SCOPES.get(eff_role, ROLE_DEFAULT_SCOPES["operator"])

    def _auth_context(self) -> tuple[bool, str, str]:
        authed, user, role, _, _ = self._auth_details()
        return authed, user, role

    def _auth_ok(self) -> bool:
        return self._auth_context()[0]

    @staticmethod
    def _has_scope(scopes: frozenset[str], required: str) -> bool:
        return required in scopes or "admin" in scopes

    def _csrf_ok(self) -> bool:
        # Bearer token auth is stateless (RFC 6750) and immune to cookie CSRF.
        auth_hdr = (self.headers.get("Authorization") or "").strip()
        if auth_hdr.lower().startswith("bearer ") and not self._session_cookie():
            return self._cors_ok()
        site = self.headers.get("Sec-Fetch-Site", "").lower()
        if site and site not in ("same-origin", "none"):
            return False
        origin = self.headers.get("Origin")
        if origin is not None:
            return self._cors_ok()
        return not self._session_cookie() or self.headers.get("X-Requested-With") == "lapis-webui"

    def _login_peer(self) -> tuple[str, str]:
        peer = self._client_ip()
        login, _ = self._tailscale_identity()
        return (peer, login) if login else ("ip", peer)

    def _reserve_login_attempt(self, peer: tuple[str, str]) -> bool:
        cfg = _server_cfg()
        login_window = cfg.LOGIN_WINDOW
        login_attempts = cfg.LOGIN_ATTEMPTS
        login_peers = cfg.LOGIN_PEERS
        now = time.monotonic()
        with self.login_lock:
            attempts = [t for t in self.login_attempts.get(peer, ()) if now - t < login_window]
            if len(attempts) >= login_attempts:
                return False
            if peer[0] not in ("ip",):
                ip_key = ("ip_total", peer[0])
                ip_attempts = [t for t in self.login_attempts.get(ip_key, ()) if now - t < login_window]
                if len(ip_attempts) >= login_attempts * 4:
                    return False
                if ip_key not in self.login_attempts and len(self.login_attempts) >= login_peers:
                    self.login_attempts.popitem(last=False)
                self.login_attempts[ip_key] = [*ip_attempts, now]
                self.login_attempts.move_to_end(ip_key)
            if peer not in self.login_attempts and len(self.login_attempts) >= login_peers:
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
            cfg = _server_cfg()
            digest = cfg.password_hash(password, account["salt"] if account else cfg.DUMMY_SALT)
            matched = hmac.compare_digest(digest, account["hash"] if account else cfg.DUMMY_DIGEST)
            if not matched or account is None:
                return False, "", ""
            role = account.get("role") if account.get("role") in ("observer", "operator", "admin") else "operator"
            return True, username, role
        except (OSError, ValueError):
            return False, "", ""

    def _handle_login(self, body: dict):
        unknown = set(body) - {"username", "password", "token"}
        if unknown:
            self._problem(422, "unknown_field", f"Unexpected field(s): {', '.join(sorted(unknown))}.")
            return
        peer = self._login_peer()
        with self.login_lock:
            reserved = peer not in self.login_inflight and self.login_worker.acquire(blocking=False)
            if reserved:
                self.login_inflight.add(peer)
        if not reserved:
            self._problem(503, "login_busy", "Login is busy. Try again shortly.",
                          extra_headers=[("Retry-After", "1")])
            return
        try:
            if not self._reserve_login_attempt(peer):
                self._problem(429, "rate_limited", "Too many login attempts. Try again in a minute.",
                              extra_headers=[("Retry-After", str(_server_cfg().LOGIN_WINDOW))])
                return
            valid, login_user, login_role = self._verify_login(body)
        finally:
            with self.login_lock:
                self.login_inflight.remove(peer)
                self.login_worker.release()
        if not valid:
            message = "Invalid username or password" if self.ADMIN else "Invalid access token"
            self._problem(401, "invalid_credentials", message)
            return
        session = self._new_session(user=login_user, role=login_role)
        if session is None:
            self._problem(429, "session_quota_reached", "Session quota reached. Close an existing session.")
            return
        self._send_json({"ok": True, "role": login_role, "user": login_user}, extra_headers=[
            ("Set-Cookie", f"{COOKIE_NAME}={session}; Max-Age={SESSION_SECONDS}; {self._cookie_attrs()}")
        ])

"""Local operation journal and indexed replay of LAPIS JSONL evidence."""

from contextlib import contextmanager
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import stat
import threading
import time

from .daemon_client import CLASSES
from .telemetry_log import _find_telemetry_log, _is_safe_autodiscovery_file, _open_regular

ACTIONS = ("pass", "drop", "tx", "redirect", "aborted")
RANGES = {"15m": 900, "1h": 3600, "6h": 21600, "24h": 86400, "7d": 604800}
OP_ID = re.compile(r"[0-9a-f]{32}")
BOOT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
MAX_RECORD = 8192
BATCH_BYTES = 512 * 1024
MAX_EVENTS = 125_000
MAX_OPERATIONS = 10_000
MAX_COMPACT_RECORD = 1024
PENDING_MS = 25_000
SQLITE_BUSY_TIMEOUT_MS = 5000

_SOURCE_COLUMNS = "kind, dev, inode, prefix, offset, legacy, last_clock"
_SOURCE_SCHEMA = """(
    kind TEXT NOT NULL, dev INTEGER NOT NULL, inode INTEGER NOT NULL,
    prefix TEXT NOT NULL, offset INTEGER NOT NULL, legacy TEXT NOT NULL,
    last_clock INTEGER NOT NULL, PRIMARY KEY (kind, dev, inode)
)"""
_SCHEMA = f"""
CREATE TABLE IF NOT EXISTS sources {_SOURCE_SCHEMA};
CREATE TABLE IF NOT EXISTS source_progress (
    kind TEXT NOT NULL, dev INTEGER NOT NULL, inode INTEGER NOT NULL,
    prefix TEXT NOT NULL, offset INTEGER NOT NULL, discarding INTEGER NOT NULL,
    skipped_records INTEGER NOT NULL, relative_session TEXT,
    PRIMARY KEY (kind, dev, inode)
);
CREATE TABLE IF NOT EXISTS history_selection (
    id INTEGER PRIMARY KEY CHECK (id = 1), relative_session TEXT
);
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY, kind TEXT NOT NULL, recorded_ms INTEGER NOT NULL,
    wall_ms INTEGER, clock_ms INTEGER NOT NULL, session TEXT NOT NULL,
    attachment TEXT NOT NULL, vector TEXT, payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS event_wall ON events(wall_ms, id);
CREATE INDEX IF NOT EXISTS event_session ON events(session, clock_ms, id);
CREATE INDEX IF NOT EXISTS event_kind_wall ON events(kind, wall_ms, id);
CREATE INDEX IF NOT EXISTS event_audit_order ON events(coalesce(wall_ms, recorded_ms), id)
    WHERE kind = 'operation';
CREATE TABLE IF NOT EXISTS rollback_origins (
    id TEXT PRIMARY KEY, instance TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS latest_daemon_start (
    id INTEGER PRIMARY KEY CHECK (id = 1), instance TEXT NOT NULL, wall_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS rollback_origin_clock (
    id TEXT PRIMARY KEY, boot TEXT NOT NULL, mono_ns INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS local_daemon_start_clock (
    id INTEGER PRIMARY KEY CHECK (id = 1), instance TEXT NOT NULL, boot TEXT NOT NULL, mono_ns INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS operations (
    id TEXT PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL, fingerprint TEXT NOT NULL,
    state TEXT NOT NULL, stage TEXT, created_ms INTEGER NOT NULL, updated_ms INTEGER NOT NULL,
    summary TEXT NOT NULL DEFAULT '', cli TEXT NOT NULL DEFAULT ''
);
"""


def now_ms():
    return time.time_ns() // 1_000_000


def _digest(value):
    return sha256(value).hexdigest()[:32]


def _number(value, ceiling=2**63 - 1):
    return value if type(value) is int and 0 <= value <= ceiling else None


def _boot_id():
    try:
        value = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        return ""
    return value if BOOT_ID.fullmatch(value) else ""


def _monotonic_ns(record):
    exact = record.get("mono_ns", "")
    if isinstance(exact, str) and re.fullmatch(r"[0-9]{1,20}", exact):
        return _number(int(exact))
    return None


def _clock(record):
    exact = _monotonic_ns(record)
    if exact is not None:
        return exact // 1_000_000
    value = record.get("t")
    if type(value) in (float, int) and 0 <= value < 2**53 and math.isfinite(value):
        return round(value * 1000)
    return None


def _text(value, max_length):
    return value if isinstance(value, str) and len(value) <= max_length else ""


_SENSITIVE_CMD_RE = re.compile(
    r"(?i)\b(mgmt_[a-z0-9_-]*|management|persist[_-]id|token|secret|password|passwd|auth[_-]?key|api[_-]?key|bearer)\b"
)


def _clean_hint(value, max_length=200):
    if value is None:
        return ""
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value)).strip()
    text = re.sub(r"\s+", " ", text)
    if len(text) > max_length:
        return text[: max_length - 1].rstrip() + "…"
    return text


def _redact_cmd_hint(cmd):
    clean = _clean_hint(cmd, 240)
    if not clean:
        return ""
    if _SENSITIVE_CMD_RE.search(clean):
        parts = clean.split()
        head = " ".join(parts[:2]) if len(parts) >= 2 else parts[0]
        return _clean_hint(f"{head} [REDACTED]", 200)
    return clean


def _summarize_operation(action, body):
    """Extract clean, non-secret (summary, cli) strings for the operation journal."""
    act = _clean_hint(action, 64)
    args = body if isinstance(body, dict) else {}

    if act in ("block", "block.add"):
        target = _clean_hint(args.get("ip") or args.get("dst") or "", 64)
        proto = _clean_hint(args.get("class") or args.get("protocol") or "", 16)
        dport = args.get("dport") if args.get("dport") is not None else args.get("ports")
        dport_s = _clean_hint(dport, 32) if dport is not None else ""
        permanent = args.get("permanent") is True
        ttl = args.get("ttl")
        parts = [p for p in (target, f"({proto})" if proto else "", f"dport={dport_s}" if dport_s else "") if p]
        if permanent:
            parts.append("permanent")
        elif ttl is not None and str(ttl) != "":
            parts.append(f"ttl={_clean_hint(ttl, 16)}s")
        cli_parts = ["BLOCK"]
        if target:
            cli_parts.append(target)
        if proto:
            cli_parts.append(proto)
        if dport_s:
            cli_parts.append(f"dport={dport_s}")
        if permanent:
            cli_parts.append("permanent")
        elif ttl is not None and str(ttl) != "":
            cli_parts.append(f"ttl={_clean_hint(ttl, 16)}")
        return _clean_hint(" ".join(parts) or act, 200), _clean_hint(" ".join(cli_parts), 256)

    if act == "unblock":
        target = _clean_hint(args.get("ip") or args.get("dst") or "", 64)
        proto = _clean_hint(args.get("class") or args.get("protocol") or "", 16)
        dport = args.get("dport") if args.get("dport") is not None else args.get("ports")
        dport_s = _clean_hint(dport, 32) if dport is not None else ""
        parts = [p for p in ("unblock", target, f"({proto})" if proto else "", f"dport={dport_s}" if dport_s else "") if p]
        cli_parts = ["UNBLOCK"]
        if target:
            cli_parts.append(target)
        if proto:
            cli_parts.append(proto)
        if dport_s:
            cli_parts.append(f"dport={dport_s}")
        return _clean_hint(" ".join(parts), 200), _clean_hint(" ".join(cli_parts), 256)

    if act in ("stage", "policy.stage", "acl/stage", "acl.stage"):
        cmds = args.get("commands")
        if isinstance(cmds, list) and cmds:
            redacted = [_redact_cmd_hint(c) for c in cmds if isinstance(c, str) and c.strip()]
            if redacted:
                first = redacted[0]
                if len(redacted) == 1:
                    return _clean_hint(first, 200), _clean_hint(first, 256)
                extra = len(redacted) - 1
                return (
                    _clean_hint(f"{len(redacted)} commands: {first} (+{extra} more)", 200),
                    _clean_hint(f"{first}; ... (+{extra})", 256),
                )
        key = _clean_hint(args.get("key") or args.get("vector") or "", 48)
        val = args.get("value")
        if key:
            val_s = "[REDACTED]" if _SENSITIVE_CMD_RE.search(key) else _clean_hint(val, 64)
            summary = f"{key}={val_s}" if val_s else key
            cli = f"SET {key} {val_s}".strip()
            return _clean_hint(summary, 200), _clean_hint(cli, 256)
        gen = _clean_hint(args.get("generation") or "", 24)
        return (_clean_hint(f"{act} gen={gen}" if gen else act, 200), "")

    if act in ("commit", "acl/commit", "commit-confirm"):
        seconds = args.get("seconds") if args.get("seconds") is not None else args.get("timeout")
        label = _clean_hint(args.get("label") or "", 64)
        persist = "[REDACTED]" if args.get("persist_id") else ""
        gen = _clean_hint(args.get("generation") or "", 24)
        parts = []
        cli_parts = ["COMMIT"]
        if seconds is not None and str(seconds) != "":
            sec_s = _clean_hint(seconds, 16)
            parts.append(f"confirm={sec_s}s")
            cli_parts.append(f"CONFIRM {sec_s}")
        if label:
            parts.append(f"label={label}")
            cli_parts.append(f"LABEL {label}")
        if persist:
            parts.append(f"persist={persist}")
            cli_parts.append(f"PERSIST {persist}")
        if gen:
            if not parts:
                parts.append(f"gen={gen}")
            cli_parts.append(f"IF {gen}")
        return _clean_hint(" ".join(parts) or act, 200), _clean_hint(" ".join(cli_parts), 256)

    if act in ("confirm", "acl/confirm", "rollback", "acl/rollback", "discard", "cancel-commit", "validate", "acl/validate"):
        base = act.removeprefix("acl/")
        gen = _clean_hint(args.get("generation") or "", 24)
        persist = "[REDACTED]" if args.get("persist_id") else ""
        parts = [base]
        cli_parts = [base.upper()]
        if persist:
            parts.append(f"persist={persist}")
            cli_parts.append(f"PERSIST {persist}")
        if gen:
            parts.append(f"gen={gen}")
            cli_parts.append(f"IF {gen}")
        return _clean_hint(" ".join(parts), 200), _clean_hint(" ".join(cli_parts), 256)

    if act == "mode":
        mode = _clean_hint(args.get("mode") or "", 24)
        return (
            _clean_hint(f"mode={mode}" if mode else "mode", 200),
            _clean_hint(f"SET mode {mode}" if mode else "SET mode", 256),
        )

    if act == "attach":
        topo = _clean_hint(args.get("topology") or "", 24)
        out_if = _clean_hint(args.get("out") or "", 24)
        in_if = _clean_hint(args.get("in") or "", 24)
        mode = _clean_hint(args.get("mode") or "", 24)
        parts = [p for p in (topo, f"out={out_if}" if out_if else "", f"in={in_if}" if in_if else "", f"({mode})" if mode else "") if p]
        cli_parts = ["ATTACH"]
        if out_if:
            cli_parts.append(f"out={out_if}")
        if in_if:
            cli_parts.append(f"in={in_if}")
        if mode:
            cli_parts.append(f"mode={mode}")
        if topo:
            cli_parts.append(f"topology={topo}")
        return _clean_hint(" ".join(parts) or "attach", 200), _clean_hint(" ".join(cli_parts), 256)

    if act == "detach":
        return "detach XDP", "DETACH"

    if act == "net/probe":
        enabled = args.get("enabled")
        interval = args.get("interval_ms")
        timeout = args.get("timeout_ms")
        state_s = "enable" if enabled is True else ("disable" if enabled is False else "")
        parts = ["probe"]
        cli_parts = ["PROBE"]
        if state_s:
            parts.append(state_s)
            cli_parts.append(state_s)
        if interval is not None and str(interval) != "":
            iv_s = _clean_hint(interval, 16)
            parts.append(f"interval={iv_s}ms")
            cli_parts.append(f"interval_ms={iv_s}")
        if timeout is not None and str(timeout) != "":
            to_s = _clean_hint(timeout, 16)
            parts.append(f"timeout={to_s}ms")
            cli_parts.append(f"timeout_ms={to_s}")
        return _clean_hint(" ".join(parts), 200), _clean_hint(" ".join(cli_parts), 256)

    if act == "lock":
        ttl = args.get("ttl_s")
        if ttl is not None and str(ttl) != "":
            ttl_s = _clean_hint(ttl, 16)
            return f"lock ttl={ttl_s}s", f"LOCK {ttl_s}"
        return "lock candidate", "LOCK"

    if act == "unlock":
        if args.get("discard_dirty") is True:
            return "unlock (discard dirty)", "UNLOCK --discard-dirty"
        return "unlock candidate", "UNLOCK"

    if act in ("restore", "revision-delete"):
        rev = _clean_hint(args.get("revision") or "", 24)
        gen = _clean_hint(args.get("generation") or "", 24)
        if act == "restore":
            cli = f"STAGE {gen} SET restore {rev}" if (gen and rev) else (f"SET restore {rev}" if rev else "SET restore")
            return _clean_hint(f"restore revision {rev}" if rev else "restore", 200), _clean_hint(cli, 256)
        cli = f"DELETE-REVISION {rev} IF {gen}" if (rev and gen) else (f"DELETE-REVISION {rev}" if rev else "DELETE-REVISION")
        return _clean_hint(f"delete revision {rev}" if rev else "revision-delete", 200), _clean_hint(cli, 256)

    if act == "acl/ep-session":
        op_s = _clean_hint(args.get("op") or "", 16)
        target = _clean_hint(args.get("cidr") or args.get("ip") or "", 64)
        parts = [p for p in ("ep-session", op_s, target) if p]
        cli_parts = [p for p in ("SET acl ep-session", op_s, target) if p]
        return _clean_hint(" ".join(parts), 200), _clean_hint(" ".join(cli_parts), 256)

    if act == "acl/sched-mask":
        mask = args.get("mask") if args.get("mask") is not None else args.get("sched_mask")
        mask_s = _clean_hint(mask, 32)
        return (
            _clean_hint(f"sched_mask={mask_s}" if mask_s else "sched_mask", 200),
            _clean_hint(f"SET acl sched-mask {mask_s}".strip(), 256),
        )

    if act == "acl/import-json":
        pol = args.get("policy")
        if isinstance(pol, dict):
            n_acls = len(pol.get("acls")) if isinstance(pol.get("acls"), list) else 0
            return _clean_hint(f"import ACL JSON ({n_acls} ACLs)", 200), "ACL-IMPORT-JSON"
        return "import ACL JSON policy", "ACL-IMPORT-JSON"

    if act.startswith("daemon/"):
        sub = act.removeprefix("daemon/")
        return _clean_hint(f"daemon {sub}", 200), _clean_hint(f"systemctl {sub} lapisd", 256)

    return act, ""


def _event(record, audit):
    """Keep only structured evidence fields. Never store raw request bodies or probe tokens."""
    if audit:
        action = _text(record.get("action"), 32)
        result = _text(record.get("result"), 32)
        if not action or not result:
            return None
        fields = {"action": action, "result": result}
        op = record.get("operation_id", "")
        if isinstance(op, str) and OP_ID.fullmatch(op):
            fields["operation_id"] = op
        return "operation", None, fields
    kind = record.get("ev")
    if kind == "verdict":
        fields = {action: _number(record.get("d_" + action)) for action in ACTIONS}
        if not any(value is not None for value in fields.values()):
            return None
        directions = record.get("directions")
        if isinstance(directions, dict):
            for side in ("outside", "inside"):
                counts = directions.get(side)
                if not isinstance(counts, dict) or not _number(counts.get("ifindex")):
                    continue
                if all(isinstance(counts.get(key), str) and re.fullmatch(r"[0-9]{1,20}", counts[key]) for key in ACTIONS):
                    fields[side] = {key: int(counts[key]) for key in ACTIONS}
                    fields[side]["ifindex"] = counts["ifindex"]
        return kind, None, fields
    if kind == "start":
        fields = {key: _text(record.get(key), 15) for key in ("out", "in")}
        fields["standby"] = record.get("standby") is True
        return kind, None, fields
    if kind not in ("window", "mode", "block", "v5_src"):
        return None
    cid = _number(record.get("cls"), len(CLASSES) - 1)
    vector = CLASSES[cid] if cid is not None else None
    mode = _number(record.get("mode"), 2)
    if kind == "window" and (not mode or record.get("valid") == 0):
        return None
    fields = {key: _number(record.get(key)) for key in ("epoch", "enforce", "off_pkts", "would_drop", "block_reason")}
    fields["mode"] = mode
    if kind in ("block", "v5_src"):
        fields["source"] = _text(record.get("src_ip") or record.get("ip") or record.get("mac"), 64)
        fields["decision"] = _text(record.get("src_action"), 20)
    return kind, vector, fields


def _previous_relative_session(stream, offset, legacy):
    # Resume a legacy checkpoint that predates source_progress. The byte
    # position identifies the source without comparing clocks between sessions.
    start = max(0, offset - MAX_RECORD - 2)
    stream.seek(start)
    lines = stream.read(offset - start).splitlines()
    if start:
        lines = lines[1:]
    for line in reversed(lines):
        try:
            record = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if isinstance(record, dict) and _clock(record) is not None and _number(record.get("wall_ms")) is None:
            instance = _text(record.get("instance_id"), 32)
            return instance if OP_ID.fullmatch(instance) else legacy
    return None


class OperationsStore:
    def __init__(self, path, retention_days=7):
        self.path = Path(path)
        self.boot = _boot_id()
        self.retention_ms = retention_days * 86400 * 1000
        self._ingest_lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._progress = {"indexing": False, "sources_read": 0, "source_errors": 0, "skipped_records": 0}
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise PermissionError("The operations database must be owned by the WebUI user with mode 0600.")
        finally:
            os.close(fd)
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            from .latency_archive import SCHEMA as LATENCY_SCHEMA

            db.executescript(_SCHEMA + LATENCY_SCHEMA)
            db.execute("BEGIN IMMEDIATE")
            columns = {row["name"] for row in db.execute("PRAGMA table_info(sources)")}
            if columns - set(_SOURCE_COLUMNS.split(", ")):
                # Older packages insert seven positional values into sources.
                # Keep the new checkpoint metadata in its own table.
                discarding = "s.discarding" if "discarding" in columns else "0"
                skipped = "s.skipped_records" if "skipped_records" in columns else "0"
                db.execute(
                    "INSERT OR REPLACE INTO source_progress "
                    f"SELECT s.kind,s.dev,s.inode,s.prefix,s.offset,{discarding},{skipped},p.relative_session "
                    "FROM sources AS s LEFT JOIN source_progress AS p USING (kind,dev,inode,prefix,offset)"
                )
                db.execute(f"CREATE TABLE stable_sources {_SOURCE_SCHEMA}")
                db.execute(f"INSERT INTO stable_sources SELECT {_SOURCE_COLUMNS} FROM sources")
                db.execute("DROP TABLE sources")
                db.execute("ALTER TABLE stable_sources RENAME TO sources")
            op_columns = {row["name"] for row in db.execute("PRAGMA table_info(operations)")}
            if "summary" not in op_columns:
                db.execute("ALTER TABLE operations ADD COLUMN summary TEXT NOT NULL DEFAULT ''")
            if "cli" not in op_columns:
                db.execute("ALTER TABLE operations ADD COLUMN cli TEXT NOT NULL DEFAULT ''")
            # Earlier daemons could report a rejected command after the kernel confirmed it.
            db.execute("UPDATE operations SET state='accepted' WHERE action='confirm' AND state='rejected' "
                       "AND stage IN ('confirm:persist-failed','confirm:saved')")

            schema_version = db.execute("PRAGMA user_version").fetchone()[0]
            if schema_version == 0:
                # Read audit frames again when a pre-clock package already indexed a pending rollback.
                if db.execute("SELECT 1 FROM operations WHERE stage='rollback:restoring' LIMIT 1").fetchone():
                    db.execute("DELETE FROM sources WHERE kind='audit'")
                    db.execute("DELETE FROM source_progress WHERE kind='audit'")
            if schema_version < 2:
                # Recount skips from old telemetry checkpoints. Replaying the
                # same inode and offsets preserves the indexed event IDs.
                db.execute("DELETE FROM sources WHERE kind='event' AND EXISTS ("
                           "SELECT 1 FROM source_progress AS p WHERE p.kind=sources.kind "
                           "AND p.dev=sources.dev AND p.inode=sources.inode AND p.skipped_records > 0)")
                db.execute("PRAGMA user_version=2")

            # Backfill pending rollback provenance from audit evidence already indexed
            # by the previous package. The operations table remains downgrade-compatible.
            db.execute("INSERT OR IGNORE INTO rollback_origins "
                       "SELECT o.id,e.session FROM operations o JOIN events e "
                       "ON e.kind='operation' AND json_extract(e.payload,'$.operation_id')=o.id "
                       "WHERE o.stage='rollback:restoring' AND length(e.session)=32")
            if not db.execute("SELECT 1 FROM latest_daemon_start").fetchone():
                db.execute("INSERT OR IGNORE INTO latest_daemon_start "
                           "SELECT 1,session,wall_ms FROM events WHERE kind='operation' AND wall_ms IS NOT NULL "
                           "AND json_extract(payload,'$.action')='start' AND length(session)=32 "
                           "AND json_extract(payload,'$.result') IN ('accepted','standby') ORDER BY wall_ms DESC LIMIT 1")
            self._mark_interrupted_rollbacks(db)

    @contextmanager
    def connect(self, *, read_only=False):
        path = self.path.absolute().as_uri() + "?mode=ro" if read_only else self.path
        db = sqlite3.connect(path, uri=read_only, timeout=SQLITE_BUSY_TIMEOUT_MS / 1000.0)
        db.row_factory = sqlite3.Row
        try:
            if not read_only:
                db.execute("PRAGMA journal_mode=WAL")
                # Reuse freed pages and cap the main database at 256 MiB.
                page_size = db.execute("PRAGMA page_size").fetchone()[0]
                db.execute(f"PRAGMA max_page_count={(256 * 1024**2) // page_size}")
                db.execute("PRAGMA journal_size_limit=4194304")
            with db:
                yield db
        finally:
            db.close()

    def _prune_operations(self, db):
        db.execute("DELETE FROM operations WHERE updated_ms < ?", (now_ms() - 30 * 86400 * 1000,))
        db.execute(
            "DELETE FROM operations WHERE rowid IN "
            "(SELECT rowid FROM operations ORDER BY updated_ms DESC, rowid DESC LIMIT -1 OFFSET ?)",
            (MAX_OPERATIONS,),
        )
        db.execute("DELETE FROM rollback_origins WHERE id NOT IN (SELECT id FROM operations)")
        db.execute("DELETE FROM rollback_origin_clock WHERE id NOT IN (SELECT id FROM operations)")

    def reserve(self, op, actor, action, instance, body):
        fingerprint = _digest(json.dumps([action, instance, body], sort_keys=True, separators=(",", ":")).encode())
        summary, cli = _summarize_operation(action, body)
        stamp = now_ms()
        mono_ns = time.monotonic_ns()
        with self._write_lock, self.connect() as db:
            row = db.execute("SELECT * FROM operations WHERE id=?", (op,)).fetchone()
            if row is not None:
                if (row["actor"], row["fingerprint"]) != (actor, fingerprint):
                    return "conflict", None
                return "existing", self._operation(row)
            changed = db.execute(
                "INSERT OR IGNORE INTO operations "
                "(id, actor, action, fingerprint, state, stage, created_ms, updated_ms, summary, cli) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (op, actor, action, fingerprint, "pending", None, stamp, stamp, summary, cli),
            ).rowcount
            row = db.execute("SELECT * FROM operations WHERE id=?", (op,)).fetchone()
            if (row["actor"], row["fingerprint"]) != (actor, fingerprint):
                return "conflict", None
            if changed and action in ("rollback", "acl/rollback") and OP_ID.fullmatch(instance):
                db.execute("INSERT INTO rollback_origins VALUES (?,?)", (op, instance))
                if self.boot:
                    db.execute("INSERT INTO rollback_origin_clock VALUES (?,?,?)", (op, self.boot, mono_ns))
            if changed:
                self._prune_operations(db)
            return ("new" if changed else "existing"), self._operation(row)

    @staticmethod
    def _operation(row, show_actor=False):
        fields = {key: row[key] for key in ("id", "action", "state", "stage", "created_ms", "updated_ms")}
        keys = set(row.keys())
        fields["summary"] = row["summary"] if "summary" in keys and row["summary"] is not None else ""
        fields["cli"] = row["cli"] if "cli" in keys and row["cli"] is not None else ""
        if fields["state"] == "pending" and now_ms() - fields["updated_ms"] > PENDING_MS:
            fields["state"] = "unknown"
        for key in ("summary", "cli"):
            hint = re.sub(r"(?i)(\bpersist(?:[_-]id)?(?:=|\s+))([A-Za-z0-9._-]{1,32})(?=\s|$)",
                          r"\1[REDACTED]", fields[key])
            if not show_actor and _SENSITIVE_CMD_RE.search(hint):
                hint = "[REDACTED]"
            fields[key] = hint
        if show_actor:
            fields["actor"] = row["actor"]
        return fields

    def operation(self, op, show_actor=False):
        with self.connect() as db:
            row = db.execute("SELECT * FROM operations WHERE id=?", (op,)).fetchone()
            return self._operation(row, show_actor=show_actor) if row else None

    def recent_operations(self, show_actor=False):
        with self.connect() as db:
            rows = db.execute("SELECT * FROM operations ORDER BY created_ms DESC LIMIT 20").fetchall()
            return [self._operation(row, show_actor=show_actor) for row in rows]

    def finish(self, op, state, stage=None):
        with self._write_lock, self.connect() as db:
            db.execute("UPDATE operations SET state=?, updated_ms=? WHERE id=? AND state IN ('pending','unknown')",
                       (state, now_ms(), op))
            if stage:
                db.execute("UPDATE operations SET stage=? WHERE id=? AND stage IS NULL", (stage, op))
                self._mark_interrupted_rollbacks(db)

    def phase(self, op, phase):
        with self._write_lock, self.connect() as db:
            db.execute("UPDATE operations SET stage=?, updated_ms=? WHERE id=?", (phase, now_ms(), op))

    def finish_lifecycle(self, op, phase):
        state = "rejected" if phase == "failed" else "accepted"
        with self._write_lock, self.connect() as db:
            db.execute("UPDATE operations SET state=?, stage=?, updated_ms=? WHERE id=? "
                       "AND action IN ('daemon/start','daemon/stop','daemon/restart') AND state!='rejected'",
                       (state, f"engine:{phase}", now_ms(), op))

    def _mark_interrupted_rollbacks(self, db):
        db.execute("UPDATE operations SET stage='rollback:unverified' WHERE stage='rollback:restoring' "
                   "AND EXISTS (SELECT 1 FROM rollback_origins AS r "
                   "LEFT JOIN rollback_origin_clock AS rc ON rc.id=r.id "
                   "LEFT JOIN local_daemon_start_clock AS dc ON dc.boot=? "
                   "LEFT JOIN latest_daemon_start AS d ON d.id=1 WHERE r.id=operations.id AND "
                   "CASE WHEN rc.boot IS NOT NULL AND dc.boot IS NOT NULL "
                   "THEN r.instance != dc.instance AND (rc.boot != dc.boot OR dc.mono_ns > rc.mono_ns) "
                   "ELSE r.instance != d.instance AND d.wall_ms > operations.created_ms END)", (self.boot,))

    def reconcile(self, db, fields, timestamp, instance="", wall=None, boot="", mono_ns=None):
        op = fields.get("operation_id")
        if fields["action"] == "start" and fields["result"] in ("accepted", "standby") and instance:
            if wall is not None:
                db.execute("INSERT INTO latest_daemon_start VALUES (1,?,?) ON CONFLICT(id) DO UPDATE "
                           "SET instance=excluded.instance,wall_ms=excluded.wall_ms "
                           "WHERE excluded.wall_ms > latest_daemon_start.wall_ms", (instance, wall))
            if boot and boot == self.boot and mono_ns is not None:
                db.execute("INSERT INTO local_daemon_start_clock VALUES (1,?,?,?) ON CONFLICT(id) DO UPDATE "
                           "SET instance=excluded.instance,boot=excluded.boot,mono_ns=excluded.mono_ns "
                           "WHERE excluded.boot != local_daemon_start_clock.boot "
                           "OR excluded.mono_ns > local_daemon_start_clock.mono_ns", (instance, boot, mono_ns))
        if not op:
            return
        if fields["action"] == "rollback" and instance:
            db.execute("INSERT OR IGNORE INTO rollback_origins SELECT id,? FROM operations WHERE id=? AND action IN ('rollback','acl/rollback')",
                       (instance, op))
            if boot and mono_ns is not None:
                db.execute("INSERT OR IGNORE INTO rollback_origin_clock "
                           "SELECT id,?,? FROM rollback_origins WHERE id=? AND instance=?", (boot, mono_ns, op, instance))
        if fields["action"] == "operation" and fields["result"] in ("accepted", "rejected"):
            db.execute("UPDATE operations SET state=?, updated_ms=? WHERE id=? AND state IN ('pending','unknown')",
                       (fields["result"], timestamp, op))
        elif fields["action"] in ("commit", "confirm", "rollback", "auto-rollback"):
            action, result = fields["action"], fields["result"]
            if ((action == "confirm" and result in ("persist-failed", "saved")) or
                    (action == "rollback" and result in ("restoring", "restored"))):
                db.execute("UPDATE operations SET state='accepted', updated_ms=max(updated_ms, ?) "
                           "WHERE id=? AND action IN (?, ?)", (timestamp, op, action, f"acl/{action}"))
            db.execute("UPDATE operations SET stage=?, updated_ms=max(updated_ms, ?) WHERE id=? "
                       "AND (stage IS NULL OR stage NOT IN ('commit:saved','commit:rolled-back','confirm:saved','rollback:restored'))",
                       (f"{fields['action']}:{fields['result']}", timestamp, op))

    def _ingest_one(self, path, audit):
        kind = "audit" if audit else "event"
        stamp = now_ms()
        with _open_regular(path, follow_symlinks=False) as (stream, info):
            if not _is_safe_autodiscovery_file(path, info) or info.st_nlink != 1:
                raise OSError("Unsafe telemetry source")
            header = stream.readline(MAX_RECORD + 1)
            if not header or (len(header) <= MAX_RECORD and not header.endswith(b"\n")):
                return False, 0, None
            prefix = _digest(header)
            with self._write_lock, self.connect() as db:
                key = kind, info.st_dev, info.st_ino
                cursor = db.execute(
                    "SELECT prefix,offset,legacy,last_clock,discarding,skipped_records,relative_session "
                    "FROM sources LEFT JOIN source_progress USING (kind,dev,inode,prefix,offset) "
                    "WHERE kind=? AND dev=? AND inode=?", key
                ).fetchone()
                relative_session = None
                if cursor and cursor["prefix"] == prefix and cursor["offset"] <= info.st_size:
                    offset, legacy, last_clock = cursor["offset"], cursor["legacy"], cursor["last_clock"]
                    discarding, skipped = cursor["discarding"] or 0, cursor["skipped_records"] or 0
                    relative_session = cursor["relative_session"]
                    if relative_session is None and db.execute(
                        "SELECT 1 FROM events WHERE wall_ms IS NULL LIMIT 1"
                    ).fetchone():
                        relative_session = _previous_relative_session(stream, offset, legacy)
                else:
                    offset = last_clock = discarding = skipped = 0
                    legacy = _digest(f"{kind}:{info.st_dev}:{info.st_ino}:{prefix}".encode())
                stream.seek(offset)
                end = offset
                while stream.tell() - offset < BATCH_BYTES:
                    start = stream.tell()
                    raw = stream.readline(MAX_RECORD + 1)
                    if not raw:
                        break
                    complete = raw.endswith(b"\n")
                    if discarding or len(raw) > MAX_RECORD:
                        skipped += not discarding
                        discarding = not complete
                        end = stream.tell()
                        continue
                    if not complete:
                        break
                    end = stream.tell()
                    if not raw.strip():
                        continue
                    try:
                        record = json.loads(raw)
                    except (ValueError, RecursionError):
                        skipped += 1
                        continue
                    if not isinstance(record, dict):
                        skipped += 1
                        continue
                    clock = _clock(record)
                    if clock is None:
                        skipped += 1
                        continue
                    event = _event(record, audit)
                    wall = _number(record.get("wall_ms"), stamp + 86400 * 1000)
                    instance = _text(record.get("instance_id"), 32)
                    instance = instance if OP_ID.fullmatch(instance) else ""
                    boot = _text(record.get("boot_id"), 36)
                    boot = boot if BOOT_ID.fullmatch(boot) else ""
                    if clock < last_clock or record.get("ev") == "start":
                        legacy = _digest(f"{boot}:{info.st_ino}:{prefix}:{start}".encode())
                    last_clock = clock
                    if not event or event[2] is None:
                        continue
                    category, vector, fields = event
                    if audit:
                        mono_ns = _monotonic_ns(record) if boot else None
                        if ((boot == self.boot and mono_ns is not None) or
                                wall is None or wall >= stamp - self.retention_ms):
                            self.reconcile(db, fields, wall if wall is not None else stamp, instance, wall, boot, mono_ns)
                    if wall is not None and wall < stamp - self.retention_ms:
                        continue
                    identity = _digest(f"{kind}:{info.st_dev}:{info.st_ino}:{prefix}:{start}".encode() + raw)
                    payload = json.dumps(fields, separators=(",", ":"))
                    if len(payload) > MAX_COMPACT_RECORD:
                        skipped += 1
                        continue
                    db.execute("INSERT OR IGNORE INTO events VALUES (?,?,?,?,?,?,?,?,?)",
                               (identity, category, stamp, wall, clock, instance or legacy,
                                _text(record.get("attachment"), 24), vector, payload))
                    if wall is None:
                        relative_session = instance or legacy
                db.execute(f"INSERT OR REPLACE INTO sources ({_SOURCE_COLUMNS}) VALUES (?,?,?,?,?,?,?)",
                           (*key, prefix, end, legacy, last_clock))
                db.execute("INSERT OR REPLACE INTO source_progress VALUES (?,?,?,?,?,?,?,?)",
                           (*key, prefix, end, discarding, skipped, relative_session))
                return end < info.st_size and end - offset >= BATCH_BYTES, skipped, relative_session

    def ingest(self, telemetry_path, audit_path="", benchmark_dir=None):
        if not self._ingest_lock.acquire(blocking=False):
            return
        try:
            telemetry = Path(telemetry_path) if telemetry_path else _find_telemetry_log()
            pending = False
            preferred = None
            completed = errors = skipped = 0
            sources = [(telemetry, False), (Path(audit_path) if audit_path else None, True)]
            if benchmark_dir:
                sources.extend((path, False) for path in sorted(Path(benchmark_dir).glob("*.jsonl")))
            for active, audit in sources:
                if active is None:
                    continue
                # Index the active stream first so new evidence is visible during backfill.
                for path in [active, *(active.with_name(f"{active.name}.lapis-{i}") for i in range(1, 5))]:
                    try:
                        more, skipped_in_source, relative_session = self._ingest_one(path, audit)
                        preferred = preferred or relative_session
                        pending |= more
                        skipped += skipped_in_source
                        completed += 1
                    except FileNotFoundError:
                        continue
                    except (OSError, sqlite3.Error):
                        errors += 1
            cutoff = now_ms() - self.retention_ms
            with self._write_lock, self.connect() as db:
                db.execute("DELETE FROM events WHERE coalesce(wall_ms, recorded_ms) < ?", (cutoff,))
                db.execute("DELETE FROM events WHERE rowid IN "
                           "(SELECT rowid FROM events ORDER BY coalesce(wall_ms, recorded_ms) DESC, rowid DESC LIMIT -1 OFFSET ?)",
                           (MAX_EVENTS,))
                self._mark_interrupted_rollbacks(db)
                self._prune_operations(db)
                db.execute("INSERT INTO history_selection VALUES (1,?) ON CONFLICT(id) DO UPDATE SET "
                           "relative_session=excluded.relative_session "
                           "WHERE history_selection.relative_session IS NOT excluded.relative_session", (preferred,))
            self._progress = {"indexing": pending, "sources_read": completed, "source_errors": errors,
                              "skipped_records": skipped}
        finally:
            self._ingest_lock.release()

    def audit_page(self, *, limit, before=None, action=None, result=None, operation_id=None,
                   since_ms=None, until_ms=None):
        """Read the safe subset of daemon audit records already indexed by ingest."""
        # Audit sources use kind='audit'; their events use kind='operation' for
        # compatibility with History and the rollback reconciliation journal.
        clauses = ["kind = 'operation'"]
        params = []
        for field, value in (("action", action), ("result", result), ("operation_id", operation_id)):
            if value is not None:
                clauses.append(f"json_extract(payload, '$.{field}') = ?")
                params.append(value)
        for operator, bound in ((">=", since_ms), ("<=", until_ms)):
            if bound is not None:
                clauses.append(f"wall_ms {operator} ?")
                params.append(bound)
        if before is not None:
            clauses.append("(coalesce(wall_ms, recorded_ms), id) < (?, ?)")
            params.extend(before)
        where = " AND ".join(clauses)
        with self.connect(read_only=True) as db:
            rows = db.execute(
                "SELECT id, wall_ms, recorded_ms, clock_ms, session, payload "
                f"FROM events WHERE {where} ORDER BY coalesce(wall_ms, recorded_ms) DESC, id DESC LIMIT ?",
                (*params, limit + 1),
            ).fetchall()
        items = []
        for row in rows[:limit]:
            payload = json.loads(row["payload"])
            items.append({
                "id": row["id"], "wall_ms": row["wall_ms"], "recorded_ms": row["recorded_ms"],
                "clock_ms": row["clock_ms"], "session": row["session"],
                "action": payload["action"], "result": payload["result"],
                "operation_id": payload.get("operation_id"),
            })
        cursor = None
        if len(rows) > limit:
            last = items[-1]
            timestamp = last["wall_ms"] if last["wall_ms"] is not None else last["recorded_ms"]
            cursor = f"{timestamp}.{last['id']}"
        return items, cursor

    def replay(self, span, end=None, vector=None, selected=None, kind=None, side=None, session=None,
               *, include_operations=True):
        with self.connect() as db:
            db.execute("BEGIN")  # Keep coverage, samples, and evidence on one index snapshot.
            first, latest = db.execute("SELECT min(wall_ms), max(wall_ms) FROM events").fetchone()
            target = db.execute("SELECT wall_ms, clock_ms, session FROM events WHERE id=?",
                                (selected,)).fetchone() if selected else None
            if target:
                session = target["session"] if target["wall_ms"] is None else "utc"

            archived = db.execute(
                "SELECT session, min(clock_ms) AS start_ms, max(clock_ms) AS end_ms FROM events "
                "WHERE wall_ms IS NULL GROUP BY session "
                "ORDER BY (session = (SELECT relative_session FROM history_selection WHERE id=1)) DESC, "
                "max(kind = 'verdict') DESC, max(rowid) DESC LIMIT 65"
            ).fetchall()
            sessions = [dict(row) for row in archived[:64]]
            if not session:
                session = sessions[0]["session"] if latest is None and sessions else "utc"
            legacy = session != "utc"
            scope = {"active_session": session, "utc_available": latest is not None,
                     "legacy_sessions": sessions, "legacy_sessions_limited": len(archived) > len(sessions)}
            if legacy:
                column, base, params = "clock_ms", "wall_ms IS NULL AND session=?", [session]
                first, latest = db.execute("SELECT min(clock_ms), max(clock_ms) FROM events WHERE " + base,
                                           params).fetchone()
                if latest is not None and all(item["session"] != session for item in sessions):
                    sessions.append({"session": session, "start_ms": first, "end_ms": latest})
            else:
                column, base, params = "wall_ms", "wall_ms IS NOT NULL", []
            if latest is None:
                return {"available": False, **scope, **self._progress}
            if target and end is None:
                end = target[column] + RANGES[span] * 500
            end = latest if end is None else min(end, latest)
            start = end - RANGES[span] * 1000
            params += [start, end]
            where = f"{base} AND {column} BETWEEN ? AND ?"
            verdicts = db.execute(f"SELECT * FROM events WHERE {where} AND kind='verdict' "
                                  f"ORDER BY {column} DESC, id DESC LIMIT 2401", params).fetchall()
            events_where = f"{where} AND kind != 'verdict'"
            events_params = [*params]
            if not include_operations:
                events_where += " AND kind != 'operation'"
            if kind:
                events_where += " AND kind=?"
                events_params.append(kind)
            if vector:
                events_where += " AND (vector=? OR vector IS NULL)"
                events_params.append(vector)
            rows = db.execute(f"SELECT * FROM events WHERE {events_where} ORDER BY {column} DESC, id DESC LIMIT 101",
                              events_params).fetchall()
            if selected and all(row["id"] != selected for row in rows):
                target = db.execute(f"SELECT * FROM events WHERE {events_where} AND id=?",
                                    [*events_params, selected]).fetchone()
                if target:
                    rows = [target, *rows[:100]]
            total = db.execute(f"SELECT count(*) FROM events WHERE {events_where}", events_params).fetchone()[0]
            events = []
            for row in rows[:100]:
                payload = json.loads(row["payload"])
                for u64_k in ("off_pkts", "would_drop"):
                    if u64_k in payload and type(payload[u64_k]) is int:
                        payload[u64_k] = str(payload[u64_k])
                events.append({"id": row["id"], "kind": row["kind"], "time_ms": row[column], "vector": row["vector"],
                               **payload})
            operation_ids = {event["operation_id"] for event in events if "operation_id" in event}
            if operation_ids:
                placeholders = ",".join("?" for _ in operation_ids)
                journaled = {row["id"] for row in db.execute(
                    f"SELECT id FROM operations WHERE id IN ({placeholders})", tuple(operation_ids))}
                for event in events:
                    if "operation_id" in event:
                        event["operation_in_journal"] = event["operation_id"] in journaled
        series = _series(list(reversed(verdicts[:2400])), column, side)
        return {"available": True, "relative": legacy, "start_ms": start, "end_ms": end,
                "coverage_start_ms": first, "coverage_end_ms": latest, "limited": len(verdicts) > 2400,
                "selected": selected, "series": series, "events": events, "event_count": total,
                **scope, **self._progress}

    def verdict_series_range(self, start_ms, end_ms):
        """Return verdict packet rates within a wall-clock window [start_ms, end_ms]."""
        with self.connect(read_only=True) as db:
            verdicts = db.execute(
                "SELECT * FROM events WHERE wall_ms IS NOT NULL AND kind='verdict' "
                "AND wall_ms BETWEEN ? AND ? ORDER BY wall_ms ASC, id ASC LIMIT 2400",
                (start_ms, end_ms),
            ).fetchall()
        return _series(verdicts, "wall_ms")


def _series(rows, column, side=None):
    points = []
    previous = None
    previous_counts = {}
    for row in rows:
        counts = json.loads(row["payload"])
        delta = (row["clock_ms"] - previous["clock_ms"]) / 1000 if previous else 0
        comparable = bool(previous and row["session"] == previous["session"] and
                          row["attachment"] == previous["attachment"] and 0 < delta <= 120 and
                          row[column] > previous[column] and
                          abs((row[column] - previous[column]) / 1000 - delta) <= 2)
        field = counts.get(side) if side else None
        if side and comparable:
            earlier = previous_counts.get(side)
            comparable = bool(field and earlier and field["ifindex"] == earlier["ifindex"]
                              and all(field[key] >= earlier[key] for key in ACTIONS))
            if comparable:
                counts = {key: field[key] - earlier[key] for key in ACTIONS}
        if comparable:
            points.append((row[column], row["session"], row["attachment"], delta, counts))
        elif points and points[-1][3]:
            points.append((row[column], row["session"], row["attachment"], 0, {}))
        previous = row
        previous_counts = {side: field} if side else {}
    chunk_size = max(1, math.ceil(len(points) / 200))
    result, bucket = [], []

    def flush():
        if not bucket:
            return
        duration = sum(point[3] for point in bucket)
        rates = {action: sum(point[4][action] for point in bucket) / duration
                 if duration and all(point[4].get(action) is not None for point in bucket) else None
                 for action in ACTIONS}
        result.append({"time_ms": bucket[-1][0], **rates})
        bucket.clear()

    for point in points:
        if bucket and (not point[3] or point[1:3] != bucket[0][1:3] or len(bucket) >= chunk_size):
            flush()
        if point[3]:
            bucket.append(point)
        else:
            result.append({"time_ms": point[0], **dict.fromkeys(ACTIONS)})
    flush()
    return result

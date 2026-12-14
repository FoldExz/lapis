import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'src' / 'webui' / 'backend'))
from lapis_ui.operations import BATCH_BYTES, MAX_RECORD, OperationsStore, now_ms

OP = "1" * 32
INSTANCE = "2" * 32


class OperationsStoreTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root / "operations.sqlite3"
        self.store = OperationsStore(self.path)
        self.events = self.root / "event.jsonl"
        self.audit = self.root / "audit.jsonl"

    def append(self, path, *rows):
        with path.open("a") as file:
            for row in rows:
                file.write(json.dumps(row) + "\n")

    def test_latency_archive_deduplicates_and_preserves_missing_intervals(self):
        from lapis_ui.latency_archive import capture, replay
        stamp = now_ms() // 1000 - 120

        class Client:
            def send(self, command):
                if command.endswith("active"):
                    return "ERR unavailable"
                return ("OK source=passive\n"
                        f"t={stamp} b=3,0,0,0,0,0,0,0,0,0\n"
                        f"t={stamp + 90} b=0,0,0,0,0,0,0,0,0,2\n"
                        "t=bad b=5,0\n")

        metrics = self.root / "latency.prom"
        capture(self.store, Client(), metrics)
        capture(self.store, Client(), metrics)
        regenerated = OperationsStore(self.path)
        with regenerated.connect(read_only=True) as db:
            rows = replay(db, "passive", 180, stamp + 90)["series"]
            self.assertEqual(replay(db, "active", 180)["series"], [])
            cells = replay(db, "passive", 180, stamp + 90, heatmap=True)["slices"]
            self.assertEqual(len(cells), 7)
            self.assertEqual([cell["observed"] for cell in cells], [False, False, False, True, False, False, True])
            self.assertEqual(cells[3]["buckets"][0], 3)
            self.assertEqual(cells[-1]["buckets"][-1], 2)
            self.assertLessEqual(len(replay(db, "passive", 604800, heatmap=True)["slices"]), 90)
            self.assertEqual(json.loads(db.execute(
                "SELECT buckets FROM latency_totals WHERE source='passive'"
            ).fetchone()[0]), [3, 0, 0, 0, 0, 0, 0, 0, 0, 2])
        self.assertEqual([row["samples"] for row in rows], [3, 0, 0, 2])
        self.assertIsNotNone(rows[0]["p95_ms"])
        self.assertIsNone(rows[-1]["p95_ms"])

    def test_benchmark_ingest_and_blank_separators(self):
        benchmark_dir = self.root / "benchmark"
        benchmark_dir.mkdir()
        source = benchmark_dir / "run.jsonl"
        stamp = now_ms()
        source.write_text("\n", encoding="utf-8")
        self.append(source, {"t": 3, "wall_ms": stamp, "ev": "start", "instance_id": INSTANCE})
        self.store.ingest(self.events, benchmark_dir=benchmark_dir)
        self.assertEqual(self.store.replay("15m")["skipped_records"], 0)
        with source.open("a") as stream:
            stream.write("broken-json\n")
        self.store.ingest(self.events, benchmark_dir=benchmark_dir)
        history = self.store.replay("15m")
        self.assertEqual(history["skipped_records"], 1)
        self.assertEqual(history["sources_read"], 1)

    def test_dedup_and_conflict_across_concurrent_requests_and_reopen(self):
        def reserve(_):
            return self.store.reserve(OP, "operator", "stage", INSTANCE, {"generation": "9"})[0]
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(reserve, range(8)))
        self.assertEqual(results.count("new"), 1)
        self.assertEqual(results.count("existing"), 7)
        restarted = OperationsStore(self.path)
        self.assertEqual(restarted.reserve(OP, "operator", "stage", INSTANCE, {"generation": "10"})[0], "conflict")
        self.assertEqual(restarted.reserve(OP, "different", "stage", INSTANCE, {"generation": "9"})[0], "conflict")
        self.assertEqual(restarted.operation(OP)["state"], "pending")

    def test_missing_response_reconciles_from_audit_without_retry(self):
        self.store.reserve(OP, "operator", "attach", INSTANCE, {})
        self.store.finish(OP, "unknown")
        self.append(self.audit, {"t": 3, "wall_ms": now_ms(), "instance_id": INSTANCE,
                                 "operation_id": OP, "action": "operation", "result": "accepted",
                                 "token": "secret-must-not-be-indexed"})
        self.store.ingest(str(self.events), str(self.audit))
        self.assertEqual(self.store.operation(OP)["state"], "accepted")
        replay = self.store.replay("15m")
        self.assertEqual(replay["events"][0]["operation_id"], OP)
        self.assertTrue(replay["events"][0]["operation_in_journal"])
        self.assertNotIn("secret-must-not-be-indexed", json.dumps(replay))

    def test_rotation_and_partial_record_are_indexed_once(self):
        wall = now_ms() - 5000
        for index in range(3):
            self.append(self.events, {"t": 4 + index, "wall_ms": wall + index * 1000,
                                      "instance_id": INSTANCE, "attachment": "1", "ev": "verdict",
                                      "d_pass": 120, "d_drop": 8, "d_tx": 0})
        with self.events.open("a") as file:
            file.write('{"ev": "window", "mode": 2, "cls": 3, "valid": 1, "t": 7, "wall_ms": ')
        self.store.ingest(str(self.events))
        self.assertEqual(len(self.store.replay("15m")["series"]), 2)
        self.assertEqual(self.store.replay("15m")["event_count"], 0)
        with self.events.open("a") as file:
            file.write(str(wall + 3000) + "}\n")
        self.events.rename(self.events.with_name(self.events.name + ".lapis-1"))
        self.append(self.events, {"t": 9, "wall_ms": wall + 4000, "ev": "mode", "cls": 2, "mode": 1})
        self.store.ingest(str(self.events))
        self.store.ingest(str(self.events))
        replay = self.store.replay("15m")
        self.assertEqual(replay["event_count"], 2)
        self.assertEqual(replay["series"][0]["pass"], 120.0)
        self.assertEqual({row["vector"] for row in replay["events"]}, {"tcp", "udp"})

    def test_replay_separates_directions_and_does_not_cross_attachment(self):
        wall = now_ms() - 5000
        for i, attachment in enumerate(("1", "1", "2", "2"), start=1):
            self.append(self.events, {"t": i, "wall_ms": wall + i * 1000, "instance_id": INSTANCE,
                                      "attachment": attachment, "ev": "verdict", "d_pass": 35,
                                      "directions": {"outside": {"ifindex": 2, "pass": str(i * 9),
                                          "drop": "0", "aborted": "0", "tx": "0", "redirect": "0"}}})
        self.store.ingest(str(self.events))
        values = self.store.replay("15m", side="outside")["series"]
        self.assertEqual([row["pass"] for row in values], [9.0, None, 9.0])
        self.assertEqual(self.store.replay("15m", side="inside")["series"], [])

    def test_legacy_history_preserves_relative_clock_and_expired_records(self):
        self.append(self.events, {"t": 6, "ev": "start"}, {"t": 7, "ev": "verdict", "d_pass": 1},
                    {"t": 8, "ev": "verdict", "d_pass": 2})
        self.store.ingest(str(self.events))
        result = self.store.replay("15m")
        self.assertTrue(result["relative"])
        self.assertEqual(result["end_ms"], 8000)
        with patch("lapis_ui.operations.now_ms", return_value=now_ms() + 8 * 86400 * 1000):
            self.store.ingest(str(self.events))
        self.assertFalse(self.store.replay("15m")["available"])

    def test_legacy_links_and_paging_keep_their_session_after_utc_ingest(self):
        self.append(self.events, {"t": 1, "ev": "start"}, {"t": 1100, "ev": "mode", "cls": 3, "mode": 2},
                    {"t": 2500, "ev": "verdict", "d_pass": 1})
        self.store.ingest(str(self.events))
        legacy = self.store.replay("15m")
        session = legacy["active_session"]
        marker = self.store.replay("15m", end=1101000, session=session)["events"][0]
        self.append(self.events, {"t": 2502, "wall_ms": now_ms(), "ev": "mode", "cls": 2, "mode": 1})
        self.store.ingest(str(self.events))
        utc = self.store.replay("15m")
        self.assertFalse(utc["relative"])
        self.assertEqual(utc["legacy_sessions"][0]["session"], session)
        linked = self.store.replay("15m", selected=marker["id"])
        self.assertTrue(linked["relative"])
        self.assertEqual(linked["active_session"], session)
        self.assertEqual(linked["events"][0]["id"], marker["id"])
        paged = self.store.replay("15m", end=1101000, session=session)
        self.assertEqual(paged["end_ms"], 1101000)
        self.assertEqual(paged["coverage_end_ms"], 2500000)

    def test_backfill_does_not_evict_latest_utc_evidence(self):
        wall = now_ms()
        archive = self.events.with_name(self.events.name + ".lapis-1")
        for i in range(4):
            self.append(self.events, {"t": i, "wall_ms": wall - i * 1000, "ev": "mode", "mode": 1})
            self.append(archive, {"t": i, "wall_ms": wall - (i + 80) * 1000, "ev": "mode", "mode": 2})
        with patch("lapis_ui.operations.MAX_EVENTS", 4):
            self.store.ingest(str(self.events))
        self.assertEqual([r["mode"] for r in self.store.replay("15m")["events"]], [1] * 4)

    def test_unjournaled_recovery_is_still_visible_as_daemon_evidence(self):
        self.append(self.audit, {"t": 3, "wall_ms": now_ms(), "instance_id": INSTANCE,
                                 "operation_id": OP, "action": "rollback", "result": "accepted"})
        self.store.ingest(str(self.events), str(self.audit))
        evidence = self.store.replay("15m")["events"][0]
        self.assertEqual(evidence["operation_id"], OP)
        self.assertEqual(evidence["result"], "accepted")
        self.assertFalse(evidence["operation_in_journal"])

    def test_large_records_are_skipped_once_and_valid_tail_is_indexed(self):
        for size in (MAX_RECORD, BATCH_BYTES * 2, 15):
            with self.subTest(size=size):
                self.events.unlink(missing_ok=True)
                self.events.write_bytes(b"x" * size + b"\n")
                self.append(self.events, {"t": size, "wall_ms": now_ms(), "ev": "mode", "mode": 1})
                for _ in range(4):
                    self.store.ingest(str(self.events))
                result = self.store.replay("15m")
                self.assertTrue(result["available"])
                self.assertFalse(result["indexing"])
                self.assertEqual(result["skipped_records"], 1)
        self.assertEqual(self.store.replay("15m")["event_count"], 3)

    def test_previous_checkpoint_schema_is_migrated_back_to_seven_columns(self):
        with self.store.connect() as db:
            db.execute("ALTER TABLE sources ADD COLUMN discarding INTEGER NOT NULL DEFAULT 0")
            db.execute("ALTER TABLE sources ADD COLUMN skipped_records INTEGER NOT NULL DEFAULT 0")
            db.execute("INSERT INTO sources VALUES ('event',1,2,'prefix',16384,'session',90,1,3)")
        previous = OperationsStore(self.path)
        with previous.connect() as db:
            columns = {row["name"] for row in db.execute("PRAGMA table_info(sources)")}
            self.assertEqual(len(columns), 7)
            metadata = db.execute("SELECT * FROM source_progress").fetchone()
            self.assertEqual((metadata["discarding"], metadata["skipped_records"], metadata["offset"]), (1, 3, 16384))
            # The positional INSERT is the statement used by the released legacy indexer.
            db.execute("INSERT OR REPLACE INTO sources VALUES ('event',1,2,'prefix',16432,'session',95)")

    def test_relative_history_prefers_the_active_stream_and_then_newest_archive(self):
        names = [self.events, self.events.with_name(self.events.name + ".lapis-1"),
                 self.events.with_name(self.events.name + ".lapis-4")]
        sessions = [f"{index:032x}" for index in range(1, 4)]
        for path, session in zip(names, sessions):
            self.append(path, {"t": 3, "ev": "start", "instance_id": session},
                        {"t": 4, "ev": "verdict", "d_pass": 1, "instance_id": session})
        self.store.ingest(str(self.events))
        self.assertEqual(self.store.replay("15m")["active_session"], sessions[0])
        restarted = OperationsStore(self.path)
        self.assertEqual(restarted.replay("15m")["active_session"], sessions[0])
        with restarted.connect() as db:
            db.execute("DELETE FROM source_progress")
        restarted.ingest(str(self.events))
        self.assertEqual(restarted.replay("15m")["active_session"], sessions[0])
        self.events.unlink()
        restarted.ingest(str(self.events))
        self.assertEqual(restarted.replay("15m")["active_session"], sessions[1])

    def test_manual_rollback_phase_stays_accepted_and_tracks_completion(self):
        self.store.reserve(OP, "operator", "rollback", INSTANCE, {})
        for action, result in (("rollback", "restoring"), ("operation", "rejected"), ("rollback", "restored"),
                               ("rollback", "restoring")):
            with self.store.connect() as db:
                self.store.reconcile(db, {"operation_id": OP, "action": action, "result": result}, now_ms())
        operation = self.store.operation(OP)
        self.assertEqual((operation["state"], operation["stage"]), ("accepted", "rollback:restored"))

    def test_rollback_is_unverified_after_restart_until_a_terminal_audit(self):
        newer = "b" * 32
        self.store.reserve(OP, "operator", "rollback", INSTANCE, {"generation": "9"})
        created = self.store.operation(OP)["created_ms"]
        self.store.finish(OP, "accepted", stage="rollback:restoring")
        self.append(self.audit, {"t": 1, "wall_ms": created - 100, "instance_id": newer,
                                 "action": "start", "result": "standby"})
        self.store.ingest(str(self.events), str(self.audit))
        self.assertEqual(self.store.operation(OP)["stage"], "rollback:restoring")

        self.append(self.audit, {"t": 2, "wall_ms": created + 100, "instance_id": newer,
                                 "action": "start", "result": "accepted"})
        reopened = OperationsStore(self.path)
        reopened.ingest(str(self.events), str(self.audit))
        operation = reopened.operation(OP)
        self.assertEqual((operation["state"], operation["stage"]), ("accepted", "rollback:unverified"))

        # Rotated evidence from the original daemon can still settle the outcome.
        self.append(self.audit, {"t": 3, "wall_ms": created + 90, "instance_id": INSTANCE,
                                 "action": "rollback", "result": "restored", "operation_id": OP})
        reopened.ingest(str(self.events), str(self.audit))
        self.assertEqual(reopened.operation(OP)["stage"], "rollback:restored")

    def test_rollback_restart_uses_same_boot_monotonic_order(self):
        boot = "0be7d611-6010-4bcb-b006-399cf03ea55a"
        with patch("lapis_ui.operations._boot_id", return_value=boot):
            store = OperationsStore(self.path)
            with patch("lapis_ui.operations.time.monotonic_ns", return_value=2_000_000_000):
                store.reserve(OP, "operator", "rollback", INSTANCE, {})
            store.finish(OP, "accepted", stage="rollback:restoring")
            wall = store.operation(OP)["created_ms"]
            self.append(self.audit, {"action": "start", "result": "accepted", "instance_id": INSTANCE,
                                     "boot_id": boot, "mono_ns": "1900000000", "wall_ms": wall - 10})
            store.ingest(str(self.events), str(self.audit))
            self.assertEqual(store.operation(OP)["stage"], "rollback:restoring")

            newer = "b" * 32
            self.append(self.audit, {"action": "start", "result": "standby", "instance_id": newer,
                                     "boot_id": boot, "mono_ns": "3000000000", "wall_ms": wall - 60_000})
            self.append(self.audit.with_name(self.audit.name + ".lapis-1"),
                        {"action": "start", "result": "standby", "instance_id": "c" * 32,
                         "boot_id": boot, "mono_ns": "1800000000", "wall_ms": wall + 60_000})
            reopened = OperationsStore(self.path)
            reopened.ingest(str(self.events), str(self.audit))
            self.assertEqual(reopened.operation(OP)["stage"], "rollback:unverified")
            with reopened.connect() as db:
                self.assertEqual(db.execute("SELECT instance FROM local_daemon_start_clock").fetchone()[0], newer)

    def test_rollback_restart_on_new_boot_does_not_compare_monotonic_values(self):
        old_boot = "0be7d611-6010-4bcb-b006-399cf03ea55a"
        new_boot = "0be7d611-6010-4bcb-b006-399cf03ea55b"
        with patch("lapis_ui.operations._boot_id", return_value=old_boot):
            store = OperationsStore(self.path)
            with patch("lapis_ui.operations.time.monotonic_ns", return_value=2_000_000_000):
                store.reserve(OP, "operator", "rollback", INSTANCE, {})
            store.finish(OP, "accepted", stage="rollback:restoring")
        with patch("lapis_ui.operations._boot_id", return_value=new_boot):
            reopened = OperationsStore(self.path)
        self.append(self.audit, {"action": "start", "result": "standby", "instance_id": "b" * 32,
                                 "boot_id": new_boot, "mono_ns": "1000000000", "wall_ms": now_ms() - 60_000})
        reopened.ingest(str(self.events), str(self.audit))
        self.assertEqual(reopened.operation(OP)["stage"], "rollback:unverified")

    def test_migration_recovers_clocks_already_indexed_by_the_previous_package(self):
        boot = "0be7d611-6010-4bcb-b006-399cf03ea55a"
        with patch("lapis_ui.operations._boot_id", return_value=boot):
            store = OperationsStore(self.path)
            with patch("lapis_ui.operations.time.monotonic_ns", return_value=2_000_000_000):
                store.reserve(OP, "operator", "rollback", INSTANCE, {})
            wall = store.operation(OP)["created_ms"]
            self.append(self.audit,
                        {"action": "rollback", "result": "restoring", "operation_id": OP, "instance_id": INSTANCE,
                         "boot_id": boot, "mono_ns": "2100000000", "wall_ms": wall},
                        {"action": "start", "result": "standby", "instance_id": "b" * 32,
                         "boot_id": boot, "mono_ns": "3000000000", "wall_ms": wall - 60_000})
            store.ingest(str(self.events), str(self.audit))
            with store.connect() as db:
                db.execute("DROP TABLE rollback_origin_clock")
                db.execute("DROP TABLE local_daemon_start_clock")
                db.execute("PRAGMA user_version=0")
                db.execute("UPDATE operations SET stage='rollback:restoring' WHERE id=?", (OP,))
            migrated = OperationsStore(self.path)
            migrated.ingest(str(self.events), str(self.audit))
            self.assertEqual(migrated.operation(OP)["stage"], "rollback:unverified")

    def test_confirmation_phase_repairs_previous_rejected_disposition(self):
        for index, order in enumerate((("rejected", "persist-failed"), ("persist-failed", "rejected"),
                                       ("rejected", "saved"))):
            op = f"{index:032x}"
            self.store.reserve(op, "operator", "confirm", INSTANCE, {})
            with self.store.connect() as db:
                for result in order:
                    self.store.reconcile(db, {"operation_id": op,
                                              "action": "operation" if result == "rejected" else "confirm",
                                              "result": result}, now_ms())
            self.assertEqual(self.store.operation(op)["state"], "accepted")
        self.store.reserve(OP, "operator", "confirm", INSTANCE, {})
        self.store.finish(OP, "rejected")
        self.store.phase(OP, "confirm:saved")
        self.assertEqual(OperationsStore(self.path).operation(OP)["state"], "accepted")

    def test_pruning_uses_recorded_ms_when_wall_ms_is_null(self):
        base_now = now_ms()
        for i in range(6):
            self.append(self.events, {"t": i + 1, "ev": "window", "cls": 0, "mode": 1, "valid": 1,
                                      "wall_ms": base_now - 1000 + i, "epoch": i})
        self.append(self.events, {"t": 99, "ev": "window", "cls": 0, "mode": 1, "valid": 1, "epoch": 999})
        with patch("lapis_ui.operations.MAX_EVENTS", 3):
            self.store.ingest(str(self.events), str(self.audit))
        with self.store.connect() as db:
            epochs = [json.loads(r["payload"])["epoch"] for r in db.execute("SELECT payload FROM events").fetchall()]
        self.assertIn(999, epochs)


if __name__ == "__main__":
    unittest.main()

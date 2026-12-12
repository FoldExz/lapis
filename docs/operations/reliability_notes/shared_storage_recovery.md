# Shared storage recovery and log loss accounting

**Document Type:** Explanation
**ABI Target:** LAPIS v5 (ABI 15)

When you place the LAPIS running configuration, generation staging records, revision history, event log, and audit log on the same filesystem, a single storage exhaustion event affects both telemetry writers and policy persistence. LAPIS isolates data-plane packet processing from disk failures while tracking consumer-side log loss accurately through process shutdown.

## Consumer-side log loss accounting

LAPIS separates log formatting from disk I/O using two asynchronous worker threads in `src/daemon/telemetry/async_log.c`—one for the event log and one for the audit log. Each worker drains a bounded ring buffer (`256` event records and `128` audit records, up to `8192` bytes per record) and invokes `disk_record()` in `src/daemon/telemetry/telemetry.c`.

When a disk write fails—whether during record initialization (`begin_disk_record()`), `fwrite()`, or `flush_disk_record()`—the worker increments its `write_errors` and `dropped_records` counters. Because `flush_disk_record()` can trigger log rotation and close the previous `FILE` stream, `disk_record()` detects flush-time loss by comparing the worker-owned `log_health[id].dropped_records` counter before and after the flush rather than dereferencing a stream pointer that rotation may have replaced.

Whenever `logger.ops.record()` returns a non-zero status, `consume()` sets an atomic `record_error` flag on the worker (`worker->record_error`). This flag persists for the remainder of the logger lifecycle even if disk space returns and the worker subsequently reopens the stream cleanly.

During shutdown, `logger_stop()` drains queued records, joins both worker threads within the `2000` ms shutdown timeout (`stop_async_logs()` in `src/daemon/main.c`), and evaluates loss across both producer and consumer paths:

- If either worker observed a stream close failure (`close_error`) or any consumer-side record write failure (`record_error`), `logger_stop()` returns `-1` with `errno` set to `EIO`.
- If either ring buffer dropped records on the producer side (`queue[0].dropped` or `queue[1].dropped`), `logger_stop()` returns `-1` with `errno` set to `ENOBUFS`.
- If a worker thread fails to join before the timeout expires, `logger_stop()` returns `-1` with `errno` set to `ETIMEDOUT`.

The daemon translates any non-zero `stop_async_logs()` result into exit status `1` (`_Exit(1)`). A subsequent daemon lifecycle starts with fresh worker flags.

## Runtime behavior during shared-volume exhaustion

A log write failure does not stop the daemon immediately or interrupt XDP packet enforcement. While a shared volume is exhausted, LAPIS enforces the following control-plane and data-plane boundaries:

- **Data-plane continuity**: The attached XDP programs continue enforcing the active kernel policy generation without performing disk I/O.
- **Audit gating on policy mutations**: Each log worker samples filesystem health via `fstatvfs(2)` every second (`sample_storage()` in `src/daemon/telemetry/telemetry.c`). When a filesystem reports zero available blocks, zero available inodes, a read-only mount (`ST_RDONLY`), an active stream `ferror()`, or a failed rotation, its storage state becomes `error`. While the audit stream is in `error` state, `logger_audit_ready()` and `logger_audit_confirm_ready()` return `0`, rejecting `CONFIRM` and new policy mutations.
- **Read-only inspection and rollback**: Status queries, traffic counters, operational block commands, and rollback remain available. If an active confirmed-commit trial times out while storage is exhausted, automatic rollback restores the fallback generation in the kernel without rewriting the already-valid running configuration file.
- **Automatic stream recovery**: Periodic maintenance (`maintain_sink()`) retries `reopen_log()` with exponential backoff starting at `1` second and capped at `30` seconds. Once you free space on the shared volume, the workers reopen the log files automatically, clear `rotation_failed`, and restore audit readiness for future `COMMIT` and `CONFIRM` operations.

Recovery restores future logging and policy changes, but it does not reconstruct records lost during the outage. Cumulative `write_errors`, `reopen_errors`, and `dropped_records` counters remain visible in `GET storage json` for the lifetime of the process.

## Byte exhaustion versus inode exhaustion

Byte exhaustion and inode exhaustion produce different failure modes on POSIX filesystems:

| Exhaustion mode | Effect on open log streams | Effect on new files and policy mutations | Expected shutdown exit status |
| --- | --- | --- | --- |
| Free blocks (`ENOSPC` on write) | `fwrite()` or `fflush()` fails; worker increments `dropped_records` and sets `record_error` | Audit storage enters `error` state; `COMMIT` and `CONFIRM` are blocked | `1` (`EIO` from `logger_stop()`) |
| Free inodes (`ENOSPC` on create) | Appends to an already-open log descriptor can succeed until rotation or reopen runs | `sample_storage()` reports `error` (`available_inodes == 0`); new temporary files and mutations are blocked | `0` if no records were dropped; `1` if rotation, reopen, or queue drops failed |

Because appending to an open file descriptor does not allocate a new inode, inode exhaustion does not automatically cause consumer record drops unless rotation or reopen occurs while inodes remain depleted. Policy mutation gating still applies immediately because `sample_storage()` marks the audit filesystem as `error` as soon as `f_favail` reaches `0`.

## Operational boundaries

Keep the following filesystem and buffering boundaries in mind when planning storage monitoring:

- **Buffered writes versus disk durability**: `fflush(3)` flushes `stdio` userspace buffers into the kernel page cache and does not call `fsync(2)` on log files. Acceptance of an audit record into the in-memory logger ring is not proof of physical disk persistence.
- **Detection latency**: Control-plane APIs learn of filesystem exhaustion either on the next 1-second `fstatvfs(2)` sample or when a write attempt fails.
- **Read-only remount behavior**: Attempting `mount -o remount,ro` on a mounted volume while the daemon holds log files open for writing fails with `EBUSY`, as documented in `mount(2)`.

## Related documentation

- [Asynchronous logging](async_logging.md) for ring buffer sizing, worker liveness, and audit-readiness gates.
- [Storage exhaustion, inode limits, and persistence diagnostics](storage_exhaustion.md) for isolated configuration write failures and `persistence_errno` reporting.
- [Crash recovery](crash_recovery.md) for pinned BPF map recovery and generation rollback behavior.
- [Control plane architecture](../../architecture/control_plane.md) for how the control loop coordinates storage sampling, workers, and transaction state.

## Technical references

- [Linux `fflush(3)` manual page](https://man7.org/linux/man-pages/man3/fflush.3.html) for stream flushing semantics versus kernel-to-disk synchronization.
- [Linux `ferror(3)` manual page](https://man7.org/linux/man-pages/man3/clearerr.3.html) for stream error indicator behavior across stream replacement.
- [Linux `mount(2)` manual page](https://man7.org/linux/man-pages/man2/mount.2.html) for `EBUSY` errors when remounting a filesystem read-only with open writable file descriptors.
- [RFC 5424 §8.5](https://www.rfc-editor.org/rfc/rfc5424.html#section-8.5) for operational tradeoffs between blocking and log loss visibility. LAPIS writes local JSONL files rather than syslog protocol messages.
- [RFC 6241 §8.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.4) for confirmed-commit rollback concepts. LAPIS implements internal policy transactions rather than NETCONF.

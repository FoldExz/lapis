# Asynchronous event and audit logging

**Document Type:** Explanation
**ABI Target:** LAPIS v5 (ABI 15)

## Purpose and scope

LAPIS isolates disk writes for event telemetry (`telemetry.jsonl`) and audit records (`audit.jsonl`) from the main control-plane poll loop by running two dedicated logger worker threads. Worker 0 owns event log writes, event rotation, and filesystem capacity sampling for both event and configuration storage. Worker 1 owns audit log writes, audit rotation, and audit storage sampling. The main loop formats each JSONL record into a fixed-size memory buffer and enqueues it onto the corresponding ring queue.

Asynchronous logging covers event records, audit records, log rotation, `SIGHUP` reopen, and filesystem capacity sampling for `GET storage`. Initial log file opening and startup I/O remain synchronous. Commit preparation and confirmation persistence use separate worker threads described in [Asynchronous commit preparation](async_commit.md) and [Asynchronous confirmation persistence](async_confirmation.md).

## Queue architecture and capacity

Each sink has fixed, preallocated capacity defined in `src/daemon/telemetry/async_log.h` and `src/daemon/telemetry/async_log.c`:

| Component | Owner | Fixed limit |
| --- | --- | --- |
| Record builder | Main control loop | 8,192 bytes per record (`LOGGER_RECORD_BYTES`) |
| Event ring queue (`queue[0]`) | Single producer (main loop), single consumer (worker 0) | 256 records (`LOGGER_EVENT_RECORDS`), including any in-flight record |
| Audit ring queue (`queue[1]`) | Single producer (main loop), single consumer (worker 1) | 128 records (`LOGGER_AUDIT_RECORDS`), including any in-flight record |
| Disk I/O and maintenance | One dedicated worker per sink | Independent worker loops for event and audit sinks |
| Storage statistics cache | Workers write under `cache_lock`; main loop reads via `trylock` | Fixed snapshot for three sinks (`event`, `audit`, `config`) |

The two ring queues allocate 3 MiB of payload storage (`(256 + 128) * 8,192` bytes), plus queue metadata, two record builders, and worker stacks. The main loop never grows a queue when a consumer stalls. A queue slot stays occupied until the worker finishes the disk write and flush, so the producer cannot overwrite a record that is still in a syscall. FIFO ordering holds within each queue; global ordering across the separate event and audit files is not enforced.

Queue synchronization uses single-producer, single-consumer (SPSC) C11 atomics: the producer copies the payload and publishes `head` with `memory_order_release`, and the consumer reads `head` with `memory_order_acquire` and advances `tail` with `memory_order_release` only after disk I/O completes ([C11 Draft N1570, Sections 7.17.3 and 7.17.7](https://www.open-std.org/jtc1/sc22/wg14/www/docs/n1570.pdf)).

Record formatting uses unbuffered `fopencookie(3)` streams (`_IONBF`) backed by fixed 8,192-byte builders ([fopencookie(3)](https://man7.org/linux/man-pages/man3/fopencookie.3.html)). The write callback copies bytes into the builder and returns `0` with `EOVERFLOW` if a record exceeds 8,192 bytes; `logger_submit()` discards an overflowed record whole and increments `dropped` once.

Workers receive wakeups through non-blocking `eventfd(2)` descriptors (`EFD_NONBLOCK | EFD_CLOEXEC`) and also wake at least every 250 ms via `poll(2)` ([eventfd(2)](https://man7.org/linux/man-pages/man2/eventfd.2.html)). `EAGAIN` on an `eventfd` write coalesces wakeups without blocking the main loop.

To protect high-priority telemetry during event bursts, `src/daemon/telemetry/telemetry.c` applies queue reservations on the 256-slot event queue:

- `EV_MODE` transitions reserve 0 slots and can use the full queue.
- `EV_WINDOW` summaries and per-window `emit_verdict` records reserve 8 slots for mode transitions.
- `EV_BLOCK`, `EV_V5_SRC`, `EV_ACL_LOG`, and lifecycle records (`start`, `stop`, `health`) reserve 32 slots so mode transitions and window summaries are not crowded out.

## Audit readiness and record loss accounting

Audit records capture the caller's UID, PID, channel (`api` or `cli`), authorization tier, authenticated `actor`, `operation_id`, UTC timestamp, and frame context while the main loop formats the record. The audit worker never reads mutable peer state. Because the audit queue is separate from the event queue, an event-log stall or burst cannot consume audit slots.

The control plane gates policy-changing commands on audit health (`src/daemon/ctl/ctl_server.c`):

- `SET`, `STAGE`, `COMMIT`, `ATTACH`, `DELETE-REVISION`, and `VALIDATE` require `logger_audit_ready()`: the audit worker is alive, `worker_lag_ms < 2000`, `sample_age_ms < 2000`, `storage[1].known` is true, `storage[1].state < 3`, and at least 9 audit slots are free (`queued < LOGGER_AUDIT_RECORDS - 8`, reserving 8 slots for internal and recovery events).
- `CONFIRM` requires `logger_audit_confirm_ready()`: the audit worker is alive, `worker_lag_ms < 2000`, `storage[1].state < 3`, and at least 9 audit slots are free.
- Read-only commands (`STATUS`, `GET`) and recovery or emergency commands (`ROLLBACK`, `DETACH`, `DISCARD`, `CANCEL-COMMIT`, `BLOCK`, `UNBLOCK`) remain available when audit logging is degraded. Heavy recovery traffic can still exhaust the bounded audit queue; any dropped records are counted.

Enqueueing a record confirms acceptance into daemon memory, not disk flush or `fsync(2)`. Configuration durability continues to follow the transaction protocol described in [LAPIS v5 control plane specification](../../architecture/control_plane.md).

`dropped_records` combines producer-side drops (queue full, oversized record, or inactive worker) and consumer-side disk write failures. Loss counters remain cumulative after a sink recovers, and both `GET storage` and periodic `health` events read the same `logger_snapshot()` counters. Each worker also records consumer-side write loss directly in `worker->record_error`. During shutdown, `logger_stop()` returns failure if either worker timed out (`ETIMEDOUT`), recorded a close or write error (`EIO`), or saw any producer drops (`ENOBUFS`)—even if the log file later reopened and storage returned to `ok`. See [Shared storage recovery](shared_storage_recovery.md) for the shared-volume loss accounting details.

## Storage health and observability

Each worker refreshes its `fstatvfs`/`fstat` storage sample roughly once per second and on every reopen; worker 0 also samples the configuration directory (`config`). `cache_lock` protects only the struct copy and never wraps disk I/O. The main loop reads the cache with `pthread_mutex_trylock` and falls back to its previous copy if a worker is currently updating it. Because audit readiness inspects only worker 1's lag, sample age, and queue depth, a stall on the event or configuration filesystem does not block audit readiness while the audit filesystem stays healthy.

`GET storage` reports per-sink fields including `state` (`ok`, `unknown`, `warning`, or `error`), `bytes`, `available_bytes`, `total_bytes`, `available_inodes`, `total_inodes`, `write_errors`, `reopen_errors`, `rotations`, `dropped_records`, `sample_age_ms`, `queued_records`, `queue_capacity`, and `worker_lag_ms` (see [Storage exhaustion](storage_exhaustion.md) for configuration `persistence_errno` fields). `logger_problem()` flags `log_worker_unavailable`, `log_worker_stalled` (lag at least 2,000 ms), `log_queue_full`, or `log_storage_error` (state `error`), which sets `logging=degraded` in `STATUS` independently of XDP dataplane health.

## Reopen, rotation, and shutdown

Sending `SIGHUP` sets `reopen_req` in the main loop, which calls `logger_reopen()` to wake both workers and audits `log-reopen` as `queued`. Each worker opens and rotates files relative to the parent directory descriptor captured at startup (`O_PATH | O_DIRECTORY | O_CLOEXEC`). File opening enforces `O_NOFOLLOW`, regular files (`S_ISREG`), single hard link (`st_nlink == 1`), and cross-sink inode collision checks under `log_identity_lock` (see [Storage namespaces](storage_namespaces.md)). Moving or replacing a log parent directory requires restarting the daemon so it opens the new directory.

Rotation limits are 50 MiB (`EVENT_LOG_BYTES`) for event logs and 10 MiB (`AUDIT_LOG_BYTES`) for audit logs, keeping up to 4 archives (`<LOG>.lapis-1` through `<LOG>.lapis-4`). If an external tool unlinks or rotates the active log (`ESTALE` or `ENOENT`), `try_recover_stale_log()` attempts an immediate reopen; persistent rotation or reopen failures retry with exponential backoff from 1 second up to 30 seconds.

On graceful shutdown, the daemon detaches XDP, drains the BPF ring buffer (bounded to 256 batches or 2 seconds), emits final verdict, health, and stop records, and calls `stop_async_logs(2000)`. Both logger workers share this 2-second join deadline to drain queued records and close streams. If either worker does not exit in time, the daemon exits with status 1 via `_Exit(1)` so main-thread stdio teardown cannot block on a stalled worker lock. Buffered records still in memory are lost on `SIGKILL`; see [Crash recovery and inline link adoption](crash_recovery.md) for process crash boundaries.

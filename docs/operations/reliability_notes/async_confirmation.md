# Asynchronous confirmation persistence

**Document Type:** Explanation
**ABI Target:** LAPIS 0.x

## Purpose and scope

When you issue `CONFIRM`, the kernel transitions the active trial to `TX_CONFIRMED` as a terminal decision. Writing the running configuration file, companion ACL policy file, and revision history snapshot—along with their `fsync(2)` calls—runs on a dedicated background worker (`confirmation_writer`). Decoupling disk persistence from kernel confirmation prevents slow storage from blocking `CONFIRM` acknowledgments, `STATUS` queries, and emergency operational commands.

Pre-activation `COMMIT` journaling uses a separate worker covered in [Asynchronous commit preparation](async_commit.md). Startup configuration loading, revision listing, and revision allocation remain synchronous. The responsiveness behavior described here applies when configuration `fsync(2)` stalls during `CONFIRM`; system-wide filesystem hangs require separate operational handling.

## Design foundations

- **Confirmed commit separation**: Inspired by [RFC 6241 Section 8.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.4), LAPIS uses kernel transactions to guarantee automatic rollback of unconfirmed trials. Separating kernel confirmation from on-disk durability is a LAPIS engineering decision; LAPIS does not implement NETCONF.
- **File and directory durability**: Linux `fsync(2)` can block the caller until the storage device reports completion, and persisting a renamed directory entry requires a separate `fsync` on the parent directory ([fsync(2)](https://man7.org/linux/man-pages/man2/fsync.2.html)).
- **Atomic replacement**: Replacing a file with `renameat(2)` atomically swaps the directory entry for readers ([rename(2)](https://man7.org/linux/man-pages/man2/rename.2.html)). LAPIS writes framed `storage_format=2` `.conf` records with a `record_crc32` trailer and companion `.acl.json` files to dirfd-anchored temporary files (`.tmp.<6_ALNUM>`), calls `fsync` on each temporary file, creates a hardlink backup of the existing `.conf` when a companion `.acl.json` is also replaced, renames both files, and calls `fsync` on the parent directory. Atomic rename alone does not guarantee durability across sudden power loss on every storage stack.

## Sequence and ownership

Confirmation persistence proceeds through these steps in `src/daemon/ctl/ctl_tx.c` and `src/daemon/config/cfg_tx.c`:

1. `COMMIT` prepares the generation journal and activates the trial as described in [Asynchronous commit preparation](async_commit.md).
2. `CONFIRM` validates optional `IF <GENERATION>` and `PERSIST` / `persist-id` parameters, verifies XDP attachment health (`attachment_ready`), checks that a fresh TCP confirmation probe was verified (`confirm_probe_verified`) for non-root attached callers, and executes `ADMIN_CONFIRM_TX` in the kernel.
3. The main loop clears `confirm_deadline` (setting it to `0`), stops the confirmation probe listener, updates the confirm-probe ACL guard, and calls `persist_confirmed_generation(trial_history)`.
4. The main loop snapshots `running_cfg`, `running_services`, `running_acl_policy`, the running `rev_meta`, and `trial_history` into `confirmation_writer`, records `started_ns`, and starts `write_confirmation`.
5. The worker writes the running `.conf` and companion `.acl.json` files via `save_config_to_with_acl`. When `trial_history` is `HISTORY_SAVE` (or `HISTORY_ENSURE` with a missing snapshot), the worker also writes `<CONFIG>.history/rev-<N>.conf` (and companion `.acl.json`) and prunes older snapshots beyond `LAPIS_HISTORY_MAX` while explicitly protecting the confirmed revision. The worker records `persistence_errno` and publishes `confirmation_writer.done` with release semantics.
6. The main loop collects worker completion without blocking via `pthread_tryjoin_np`. On a clean join with no write error, it sets `files_ready=1` and runs `finish_confirmation_writer()`, which checks that `bundle_gen`, `tx.state == TX_CONFIRMED`, `tx.active_gen_id`, and `tx.tx_id` still match the persisted generation before updating `runtime_meta.active_gen_id` in BPF.
7. After `runtime_meta` publication succeeds, the main loop prunes obsolete `.staging-*` journal files, clears `confirm_pending` and `persist_id` state, updates `candidate_base_rev`, increments `candidate_generation`, and emits `commit`/`saved` and `confirm`/`saved` audit records.

The worker accesses only files and its immutable snapshot copy. It never calls BPF syscalls or reads mutable running structures. Because at most one persistence job runs at a time, memory and thread usage remain bounded when storage is slow. Event and audit log workers run on separate threads (see [Asynchronous event and audit logging](async_logging.md)). For the full command and state reference, see the [LAPIS 0.x control plane specification](../../architecture/control_plane.md).

## Control-plane status contract

The `CONFIRM` reply and `GET running` fields report persistence progress:

| Response or status field | Meaning |
| --- | --- |
| `OK confirmed persistence=pending` | The kernel accepted `ADMIN_CONFIRM_TX`, and background disk persistence is still in progress. |
| `pending_confirm=1 confirm_recovery=saving` | Confirmation finalization is active even though `confirm_deadline` is now zero. |
| `persistence=writing` | The confirmation worker is writing and syncing configuration or history files. |
| `persistence=finishing` | File writes succeeded, and the main loop is verifying `tx_ctrl` and updating `runtime_meta`. |
| `persistence=retrying` | A persistence or thread-creation attempt failed; the main loop will retry after the cooldown. |
| `pending_confirm=0 persistence=idle` | Disk persistence and `runtime_meta` publication are complete. |
| `persistence_age_ms` | Elapsed milliseconds for the current persistence attempt, not cumulative time across retries. |
| `persistence=synchronous` | Asynchronous confirmation persistence is not enabled (for example, in synchronous host test fixtures). |

Clients that require durable on-disk confirmation wait for `pending_confirm=0` rather than treating `OK confirmed persistence=pending` as proof of disk persistence.

While `confirmation_writer_pending()` is true, the control plane rejects `SET` (except live ACL runtime updates), `STAGE`, `COMMIT`, `ATTACH`, `DELETE-REVISION`, `DISCARD`, `LOCK`, and `UNLOCK` with `ERR configuration persistence pending; reload after saving`. This gating prevents new drafts or revisions from racing with an unfinished save. Status queries, counters, `BLOCK`, and `UNBLOCK` remain available, and an already-confirmed kernel transaction is never downgraded back into a trial when disk writes fail.

## Failure handling, retries, and shutdown

File write failures (`ENOSPC`, `EDQUOT`, `EROFS`, `EACCES`, `EIO`, or generic write errors) and `pthread_create` failures keep `confirm_pending=1` and record `persistence_errno`, which `GET storage` exposes under the `config` sink (see [Storage exhaustion](storage_exhaustion.md)). After collecting a failed worker, the main loop enforces a 1-second retry cooldown (`retry_after_ns = mono_ns() + 1s`) so repeated status polling cannot trigger tight retry loops. Each retry writes the exact same confirmed configuration because policy mutations remain gated.

If `runtime_meta` publication in BPF fails after the files are already on disk, `files_ready` stays set so subsequent retries finish metadata publication without rewriting the files. If `tx_ctrl` or `bundle_gen` has diverged (`ESTALE`), `finish_confirmation_writer()` clears `files_ready`, `started_ns`, and `error`, records a `persist-stale` audit entry, and returns `ESTALE` so the control plane cannot remain permanently locked.

During graceful shutdown (`src/daemon/main.c`), `stop_confirmation_writer(2000)` waits up to 2 seconds for an active confirmation worker to finish and publish `runtime_meta`. If the worker times out or fails, the daemon finishes BPF teardown and exits with status 1 via `_Exit(1)` so main-thread stdio cleanup does not wait on a blocked worker's I/O locks. On restart, recovery reconciles the running configuration file against pinned kernel state and generation journals as described in [Crash recovery and inline link adoption](crash_recovery.md) and [Storage integrity](storage_integrity.md).

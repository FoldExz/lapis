# Asynchronous commit preparation

**Document Type:** Explanation
**ABI Target:** LAPIS 0.x

## Purpose and scope

In LAPIS 0.x, `COMMIT` offloads journal persistence, running-revision history snapshots, and excluded-slot BPF staging to a single background worker thread (`commit_writer`). Moving blocking `fsync(2)` calls and ACL policy compilation off the main control-plane poll loop keeps `STATUS`, packet counters, `BLOCK`, and `UNBLOCK` responsive while disk I/O is in flight. The active running policy continues protecting traffic until the main loop verifies the finished preparation job and executes `ADMIN_ARM_TX`.

Asynchronous preparation applies to post-startup `COMMIT` operations, including follow-up confirmed commits and `COMMIT MODE` switches. Startup I/O, revision history listing, revision number allocation, pre-flight validation, and `ATTACH` remain synchronous. System-wide filesystem stalls remain outside the responsiveness guarantee.

LAPIS 0.x stores kernel configurations in a 2-slot flat atomic array (`cfg_bundles`, `LAPIS_BUNDLE_SLOTS = 2`) and persists only `.conf` files and companion `.acl.json` files. No external model journal files are written or read during commit preparation.

## Design foundations

| Reference category | Source | How LAPIS applies it |
| --- | --- | --- |
| Protocol concept | [RFC 6241 Section 8.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.4) | Confirmed commit rollback semantics. The trial confirmation timer starts only after journal preparation finishes and the kernel activates the staged slot. LAPIS does not implement NETCONF. |
| Linux durability | [fsync(2)](https://man7.org/linux/man-pages/man2/fsync.2.html) and [rename(2)](https://man7.org/linux/man-pages/man2/rename.2.html) | Journal and snapshot writes use directory-anchored temporary files (`openat` with `O_NOFOLLOW`), per-file `fsync`, a hardlink backup for `.conf` and `.acl.json` pair rollback, `renameat`, and parent directory `fsync`. |
| Slot synchronization | Linux `membarrier(2)` and kernel RCU quiescent cooldown | Before overwriting the excluded slot in `cfg_bundles` and per-slot ACL maps, the worker enforces a 20 ms cooldown (`LAPIS_RCU_COOLDOWN_NS`) after the last slot switch and invokes `MEMBARRIER_CMD_GLOBAL`. |
| Crash consistency scope | [LeBlanc et al., Chipmunk (EuroSys 2023)](https://www.cs.utexas.edu/~vijay/papers/chipmunk-eurosys23.pdf) | Syscall ordering and process restart recovery do not prove power-loss durability across all filesystems or persistent-memory devices. |

The single active preparation worker, the 60-second preparation deadline, mutation gating while preparation is pending, and the absence of automatic `COMMIT` retries are LAPIS engineering decisions.

## Lifecycle and thread ownership

A post-startup `COMMIT` follows this sequence across the main control loop (`src/daemon/ctl/ctl_tx.c`) and the preparation worker (`src/daemon/config/cfg_tx.c`):

1. The main loop validates command syntax, candidate lock ownership, any `IF <GENERATION>` guard, any `PERSIST` or `persist-id` token, TCP confirmation probe availability for non-root attached callers, policy invariants (`validate_config`, ACL rule validation, and anti-lockout checks), and runtime readiness.
2. The main loop computes the proposed revision metadata (`rev`, `parent_rev`, `tree_id`, and `label`) from history while preserving the live running metadata so `GET running` stays accurate during preparation.
3. The main loop copies the candidate and running `lapis_cfg` structures, service tables, ACL policies, revision metadata, current `lapis_tx_ctrl` snapshot, and map file descriptors into `commit_writer`. After `pthread_create` succeeds, the main loop increments `candidate_generation` to identify the job and replies `OK preparing-commit` (including `generation=<GENERATION>` for `COMMIT MODE` or `persist_id=<PERSIST_ID>` when `PERSIST` is requested).
4. The worker runs best-effort pruning of obsolete `.staging-<GEN>.conf` and `.staging-<GEN>.conf.acl.json` files while explicitly protecting the on-disk generation, the running generation, `fallback_gen_id`, and any non-expired `active_gen_id`. If the current running revision lacks a history snapshot and history recording is active, the worker saves that snapshot first. It then allocates a microsecond generation ID, prepares the `lapis_gen_bundle` (clearing `F_PASSIVE`), and writes the framed `storage_format=2` journal `.conf` and companion `.acl.json` files with CRC32 trailers.
5. The worker re-reads `tx_ctrl` to confirm the kernel transaction route still matches the initial snapshot (`commit_route_matches`). It waits out the 20 ms RCU cooldown (`sync_excluded_slot`), writes the new bundle into the excluded slot of `cfg_bundles` (`lapis_stage_generation`), and compiles and stages the ACL policy into the target ACL slot (`stage_acl_for_slot`), merging active dynamic endpoint sessions and the live schedule mask. It then publishes `commit_writer.done` with release semantics.
6. The main loop collects worker completion without blocking via `pthread_tryjoin_np`. If the job was cancelled, timed out, or failed, the loop leaves the running policy active and keeps the candidate datastore intact so you can inspect it and issue a new `COMMIT`.
7. For a successful worker job, the main loop re-verifies `candidate_generation`, `bundle_gen`, `confirm_pending` consistency, `logger_audit_ready()`, `runtime_ready()`, and confirms that `tx_ctrl` (`tx_id`, `state`, `active_gen_id`, `fallback_gen_id`, `cur_slot`, `fallback_slot`, `retired_slot`, `route`, and staging slot) still matches the initial snapshot.
8. The main loop reconciles `svc_policy`, checks XDP attachments (`attachment_ready`), expires the current trial if this is a follow-up confirmed commit, and executes `ADMIN_ARM_TX` with a fresh deadline (`boot_ns() + seconds * 1e9`). For non-direct attached commits, it starts the TCP confirmation probe listener and updates the confirm-probe ACL guard; if probe startup fails, it expires the armed transaction and restores running services.
9. After activation succeeds, the main loop updates running metadata, sets `confirm_pending=1`, and writes the completion audit record under the original caller's captured UID, PID, authorization tier, actor, and operation ID. For authorized out-of-band `COMMIT MODE` switches, the main loop immediately executes `ADMIN_CONFIRM_TX` and hands off persistence to the confirmation worker.

Configuration confirmation uses a separate worker described in [Asynchronous confirmation persistence](async_confirmation.md), and event/audit logging uses dedicated threads described in [Asynchronous event and audit logging](async_logging.md). Commit preparation and confirmation persistence never run concurrently because mutating commands are blocked while either worker is pending. During `commit_preparing=1`, `SET acl ep-session` is also rejected (`src/daemon/ctl/ctl_set.c`). For the complete transaction state machine and command syntax, see the [LAPIS 0.x control plane specification](../../architecture/control_plane.md).

## Status contract and cancellation

The `GET running` query exposes preparation state through these fields:

| Response or status field | Meaning |
| --- | --- |
| `OK preparing-commit` | The daemon accepted the `COMMIT` request and started the preparation worker. The trial is not active yet. |
| `commit_preparing=1 commit_preparation=writing` | The preparation worker is writing journal files or staging the excluded slot. |
| `commit_preparation=cancelling` | A cancellation or timeout was recorded. The daemon is waiting for the worker thread to join without activating the candidate. |
| `commit_generation` | Draft generation number (`candidate_generation`) assigned to this preparation job. |
| `commit_preparation_age_ms` | Elapsed milliseconds since preparation started while `commit_preparing=1`. |
| `commit_preparing=0 commit_preparation=failed` | Journal writing, staging, or pre-activation validation failed. The previous running policy remains active. |
| `commit_preparation=cancelled`, `timeout`, or `session-disconnected` | Preparation ended without activation due to explicit cancellation, the 60-second deadline, or a non-persistent session disconnect. |
| `pending_confirm=1` | The trial is active in the kernel. `confirm_remaining_s` now tracks the remaining confirmation window. |

Clients wait for `pending_confirm=1` before treating a trial as active. Host unit fixtures that do not enable the asynchronous commit worker return the synchronous `OK committed-confirmed` response instead.

Use `CANCEL-COMMIT [PERSIST <ID>|persist-id=<ID>] [IF <GENERATION>]` to cancel a pending preparation job. The `IF <GENERATION>` guard prevents a stale client view from cancelling a newer job. Command dispatch processes `CANCEL-COMMIT` before collecting a ready worker result, so an explicit cancellation wins over a worker that just finished. Once a trial is already active (`pending_confirm=1`), `CANCEL-COMMIT` or `ROLLBACK` triggers kernel rollback of that trial.

Cancellation does not forcibly interrupt a blocked filesystem syscall. The state stays `cancelling` until the worker exits and joins, and the candidate is never activated afterward. If preparation age reaches 60 seconds before activation, `sync_pending_commit()` marks the job cancelled with `commit_preparation=timeout`.

While `commit_preparing=1`, the control plane rejects `SET` (except live ACL runtime updates), `STAGE`, `COMMIT`, `ATTACH`, `DETACH`, `DELETE-REVISION`, `DISCARD`, `LOCK`, and `UNLOCK` with `ERR commit preparation pending; cancel or wait`. Status queries, counters, `BLOCK`, and `UNBLOCK` remain available. Failed `COMMIT` jobs do not retry automatically because delayed activation long after an operator request can apply an unexpected policy change.

## Shutdown and recovery boundaries

Graceful shutdown never activates an unfinished preparation job. During teardown, `stop_commit_writer(2000)` waits up to 2 seconds for an active preparation worker to join. If the worker does not exit within 2 seconds, the daemon completes BPF attachment teardown, sets a runtime error, and terminates with `_Exit(1)` while retaining the configuration file lock until process exit so stdio teardown cannot deadlock on a blocked worker thread.

Unarmed `.staging-<GEN>.conf` and `.staging-<GEN>.conf.acl.json` files never become the running policy on restart. Startup recovery relies on the validated running configuration file, pinned `tx_ctrl` state, and generation journals as described in [Crash recovery and inline link adoption](crash_recovery.md) and [Storage integrity](storage_integrity.md). For storage failure modes and path isolation rules, see [Storage exhaustion](storage_exhaustion.md), [Storage namespaces](storage_namespaces.md), and [Shared storage recovery](shared_storage_recovery.md).

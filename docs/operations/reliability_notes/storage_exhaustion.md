# Storage exhaustion, inode limits, and persistence diagnostics

**Document Type:** Explanation
**ABI Target:** LAPIS 0.x

Filesystem capacity checks alone cannot explain every configuration persistence failure. A disk quota limit (`EDQUOT`), a permission restriction (`EACCES`), or a delayed allocation failure during `fsync(2)` can cause a policy save to fail even when `fstatvfs(2)` reports abundant free bytes and inodes. LAPIS captures the exact `errno` from configuration write workers and surfaces it through the control API so you can distinguish quota, space, permission, and I/O failures immediately.

## Filesystem sampling versus persistence error tracking

In `src/daemon/telemetry/telemetry.c`, `sample_storage()` inspects each storage volume with `fstatvfs(2)` and classifies capacity health into four states:

- `ok`: Free blocks exceed 5% of total blocks, free space is at least `64` MiB, and free inodes exceed 5% of total inodes.
- `unknown`: The filesystem descriptor is unavailable or the cached sample is at least `2000` ms old.
- `warning`: Free blocks are at or below 5% of total blocks, free space is below `64` MiB, or free inodes are at or below 5% of total inodes.
- `error`: Free blocks equal `0`, free inodes equal `0`, or the filesystem is mounted read-only (`ST_RDONLY`).

Because `fstatvfs(2)` reflects filesystem-wide capacity rather than per-operation write outcomes, the asynchronous commit worker (`write_commit_journal()` in `src/daemon/config/cfg_tx.c`), the asynchronous confirmation worker (`write_confirmation()` in `src/daemon/config/cfg_tx.c`), and `activate_recovered_bundle()` also publish the `errno` of every completed file transaction via `cfg_set_persistence_errno()` in `src/daemon/config/cfg_store.c`.

This error value is stored in a single atomic integer (`persistence_errno`):

- Starting a retry does not clear `persistence_errno`.
- The value returns to `0` only after a subsequent file transaction completes without error.
- Neither the XDP data plane nor the log workers inspect mutable transaction worker state; the control loop reads `config_persistence_errno()` atomically when formatting storage responses.

## Diagnostic fields in the storage API

When you query `GET storage json`, `format_storage_json()` includes `persistence_errno` and `persistence_error` inside the `config` object:

```json
{"state":"error","persistence_errno":122,"persistence_error":"quota_exceeded"}
```

Whenever `persistence_errno` is non-zero, both the `config` entry and the top-level aggregate storage `state` elevate to `error`, even if `available_bytes` and `available_inodes` remain positive.

`config_persistence_error_name()` in `src/daemon/config/cfg_store.c` maps `errno` values to bounded diagnostic identifiers:

| `errno` value | `persistence_error` value | Cause |
| --- | --- | --- |
| `0` | `none` | Last file transaction succeeded |
| `EDQUOT` | `quota_exceeded` | Storage quota exceeded during file creation, write, or sync |
| `ENOSPC` | `no_space` | Filesystem blocks or inodes exhausted |
| `EROFS` | `read_only` | Filesystem is mounted read-only |
| `EACCES`, `EPERM` | `permission_denied` | Access or ownership check rejected the write |
| `EIO` | `io_error` | Underlying storage I/O error |
| Any other non-zero `errno` | `write_failed` | Unclassified file transaction error |

Control API responses expose only the integer `errno` and bounded diagnostic enum. They omit raw filesystem paths and free-form daemon error strings so operator clients can validate pairs strictly.

## Transaction behavior under storage exhaustion

LAPIS handles storage failures differently depending on whether the failure occurs before or after kernel activation:

### Commit phase failure

During `COMMIT`, `write_commit_journal()` writes the historical snapshot (if needed) and the staged generation record (`<CONFIG_PATH>.staging-<GEN_ID>.conf` and, when present, its companion `.acl.json`) before staging the excluded kernel slot.

If any file creation, write, `fsync(2)`, or `renameat(2)` step fails:

1. The worker records the failing `errno` via `cfg_set_persistence_errno()` and skips kernel slot staging.
2. No confirmed-commit trial starts, the active kernel generation does not change, and the running configuration file remains intact.
3. LAPIS does not automatically retry a failed `COMMIT`. After you resolve the space, inode, or quota issue, run `COMMIT` again explicitly.

### Confirmation phase failure

Once `CONFIRM` transitions the kernel transaction state to `TX_CONFIRMED`, the new generation is already active in XDP. The asynchronous confirmation worker (`write_confirmation()`) then persists the running `.conf` file, its companion `.acl.json` when applicable, and the confirmed revision snapshot under `<CONFIG_PATH>.history/`.

If disk persistence fails during confirmation:

1. The kernel keeps enforcing the newly confirmed policy generation while the on-disk running file retains the previous valid policy.
2. `confirmation_writer` records the failing `errno` via `cfg_set_persistence_errno()`, reports the `retrying` state, and schedules a retry after `1` second (`retry_after_ns`).
3. Once storage becomes writable again, the next retry writes the running `.conf`, bound `.acl.<sha256>.json` / `.acl.json`, and history snapshot, updates `runtime_meta.active_gen_id`, and resets `persistence_errno` to `0`.

Note that on small volumes (such as constrained dedicated partitions), `config.state` may return to `warning` rather than `ok` after recovery if free space remains below the `64` MiB warning threshold, even though `persistence_errno` is `0` and `persistence_error` is `none`.

## Operational boundaries

- **Reactive detection**: `persistence_errno` reflects the outcome of the last completed file transaction. LAPIS does not predict quota exhaustion before a write is attempted.
- **Process lifetime**: The diagnostic error state lives in daemon memory and does not persist across a daemon restart.
- **Separated versus shared volumes**: If you isolate configuration storage from log storage on separate mounts, configuration exhaustion does not block audit logging. When both share one mount, see [Shared storage recovery and log loss accounting](shared_storage_recovery.md).

## Related documentation

- [Asynchronous commit](async_commit.md) for the commit worker lifecycle and non-blocking staging guarantees.
- [Asynchronous confirmation](async_confirmation.md) for confirmation retry state transitions and shutdown handoff.
- [Configuration storage integrity and LAPIS 0.x enforcement](storage_integrity.md) for CRC32 framing and atomic two-file replacement.
- [Control plane architecture](../../architecture/control_plane.md) for overall datastore and transaction coordination.

## Technical references

- [Linux `open(2)` manual page](https://man7.org/linux/man-pages/man2/open.2.html) for file creation errors including `ENOSPC`, `EDQUOT`, and `EROFS`.
- [Linux `write(2)` manual page](https://man7.org/linux/man-pages/man2/write.2.html) for partial writes and space or quota failures.
- [Linux `fsync(2)` manual page](https://man7.org/linux/man-pages/man2/fsync.2.html) for delayed-allocation writeback errors reported at sync time.
- [Rebello et al., USENIX ATC 2020](https://www.usenix.org/conference/atc20/presentation/rebello) for filesystem and application behavior after `fsync(2)` failures.
- [RFC 6241 §8.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.4) for confirmed-commit recovery concepts. LAPIS implements internal transactions rather than NETCONF.

# Configuration storage integrity and LAPIS 0.x enforcement

**Document Type:** Explanation
**ABI Target:** LAPIS 0.x

LAPIS 0.x protects on-disk policy state against truncation, partial writes, symlink substitution, and ABI mismatches. Every persisted configuration record is framed with a version header and CRC32 trailer, verified in memory before parsing, and replaced atomically alongside its companion ACL policy document.

## Persisted record formats in LAPIS 0.x

LAPIS 0.x persists policy state exclusively as text configuration records (`.conf`) and companion ACL policy files (`.acl.json`). No binary model files are written or loaded by the configuration store.

The following store locations share this format:

- **Running configuration**: `<CONFIG_PATH>` and, when ACL policy is non-empty or already present, `<CONFIG_PATH>.acl.json`.
- **Generation staging records**: `<CONFIG_PATH>.staging-<GEN_ID>.conf` and its optional companion `<CONFIG_PATH>.staging-<GEN_ID>.conf.acl.json`.
- **Confirmed revision history**: `<CONFIG_PATH>.history/rev-<N>.conf` and its optional companion `<CONFIG_PATH>.history/rev-<N>.conf.acl.json`, retaining up to `64` revisions (`LAPIS_HISTORY_MAX`).

Every `.conf` file written by `save_config_to_with_acl()` in `src/daemon/config/cfg_store.c` uses `storage_format=2` framing:

```text
storage_format=2
version=1
mode=enforce
window_ms=1000
revision=1
topology=inline
acl_present=1
acl_bytes=148
acl_sha256=<64_LOWERCASE_HEX_DIGITS>
...
record_crc32=<8_LOWERCASE_HEX_DIGITS>
```

The `record_crc32` checksum covers every byte before the `record_crc32=` trailer line, including the `storage_format=2` header and its trailing newline.

## Atomic two-phase write and rollback sequence

`save_config_to_with_acl()` updates a `.conf` file and its companion `.acl.json` file without leaving partial writes or dangling cross-file states on disk:

1. **Durable parent directory handle**: `ensure_parent_dir_durable()` opens the parent directory with `O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW`. If it creates a missing parent directory, it calls `fsync(2)` on the grandparent directory before proceeding.
2. **Target type verification**: `fstatat(dirfd, ..., AT_SYMLINK_NOFOLLOW)` verifies that any existing `.conf` or `.acl.json` target is a regular file (`S_ISREG`), rejecting symlinks (`ELOOP`) and special files (`EINVAL`).
3. **Configuration temporary file and checksum**: `create_temp_at()` creates a mode-`0600` temporary file (`<BASE>.tmp.<6_ALNUM>`) inside `dirfd` with `O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`. After writing all fields and flushing, `flushed_record_crc()` computes the CRC32 over the flushed bytes using `pread(2)`, appends `record_crc32=<HEX>\n`, flushes again, and calls `fsync(2)`.
4. **Companion ACL temporary file**: When the ACL policy is non-empty or a companion `.acl.json` already exists, `write_acl_temp_file()` serializes the policy (capped at `LAPIS_ACL_JSON_MAX_BYTES`, `2` MiB), writes it to `<BASE>.acl.json.tmp.<6_ALNUM>` inside the same `dirfd`, and calls `fsync(2)`.
5. **Hardlink backup and sequential `renameat(2)`**: If both `.conf` and `.acl.json` are being written and `.conf` already exists, `link_backup_at()` creates a temporary hardlink to the existing `.conf`. LAPIS renames the new `.conf` into place with `renameat(2)`, then renames the new `.acl.json`. If the second rename fails, LAPIS restores the previous `.conf` from the hardlink backup (or unlinks a newly created `.conf`), calls `fsync(dirfd)`, and returns an error.
6. **Directory sync**: After the renames succeed and any backup hardlink is removed, `fsync(dirfd)` commits the updated directory entries.

At startup, `claim_config_store()` acquires an exclusive non-blocking `flock(2)` on `<CONFIG_PATH>.lock`—enforcing regular file, single link (`st_nlink == 1`), owner equal to effective UID, and mode `0600`—and removes abandoned `.tmp.<6_ALNUM>` files owned by the effective UID from both the configuration directory and `<CONFIG_PATH>.history/`.

## Reader verification and semantic validation

`cfg_open_config_record()` in `src/daemon/config/cfg_store.c` reads and verifies `.conf` files in a single pass before any parser inspects them:

- Opens the parent directory and target file with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` and verifies `S_ISREG`.
- Rejects empty files and files exceeding `1` MiB (`CONFIG_RECORD_MAX`).
- Reads the full file into a heap buffer, verifies EOF, and rejects embedded NUL bytes.
- Validates the `storage_format=2\n` header, the `record_crc32=<8_LOWERCASE_HEX_DIGITS>\n` trailer, and the CRC32 checksum over all bytes preceding the trailer.
- Exposes the verified in-memory slice via `fmemopen()`, so parsing operates on the exact bytes whose checksum passed without reopening the file.

`load_config_file()` then resets all variable lists (`acl`, `tcp_cps`, `services`, `mgmt`, `cpu_overload_pps`, `sketch_factor`) before parsing and enforces:

- Exact single occurrence of the four core keys (`version`, `mode`, `window_ms`, `revision`), tracked by the bitmask `required == 15`.
- Rejection of duplicate `svc_<INDEX>` slots or duplicate service keys.
- Rejection of `storage_format` or `record_crc32` keys inside the record body.
- Atomic caller update: the caller's configuration, service table, and revision metadata are overwritten only after the entire file parses cleanly.

Both revision history enumeration (`load_history_entries()` in `src/daemon/config/cfg_history.c`) and generation garbage collection (`read_generation_ref()` in `src/daemon/config/cfg_tx.c`) use `cfg_open_config_record()`. Corrupted history snapshots are excluded from the revision list, and an unreadable generation reference halts pruning rather than deleting live staging files.

After parsing, `validate_config()` in `src/daemon/config/cfg_validate.c` checks policy invariants, including non-zero disjoint protected and gateway addresses, contiguous subnet masks, monotonically tightening L3 scale factors (`normal >= suspect >= attack`), valid GCRA timing intervals, and allowlist containment checks.

## Legacy record framing opt-in versus unconditional LAPIS 0.x enforcement

LAPIS strictly separates record framing compatibility from ABI version enforcement:

- **Unframed legacy record opt-in (`LAPIS_ALLOW_LEGACY_CONFIG=1`)**: By default, `cfg_open_config_record()` rejects any `.conf` file that lacks `storage_format=2` framing and a valid `record_crc32` trailer, preventing silent downgrade from checksummed records to unframed text. Setting `LAPIS_ALLOW_LEGACY_CONFIG=1` in the daemon environment (or calling `cfg_set_allow_legacy_config(1)`) opts in to reading unframed legacy text records only. Even with this opt-in active, stray `storage_format` or `record_crc32` lines without valid framing are rejected.
- **Unconditional LAPIS 0.x enforcement**: Regardless of whether `LAPIS_ALLOW_LEGACY_CONFIG=1` is set, `config_field()` (`src/daemon/config/cfg_store.c`) unconditionally requires `version == LAPIS_SCHEMA_VERSION` (`version == 1`). Any configuration file specifying a different `version` value is rejected with `-EINVAL`.

Unframed legacy records have no checksum protection, so trailing truncation or in-range field edits cannot be detected until the daemon writes a new framed record.

## Startup and warm recovery behavior

- **Cold startup**: A missing `<CONFIG_PATH>` is a valid first startup. An existing `.conf` or `.acl.json` that fails integrity or ABI validation causes startup to fail before XDP attachment; LAPIS never falls back automatically to `observe` mode on a corrupted file.
- **Warm recovery**: When pinned BPF maps are present, `init_generation()` in `src/daemon/config/cfg_tx.c` reads the active kernel bundle from `cfg_bundles`. If the running `.conf` is absent, references a different `bundle_gen_id`, or the active kernel bundle is marked passive (`F_PASSIVE`), recovery loads `<CONFIG_PATH>.staging-<GEN_ID>.conf` and its companion `.acl.json`. If either staged file is missing or fails validation, startup fails while leaving the previously pinned XDP programs attached and enforcing traffic.

## Trust boundaries

- CRC32 detects accidental corruption and partial writes, not intentional modification by an actor who can recompute the checksum. Filesystem permissions (`0600` files, `0750` directories) and root access define the trust boundary.
- Use the control CLI or WebUI to modify policy. Editing a `storage_format=2` file directly invalidates `record_crc32`.
- Before opening any store writers at startup, LAPIS also runs path and namespace collision checks described in [Startup path separation and storage namespaces](storage_namespaces.md).

## Related documentation

- [Startup path separation and storage namespaces](storage_namespaces.md) for preflight symlink rejection and reserved `.conf` / `.acl.json` namespaces.
- [Storage exhaustion, inode limits, and persistence diagnostics](storage_exhaustion.md) for `persistence_errno` diagnostics when writes fail.
- [Asynchronous commit](async_commit.md) and [Asynchronous confirmation](async_confirmation.md) for background persistence workers.
- [Crash recovery](crash_recovery.md) for pinned BPF map recovery and generation rollback.
- [Control plane architecture](../../architecture/control_plane.md) for the end-to-end datastore and generation lifecycle.

## Technical references

- [Linux `fsync(2)` manual page](https://man7.org/linux/man-pages/man2/fsync.2.html) for file and parent-directory durability semantics.
- [Linux `pread(2)` manual page](https://man7.org/linux/man-pages/man2/pread.2.html) for offset-independent reads used during CRC32 calculation.
- [Linux `rename(2)` manual page](https://man7.org/linux/man-pages/man2/rename.2.html) for atomic intra-directory replacement semantics.
- [RFC 1952 §2.3.1](https://www.rfc-editor.org/rfc/rfc1952.html#section-2.3.1) for CRC32 corruption detection background (Informational; LAPIS does not claim gzip format compatibility).
- [RFC 6241 §8.4 and §8.6](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.4) for confirmed-commit and validation concepts. LAPIS does not provide NETCONF.
- [Rebello et al., USENIX ATC 2020](https://www.usenix.org/conference/atc20/presentation/rebello) for filesystem failure behavior during `fsync(2)`.
- [eBPF Docs: Object pinning](https://docs.ebpf.io/linux/concepts/pinning/) for bpffs pin lifetime across process restarts within a single kernel boot.

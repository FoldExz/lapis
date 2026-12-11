# Startup path separation and storage namespaces

**Document Type:** Explanation
**ABI Target:** LAPIS v5 (ABI 15)

Before opening logs, claiming locks, binding sockets, or loading BPF objects, LAPIS runs a read-only preflight check over every configured filesystem path. This preflight prevents one runtime role—such as log truncation, log rotation, or generation garbage collection—from overwriting, unlinking, or aliasing another role's files.

## Startup preflight execution order

`validate_storage_paths()` in `src/daemon/config/storage_paths.c` runs in `src/daemon/main.c` immediately after CLI argument parsing and before:

- Opening the BPF object file
- Claiming the configuration lock, control socket, or TC lease
- Opening or truncating event and audit logs
- Running abandoned-temporary cleanup or generation garbage collection

Preflight performs only metadata inspection and path resolution; it creates, modifies, and removes nothing on disk. If any path is invalid or collides with another role or reserved namespace, the daemon writes a diagnostic message naming the conflicting role to `stderr` and exits with status `2`.

## Component-by-component symlink and traversal rejection

Passing `O_NOFOLLOW` to `open(2)` rejects symlinks only on the final path component. To prevent parent-directory symlinks, leaf symlinks, dangling symlinks, and relative traversal segments from bypassing preflight checks, `validate_path_no_symlinks()` (`src/daemon/config/storage_paths.c`, lines 26–140) walks every component of every configured path from `/` (for absolute paths) or `.` (for relative paths):

1. **Path and component bounds**: Rejects empty paths, paths at or above `PATH_MAX`, and path components at or above `NAME_MAX + 1`.
2. **Dot-segment rejection**: Rejects `.` and `..` components anywhere in the path with `EINVAL`.
3. **Intermediate directory walk**: Opens each existing parent component with `openat(dirfd, comp, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)`. If `openat()` fails with `ENOENT` or `ENOTDIR`, the walker inspects the component with `fstatat(dirfd, comp, &st, AT_SYMLINK_NOFOLLOW)` so both dangling parent symlinks and symlinks to non-directories fail with `ELOOP`.
4. **Single missing parent allowance**: Permits at most one non-existent parent directory (`allow_missing_parents = 1`), matching the single-level `mkdir()` contract of `ensure_parent_dir()`, without creating the directory on disk.
5. **Leaf inspection**: Inspects the leaf component with `fstatat(dirfd, comp, &st, AT_SYMLINK_NOFOLLOW)`, rejecting leaf symlinks with `ELOOP` and recording `(st_dev, st_ino)` for existing files so later checks can detect hard-link aliases.

After the component walk succeeds, `canonical_path()` resolves the parent directory with `realpath(3)` while preserving the leaf filename for namespace comparisons.

## Validated roles and derived paths

`validate_storage_paths()` validates six primary runtime roles (configuration may be omitted when an embedder disables the running store) together with their derived lock, archive, history, and pin paths:

| Role or derived group | Paths checked | Notes |
| --- | --- | --- |
| Primary roles | BPF object, event log, audit log, configuration, control socket, TC lease | All non-config roles are required |
| Lock files | `<CONFIG_PATH>.lock`, `<CTL_SOCKET_PATH>.lock`, `<TC_LEASE_PATH>.lock` | Checked even in Inline mode when the TC lease is unused |
| Log archives | `<EVENT_LOG>.lapis-1` through `.lapis-4`, `<AUDIT_LOG>.lapis-1` through `.lapis-4` | Archive count matches `LAPIS_LOG_ARCHIVES` (`4`) |
| Revision history | `<CONFIG_PATH>.history` | If present, must be a real directory (`S_ISDIR`) with no symlinks in any component |
| BPF pin directory | `<PIN_DIR>` | Trailing slashes are stripped; root `/` is allowed; if present, must be a directory with no symlinks in any component |

## Reserved configuration storage namespace

Every other runtime role, derived lock file, log archive path, and the BPF pin directory is checked against `config_namespace()` (`src/daemon/config/storage_paths.c`, lines 187–195). Any non-configuration path overlapping the following reserved forms is rejected with `EINVAL`:

- `<CONFIG_PATH>` (the running configuration file itself)
- `<CONFIG_PATH>.lock` (reserved exclusively for the configuration store lock)
- `<CONFIG_PATH>.tmp.*` (atomic write temporary files)
- `<CONFIG_PATH>.staging-*` (entire prefix reserved for generation staging records so future generation IDs cannot collide)
- `<CONFIG_PATH>.acl.json` and any path beginning with `<CONFIG_PATH>.acl.json` (the companion ACL policy file and its atomic temporaries)
- `<CONFIG_PATH>.history` and all descendants under `<CONFIG_PATH>.history/` (confirmed revision snapshots)

Paths that merely share a leading string outside these reserved suffixes—such as `configurable`, `config.history2`, or `config.tmp-other`—are not part of the reserved namespace and remain valid.

## Pairwise overlap and inode alias checks

In addition to namespace separation, `validate_storage_paths()` enforces two global invariants across every pair of checked paths:

- **No ancestor or descendant overlap**: Using `subtree()`, no runtime file or derived path may equal, contain, or reside inside another runtime path or the BPF pin directory.
- **No inode aliasing**: If two checked paths already exist on disk, they cannot share the same `(st_dev, st_ino)` pair. This prevents hard links from mapping two roles (for example, the event log and the running configuration) to the same underlying file.

## Trust boundaries

- **Startup snapshot versus concurrent root changes**: Preflight validates filesystem state at daemon startup. Protect parent directories from untrusted writers; preflight does not defend against a privileged actor modifying mounts or swapping parent directories concurrently after startup.
- **Shared parent directories**: Placing configuration files and logs in the same directory is supported as long as their filenames and reserved namespaces remain disjoint.
- **Ongoing runtime guards**: Preflight complements rather than replaces runtime checks. File writers and readers in `cfg_store.c`, `cfg_tx.c`, `cfg_history.c`, and `telemetry.c` retain `dirfd`-anchored `O_NOFOLLOW`, `S_ISREG`, and single-link (`st_nlink == 1`) checks during normal operation.

## Related documentation

- [Configuration storage integrity and ABI 15 enforcement](storage_integrity.md) for CRC32 framing, `.acl.json` atomic replacement, and `flock(2)` cleanup rules.
- [Storage exhaustion, inode limits, and persistence diagnostics](storage_exhaustion.md) for isolated configuration write failure diagnostics.
- [Shared storage recovery and log loss accounting](shared_storage_recovery.md) for behavior when disjoint paths share one filesystem volume.
- [Asynchronous logging](async_logging.md) for log rotation and archive naming.
- [Crash recovery](crash_recovery.md) for BPF pin directory lifetime across daemon restarts.
- [Control plane architecture](../../architecture/control_plane.md) for daemon startup sequencing.

## Technical references

- [Linux `open(2)` and `openat(2)` manual page](https://man7.org/linux/man-pages/man2/open.2.html) for `O_NOFOLLOW` leaf-only semantics, truncation flags, and `dirfd`-relative traversal.
- [Linux `realpath(3)` manual page](https://man7.org/linux/man-pages/man3/realpath.3.html) for canonical parent resolution semantics.
- [Linux `unlink(2)` manual page](https://man7.org/linux/man-pages/man2/unlink.2.html) for open-descriptor lifetime after unlinking, which motivates rejecting log paths inside garbage-collected namespaces before opening them.
- [RFC 8342 §5](https://www.rfc-editor.org/rfc/rfc8342.html#section-5) for conceptual separation between configuration and operational datastores. Separating filesystem paths is a LAPIS implementation design rather than an RFC filesystem requirement.

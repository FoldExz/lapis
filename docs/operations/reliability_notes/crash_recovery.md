# Crash recovery and inline link adoption

**Document Type:** Explanation
**ABI Target:** LAPIS v5 (ABI 15)

## Purpose and scope

When the LAPIS daemon terminates abruptly (for example, after `SIGKILL`), two operational risks arise: process-owned XDP attachments disappear unless their `bpf_link` objects are pinned in `bpffs`, and in-flight configuration or history temporary files can remain on disk. LAPIS v5 addresses both through `bpffs` map and link pinning, strict startup binding validation, compare-and-replace link adoption, and lock-guarded cleanup of abandoned temporary files.

For detection of empty, truncated, or corrupted configuration files on these paths, see [Storage integrity](storage_integrity.md). For startup path collision checks, see [Storage namespaces](storage_namespaces.md).

## BPF pin namespaces and design foundations

LAPIS supports two standard `bpffs` pin namespaces under ABI 15:

- **Production default**: `/sys/fs/bpf/lapis` (`LAPIS_PIN_BASE` and `LAPIS_PIN_DIR` in `include/lapis/types.h`).
- **Local background launcher**: `/sys/fs/bpf/lapis/local-abi15` (default in `scripts/ops/start_local_background.sh`, overridable via `LAPIS_LOCAL_PIN_DIR`), isolating local development runs from production services.

When `--pin-dir` is configured, `claim_pin_dir()` verifies that the directory resides on `bpffs` (`BPF_FS_MAGIC`), opens it with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, and acquires a non-blocking exclusive `flock(2)`. Before reusing pinned maps under `<PIN_DIR>/maps/`, `reuse_pinned_maps()` validates `abi_meta` (`abi_version == 15`, `LAPIS_SCHEMA_HASH`, nonzero `instance_uuid`, and valid `active_gen_id`) and checks every pinnable map's type, key size, value size, `max_entries`, and flags. Per-instance runtime and scratch maps (`timer_ctl`, `events`, per-CPU scratch, per-window observers, and test hooks) always start fresh.

Design foundations:

- **BPF object lifetime**: Kernel BPF objects stay alive while at least one file descriptor or `bpffs` pin references them ([bpf(2)](https://man7.org/linux/man-pages/man2/bpf.2.html), [eBPF Docs: Object Pinning](https://docs.ebpf.io/linux/concepts/pinning/)). Pinning XDP and TCX links keeps dataplane filtering active while the daemon restarts.
- **Compare-and-replace adoption**: Link adoption uses `BPF_LINK_UPDATE` with `BPF_F_REPLACE` and `old_prog_fd` so a restarting daemon replaces only the exact program currently attached to the pinned link. Adoption adds zero lookups or instructions to the dataplane.
- **Confirmed-commit rollback**: Trial expiry and fallback selection follow the recovery goal of [RFC 6241 Section 8.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.4) without implementing NETCONF.
- **Crash consistency limits**: Process `SIGKILL` differs from sudden power loss or storage corruption. Directory `fsync(2)` ([fsync(2)](https://man7.org/linux/man-pages/man2/fsync.2.html)) and filesystem crash-consistency contracts ([LeBlanc et al., Chipmunk (EuroSys 2023)](https://www.cs.utexas.edu/~vijay/papers/chipmunk-eurosys23.pdf)) establish that process-restart recovery does not prove durability across power failure.

## Configuration selection after an abrupt stop

On restart, `init_generation()` reconciles the on-disk configuration against pinned `tx_ctrl` and `cfg_bundles` state:

| Crash point | Without `--pin-dir` | With `--pin-dir` on the same kernel |
| --- | --- | --- |
| During `COMMIT` journal write (before `ADMIN_ARM_TX`) | Loads previous confirmed policy from disk. | Loads previous confirmed policy. |
| During active `TX_PENDING` trial (before `CONFIRM`) | Loads previous confirmed policy from disk. | Expires `TX_PENDING` via `ADMIN_EXPIRE_TX` and selects `fallback_gen_id` (or passive fallback on an unconfirmed first attach). |
| After kernel accepts `ADMIN_CONFIRM_TX`, before running `.conf` `fsync` completes | Loads older running `.conf` from disk. | Detects `TX_CONFIRMED` with `active_gen_id` differing from disk `bundle_gen`, loads `.staging-<GEN>.conf` and `.staging-<GEN>.conf.acl.json`, and repairs the running `.conf` and missing history snapshot. |
| After running `.conf` rename, while history snapshot `fsync` is in flight | Loads new confirmed policy and repairs the missing history snapshot. | Loads new confirmed policy and repairs the missing history snapshot. |

The `OK confirmed persistence=pending` reply from `CONFIRM` does not guarantee that the new policy is on disk (see [Asynchronous confirmation persistence](async_confirmation.md)). Pinned maps strengthen same-kernel process recovery, but they do not replace file persistence across a reboot or power loss because `bpffs` is volatile.

## Startup ordering and pinned link adoption

Warm startup follows a strict ordering in `src/daemon/main.c` and `src/daemon/net/netif_xdp.c` so an invalid binding can never publish a startup override:

1. **Topology conflict check**: When `--pin-dir` is set for a non-standby launch, the daemon rejects startup if links from the opposite topology already exist (`inline_links/outside` when starting in `--host` mode, or `links/xdp` when starting in Inline mode).
2. **Pre-validation of pinned bindings**: Before `init_generation()` or any CLI startup override (`--enforce`, `--window-ms`, `--detection-mode`, `--macro-engine`, `--blind-egress`) runs, `validate_pinned_pair_binding()` verifies that existing pinned links match the requested interface names, `ifindex` values, currently attached program IDs, and XDP attach mode (Native or Generic). Swapped interface pairs, mismatched modes, foreign programs, or a single missing interface fail startup before any configuration state changes.
3. **Link publication on attach**: When attaching fresh interfaces with `--pin-dir`, Inline pins `outside`, `inside`, `egress_outside`, and `egress_inside` inside `inline_links_staging/` and atomically renames the directory to `inline_links/`. Host pins `xdp` and `egress` inside `links_staging/` and renames it to `links/`. Links are pinned before `confirm_attachment()` completes; if the daemon dies before confirming a first attach, the 30-second trial deadline still expires to the passive fallback (`F_PASSIVE`) so an unconfirmed first policy is never locked indefinitely.
4. **Link adoption on warm restart**: `recover_startup_attachment()` removes any leftover `*_staging` pin directories, checks that `links/` and `inline_links/` are not both present, verifies link type (`BPF_LINK_TYPE_XDP`), `ifindex`, attached `prog_id`, attach mode, and `running_cfg` interface identity (permitting unbound `outside_if`/`inside_if` only when recovering an expired passive first attach).
5. **Compare-and-replace update with rollback**: `recover_inline_links()` and `recover_host_links()` replace each XDP link's program via `bpf_link_update` (`BPF_F_REPLACE` with `old_prog_fd`), verify the updated pair (`check_xdp_pair`), and adopt pinned TCX egress links (or attach fresh egress links if none were pinned). If the second Inline XDP update, egress adoption, or bundle activation fails, the daemon attempts to restore already-updated XDP and TCX links to their prior programs while keeping the pins intact so filtering continues during retry.
6. **Timer start and override publication**: `activate_recovered_bundle()` starts the kernel timer and promotes any passive fallback before `commit_startup_override()` publishes explicit startup CLI flags.
7. **Normal detach and shutdown**: `DETACH` and graceful shutdown unlink `inline_links` (or `links`) and close link file descriptors while retaining pinned maps under `maps/` for subsequent warm restarts.

Updating two Inline XDP links is not a single cross-interface atomic syscall. A crash between updating the first and second link can leave an older and newer program running simultaneously against the same pinned policy maps; the next restart adopts both links onto the new program. Link persistence requires kernel `bpf_link` support; if `bpf_link` is unavailable when `--pin-dir` is requested, link pinning fails and attachment rolls back. Runs without `--pin-dir` remain process-scoped and detach on exit.

## Abandoned temporary file cleanup

Cleanup runs inside `claim_config_store()` (`src/daemon/config/cfg_store.c`) immediately after acquiring the exclusive non-blocking `flock(2)` on `<CONFIG>.lock` (verified as a regular file, single hard link, owned by `geteuid()`, mode `0600`) and before any background writer thread starts. A second process that fails to acquire the lock never touches files belonging to a live writer.

Cleanup matches only two namespaces:

- `<CONFIG_BASENAME>[.acl.json].tmp.<6_ALNUM>` in the configuration directory.
- `rev-<POSITIVE_INT>.conf[.acl.json].tmp.<6_ALNUM>` inside `<CONFIG>.history` (opened with `O_NOFOLLOW`).

Every candidate must be a regular file (`S_ISREG`), have a single hard link (`st_nlink == 1`), be owned by the daemon's effective UID, and not match the device and inode of any protected runtime path (event log, audit log, TC lease, or BPF object). Symlinks, hard links, files owned by other UIDs, final configuration files, and unrelated files are skipped. Any modified directory is synced with `fsync(2)`.

Cleanup errors log a startup warning without aborting startup. Cleanup acts only as garbage collection for unpublished temporary files; configuration recovery continues to rely on the validated running file, generation journals, and `tx_ctrl`.

## Recovery boundaries

Process crash recovery does not protect against sudden power loss, host reboot (which resets `bpffs`), storage media corruption, or manual deletion of `bpffs` pins by root. Event and audit records still queued in daemon memory are lost on `SIGKILL`; see [Asynchronous event and audit logging](async_logging.md), [Asynchronous commit preparation](async_commit.md), [Shared storage recovery](shared_storage_recovery.md), and the [LAPIS v5 control plane specification](../../architecture/control_plane.md) for related guarantees.

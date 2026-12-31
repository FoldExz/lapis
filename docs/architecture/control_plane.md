# LAPIS 0.x control plane specification

**Document Type:** Reference
**ABI Target:** LAPIS 0.x

> The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown here.

This document specifies the LAPIS 0.x (`lapis_run`) userspace control plane, including daemon startup modes, Unix domain socket framing, `SO_PEERCRED` role-based access control (RBAC), sealed `memfd` policy transfers, atomic A/B bank switching, RFC 6241 confirmed commits, storage namespaces, `boot_id` reconciliation, and WebUI installation.

For data-plane pipeline stages and host-mode protocol invariants, see the [LAPIS 0.x architecture specification](architecture_spec.md). For full `lapisctl` command tables and WebUI HTTP API endpoints, see the [CLI and HTTP API reference](../reference/cli_and_api.md). For interactive WebUI workflows, see the [WebUI operations guide](../operations/webui_guide.md).

## Daemon startup modes and CLI flags

`lapis_run` supports five invocation forms:

```bash
lapis_run --list-ifs [--json]
lapis_run <OBJ> --standby <LOG> [OPTIONS]
lapis_run <OBJ> <OUT_IF> <IN_IF> <LOG> [OPTIONS]
lapis_run <OBJ> --host <IFACE> <LOG> [OPTIONS]
lapis_run --cleanup-tc <LEASE>
```

- **Interface discovery (`--list-ifs`)**: Enumerates host network interfaces using RFC 8343 naming and exits without loading BPF programs. Add `--json` for machine-readable output.
- **Standby mode (`--standby`)**: Loads the BPF object, initializes maps and control socket, and waits for an operator `ATTACH` command before attaching to network interfaces.
- **Inline 2-NIC mode (`<OUT_IF> <IN_IF>`)**: Attaches XDP ingress and TC egress hooks to an outside/inside interface pair for bridge or router deployments.
- **Host 1-NIC mode (`--host <IFACE>`)**: Attaches XDP ingress and TC egress hooks to a single host interface and starts the `rtnetlink` local-address scope tracker. Unless `host-dnat` mode is enabled, IPv4 forwarding MUST be disabled on the host.
- **TC lease cleanup (`--cleanup-tc <LEASE>`)**: Removes orphaned TC egress filters recorded in `<LEASE>` (slot 0) and `<LEASE>.in` (slot 1) within the same network namespace.

### Configuration precedence and signal handling

Configuration values resolve in strict ascending precedence:

1. Compiled defaults (`observe` mode, `two-tier` detection mode, `r-plus` active macro engine, 1000 ms window, 2 ms settle window, default UDP service ports `53`, `9000`, `9001`, `9002` unless overridden by `LAPIS_UDP_ECHO_PORTS` or `LAPIS_DNS_PORT`).
2. Persisted running configuration file (`--config`), if present on disk.
3. Explicit CLI flags passed to `lapis_run`.

On `SIGINT` or `SIGTERM`, the daemon performs a clean detach, drains the telemetry ring buffer (bounded to 256 batches or a 2-second deadline), and joins worker threads within a 2-second budget before exiting. On `SIGHUP`, the daemon reopens telemetry and audit log files for log rotation.

### CLI options

| Flag | Default / Domain | Description |
| :--- | :--- | :--- |
| `--replace-log`, `--append-log` | Mutually exclusive | Replaces or appends to an existing `<LOG>` file. Direct-attach modes reject an existing log path unless you pass one of these flags. |
| `--enforce` | `observe` | Starts with packet enforcement enabled instead of `observe` mode. |
| `--require-native`, `--generic` | Auto (native with generic fallback) | Pins XDP attachment to native driver mode (`XDP_FLAGS_DRV_MODE`) or generic SKB mode (`XDP_FLAGS_SKB_MODE`). |
| `--seconds <N>` | Unlimited | Runs for `<N>` seconds and then exits cleanly. |
| `--detection-mode <MODE>` | `two-tier` (`macro-only`, `two-tier`, `shadow`) | Sets the v5 detection tiering mode. Also accepts the legacy CLI alias `--v5-mode`. |
| `--macro-engine <ENGINE>` | `r-plus` (engine R) | Selects the active macro-tier detector (`rule`/`r-plus`, `hst`, `loda`). See [Macro engine identifiers](#macro-engine-identifiers). |
| `--allow-supervised-engines` | Off | Benchmark opt-in unlocking supervised reference engines (`dt`, `rf`, `mlp`) via `parse_v5_macro_engine_ex(..., allow_supervised=1)`. Must not be enabled in production systemd units. |
| `--blind-egress` | Off | Disables egress-derived state tracking in Host mode. Automatically enabled if no egress BPF program is present or egress verification fails during link recovery. |
| `--window-ms <MS>` | `1000` (`100` to `60000`) | Sets the telemetry and detection window duration in milliseconds. |
| `--control-socket <PATH>` | `/run/lapis/lapisd.sock` | Path to the Unix domain control socket. |
| `--control-user <USER>` | Unset (root-only) | Non-zero system user granted `OPS`-tier socket access. Sets socket ownership to `root:<USER_GID>` with mode `0660` (otherwise `0600`). |
| `--config <PATH>` | `/run/lapis/lapisd.conf` | Base path for the persistent configuration namespace. Packaged systemd units use `/var/lib/lapis/config`. |
| `--audit <PATH>` | `/run/lapis/lapisd.audit` | Path to the JSONL audit log. |
| `--console-logs` | Off | Grants group read permissions on telemetry and audit logs for the WebUI console. |
| `--pin-dir <PATH>` | Unset | `bpffs` directory (verified against `BPF_FS_MAGIC`, `0xcafe4a11`) for pinned maps and BPF links. Packaged systemd units use `/sys/fs/bpf/lapis`. |
| `--oob-mode-switch` | Off | Requires `--control-user`. Allows out-of-band `COMMIT MODE observe\|enforce IF <GEN>` with a `WITH` envelope when the candidate is clean. |
| `--tc-clsact` | Off (prefers TCX) | Forces classic `clsact` TC egress attachment instead of Linux 6.6+ TCX links. |
| `--tc-lease <PATH>` | `/run/lapis/tc_lease.json` | Path to the TC egress lease file. |
| `--confirm-probe <IPV4:PORT>` | Unset | Enables the TCP confirmation probe listener for non-root confirmed commits. Rejects loopback (`127.0.0.0/8`). |
| `--confirm-probe-allow <CIDR>` | Unset | Repeatable (up to 16 entries, also accepts comma-separated CIDRs). Requires `--confirm-probe`. |
| `--tcp-observer-cgroup <PATH>` | Unset | Valid only with `--standby` or `--host`. Attaches `lapis_sockops` to the target cgroup v2 path via `BPF_CGROUP_SOCK_OPS`. |

### Macro engine identifiers

`lapis_run` advertises `rule|r-plus|hst|loda` for production use. By default, `parse_v5_macro_engine()` (`src/daemon/telemetry/daemon_state.c`) passes `allow_supervised = 0` and accepts only the three zero-dataset engines. When `--allow-supervised-engines` is passed for benchmarking, `parse_v5_macro_engine_ex(..., allow_supervised = 1)` additionally accepts the exact tokens `dt`, `rf`, and `mlp`:

| Engine | Advertised on production CLI | Accepted parser tokens (`daemon_state.c`) |
| :--- | :--- | :--- |
| Engine R (`V4_ENG_R_PLUS`) | Yes (default) | `r-plus`, `rule`, `rule-based`, `lapis-r-plus` |
| `HST` (`V4_ENG_HST`) | Yes | `hst`, `v4a-hst` |
| `LODA` (`V4_ENG_LODA`) | Yes | `loda`, `v4a-loda` |
| `DT` (`V4_ENG_DT`) | Benchmark opt-in (`--allow-supervised-engines`) | `dt` only |
| `RF` (`V4_ENG_RF`) | Benchmark opt-in (`--allow-supervised-engines`) | `rf` only |
| `MLP` (`V4_ENG_MLP`) | Benchmark opt-in (`--allow-supervised-engines`) | `mlp` only |

The daemon sets `macro_eval_mask` to evaluate only the active macro engine (`1U << macro_active_eng`).

### Pinned link adoption and warm-start recovery

When `--pin-dir` is configured, `lapis_run` pins active BPF links under `<PIN_DIR>/links/` (`xdp`, `egress`) for Host mode or `<PIN_DIR>/inline_links/` (`outside`, `inside`, `egress_outside`, `egress_inside`) for Inline mode using atomic staging-directory renames (`links_staging`, `inline_links_staging`).

On restart, `recover_startup_attachment()` validates that pinned links match the configured topology, interface indices, and XDP attach mode, then atomically replaces the running BPF programs via `bpf_link_update()` with `BPF_F_REPLACE`. If the second update fails in Inline mode, the daemon restores the first link so pinned filters remain active without dropping traffic.

## Control socket, framing, and RBAC

The daemon exposes a line-oriented `AF_UNIX` `SOCK_STREAM` control plane. To avoid process-wide `umask` races and TOCTOU attacks, `lapis_run` binds the listener inside a private `0700` temporary directory (`.lapis-sXXXXXX/s`), sets socket ownership and permissions (`0660` with `--control-user`, or `0600` without it), and atomically moves it into place with `rename()`. A companion lock file (`<SOCKET>.lock`, regular file owned by `euid`, locked via `flock(LOCK_EX | LOCK_NB)`) prevents concurrent daemons from sharing a socket. The main loop checks the socket path every 1 second with `lstat()` and recreates the listener if it is unlinked.

### Wire framing, slot partitioning, and envelopes

- **Line and response limits**: Commands MUST NOT exceed `LAPIS_CTL_MAX_LINE` (`2048` bytes). Responses MUST NOT exceed `LAPIS_CTL_MAX_RESPONSE` (`32768` bytes). Responses are written non-blockingly (`MSG_DONTWAIT | MSG_NOSIGNAL`); slow readers that return `EAGAIN` are disconnected immediately to protect the event loop.
- **Peer slot partitioning**: The daemon supports up to `LAPIS_CONTROL_PEERS` (`8`) simultaneous connections, partitioned by RBAC tier to prevent lower-privilege clients from starving emergency recovery:
  - `RO` peers occupy slots `0` to `2` (maximum 3 concurrent peers, `2 s` idle timeout).
  - `OPS` peers occupy slots `0` to `5` (maximum 6 concurrent peers, `5 s` idle timeout).
  - `ADMIN` peers occupy slots `0` to `7` (2 exclusive slots reserved, `5 s` idle timeout).
- **Priority recovery dispatch**: `CONFIRM`, `ROLLBACK`, and `CANCEL-COMMIT` are dispatched at priority 1 ahead of queued standard commands.
- **Command envelopes**: Clients MAY prefix commands with `@actor=<NAME>` for audit attribution and `WITH <INSTANCE_HEX> <OP_HEX>` (two 32-character hexadecimal tokens) for replay-resistant daemon identity verification. The daemon compares `<INSTANCE_HEX>` against `daemon_instance` in constant time.

### Three-tier `SO_PEERCRED` RBAC

On every accepted connection, `lapis_run` authenticates the peer kernel credentials (`SO_PEERCRED` UID and GID) and resolves primary and supplementary group memberships via `getpwuid_r()` and `getgrouplist()` (up to 4096 groups). The daemon resolves and caches three RBAC group names once via `getgrnam_r()`: `lapis-admin`, `lapis-ops`, and `lapis-ro`.

| Tier | Qualification criteria | Permitted commands |
| :--- | :--- | :--- |
| `ADMIN` | `uid == 0` OR member of `lapis-admin` | All commands, including `DETACH`, `SET management ...`, `SET restore ...`, `SET acl clear`, `SET mode observe`, bare `COMMIT MODE observe` (and `COMMIT MODE observe IF <GEN> PERSIST <ID>`), `SET ip protected ...`, `SET ip gateway ...`, `DELETE-REVISION ...`, `DISCARD` (unconditionally `ADMIN`), `UNLOCK --discard-dirty`, `BLOCK* --permanent`, `GET [candidate-]acl-policy file=...`, and file-path `SET acl policy-json <PATH>`. |
| `OPS` | `--control-user` UID OR member of `lapis-ops` | Standard configuration mutations (`SET`, `STAGE`), transactional lifecycle (`LOCK`, `UNLOCK`, `COMMIT`, `CONFIRM`, `ROLLBACK`, `CANCEL-COMMIT`), `ATTACH`, timed `BLOCK`/`UNBLOCK`, `PROBE enable\|disable`, `GET confirm-probe`, and sealed `SET acl policy-json memfd`. |
| `RO` | Member of `lapis-ro` | Read-only inspection: `STATUS`, `GET ...` (excluding `GET confirm-probe` and `GET [candidate-]acl-policy file=...`), `REVISIONS`, `ACTOR <NAME>`, `VALIDATE`, and `PROBE status`. `GET running` redacts `persist_id` as `<redacted>` for `RO` peers. |
| `NONE` | No matching UID or RBAC group | Connection rejected at `accept4()` and recorded in the audit log (`control-access`, `denied`). |

### Separation between RBAC groups and `sysusers` file groups

The packaged `deploy/sysusers/lapis.conf` file provisions only service identities and filesystem/socket access groups:

- System users: `lapis-webui` and `lapis-exporter`.
- System groups: `lapis-audit` (audit log file group; `lapisd.service` runs with `Group=lapis-audit`) and `lapis-ctl` (control socket supplementary group; `lapisd.service` runs with `SupplementaryGroups=lapis-ctl`).

`lapis-audit` and `lapis-ctl` govern filesystem and log access only. Membership in `lapis-audit` or `lapis-ctl` MUST NOT be treated as granting any `SO_PEERCRED` RBAC tier inside `lapis_run`. Conversely, `deploy/sysusers/lapis.conf` does not create `lapis-admin`, `lapis-ops`, or `lapis-ro`. To delegate CLI access beyond `root` and `--control-user lapis-webui`, you MUST create the corresponding RBAC group on the host, add the operator account to that group, and grant the account filesystem access to the control socket.

## Sealed memfd bulk transfer protocol

Programmable ACL policies in JSON format routinely exceed `LAPIS_CTL_MAX_LINE` (`2048` bytes) and `LAPIS_CTL_BULK_THRESHOLD` (`32768` bytes). Rather than reading arbitrary host filesystem paths on behalf of non-root callers, `lapis_run` accepts bulk JSON payloads over `SCM_RIGHTS` file descriptor passing using sealed memory files (`memfd_create()`):

1. The client creates an anonymous `memfd` with `MFD_CLOEXEC | MFD_ALLOW_SEALING`, writes the complete ACL JSON payload, and seals the descriptor with all four mandatory seals: `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`.
2. The client sends `SET acl policy-json memfd\n` over the control socket with the sealed file descriptor attached in an `SCM_RIGHTS` ancillary message.
3. The daemon receives the descriptor with `recvmsg(..., MSG_DONTWAIT | MSG_CMSG_CLOEXEC)`. If `MSG_CTRUNC` is set, the daemon drops the transfer; any extra attached file descriptors are closed immediately.
4. `ctl_read_sealed_bulk_fd()` enforces all of the following invariants before parsing:
   - `fstat()` MUST confirm a regular file (`S_ISREG`) with size `0 < st_size <= LAPIS_CTL_MAX_BULK_BYTES` (`4 MiB`, `4194304` bytes).
   - `fcntl(fd, F_GET_SEALS)` MUST report all four seals (`F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE`) to prevent post-send mutation.
   - The daemon reads bytes from offset 0 using `pread()` so the sender cannot race a shared file offset.
5. The daemon parses the JSON with `acl_policy_from_json()` and dry-compiles it with `acl_compile()` before replacing `candidate_acl_policy`.

Because the daemon never opens a caller-supplied path, `SET acl policy-json memfd` is permitted at `OPS` tier, whereas `SET acl policy-json <PATH>` requires `ADMIN` tier.

## Atomic A/B bank switching and kernel synchronization

LAPIS 0.x publishes configuration and programmable ACL updates locklessly across a two-slot A/B bank (`LAPIS_BUNDLE_SLOTS = 2`) so XDP ingress and TC egress packet processors never observe torn state.

### LAPIS 0.x control-plane data structures

| Structure | Exact size (bytes) | Role |
| :--- | :--- | :--- |
| `struct lapis_cfg` | `7712` | Core daemon and data-plane configuration block. |
| `struct lapis_gen_bundle` | `7728` | One generation slot in `cfg_bundles[2]` (`lapis_cfg` plus generation metadata). |
| `struct lapis_tx_ctrl` | `64` | Atomic transaction router and trial deadline state. |
| `struct lapis_runtime_meta` | `40` | Pinned dataplane schema version (`LAPIS_SCHEMA_VERSION = 1`), `LAPIS_SCHEMA_HASH`, and confirmed `active_gen_id` metadata. |
| `struct lapis_ops_block_ctrl` | `1040` | Operational prefix blocklist controller (`LAPIS_PREFIX_BLOCK_MAX = 32` entries). |
| `struct lapis_ops_block_key` | `24` | Key for unified operational blocklist (`LAPIS_OPS_BLOCK_MAX = 69760`: `65536` IPv4 + `4096` IPv6 + `128` ports). |
| `struct lapis_ops_block_val` | `32` | Value for operational blocklist entries (TTL, reason, `created_gen_id`). |
| `struct lapis_ops_prefix_ent` | `32` | Single IPv4 or IPv6 CIDR entry inside `lapis_ops_block_ctrl`. |

Legacy permanent blocks are capped at `LAPIS_ACL_MAX = 32` entries per policy.

### Transaction routing and `lapis_admin` commands

Data-plane programs read a single 64-bit packed routing word `tx_ctrl.route`:

```text
route = (gen << 5) | ((first & 1) << 4) | ((state & 3) << 2) | (slot & 3)
```

- `slot` (`bits 0..1`): Active bank index (`0` or `1`).
- `state` (`bits 2..3`): `TX_CONFIRMED = 1`, `TX_PENDING = 2`, or `TX_EXPIRED = 3`.
- `first` (`bit 4`): First-attachment flag for standby-to-attached transitions.
- `gen` (`bits 5..63`): Monotonic microsecond generation identifier (up to `LAPIS_GEN_MAX = (~0ULL >> 5)`).

Userspace transitions `tx_ctrl` exclusively by invoking the `lapis_admin` BPF program through `BPF_PROG_TEST_RUN` with one of six `enum lapis_admin_cmd` values:

1. `ADMIN_TIMER_START = 1`: Starts the per-window kernel timer.
2. `ADMIN_TIMER_STOP = 2`: Stops the kernel timer on detach.
3. `ADMIN_ARM_TX = 3`: Publishes a staged slot as `TX_PENDING` with `tx_id = gen_id` and a `CLOCK_BOOTTIME` expiry deadline (`deadline_boot_ns`).
4. `ADMIN_CONFIRM_TX = 4`: Transitions `TX_PENDING` to `TX_CONFIRMED` and promotes the active slot to `fallback_slot`.
5. `ADMIN_EXPIRE_TX = 5`: Reverts `TX_PENDING` to `fallback_slot` (`TX_EXPIRED`).
6. `ADMIN_EXTEND_TX = 6`: Atomically extends `deadline_boot_ns` in-place under `tx->lock` while `tx->state == TX_PENDING` (CAS-checked against `tx_id` and the expected prior deadline in `req->gen_id`), preserving both `cur_slot` and `fallback_slot` with zero fallback exposure.

### Bank-switch sequence and 20 ms RCU cooldown

Before writing to the inactive (excluded) bank while XDP is attached, `sync_excluded_slot()` MUST enforce a `20 ms` RCU cooldown (`LAPIS_RCU_COOLDOWN_NS = 20000000` nanoseconds) measured from `g_last_switch_mono_ns` (updated on every `ADMIN_ARM_TX`, `ADMIN_CONFIRM_TX`, `ADMIN_EXPIRE_TX`, and bootstrap) via `nanosleep()`, followed by `membarrier(MEMBARRIER_CMD_GLOBAL)`. Because `MEMBARRIER_CMD_GLOBAL` synchronizes userspace threads and does not guarantee completion of kernel XDP/TC softirq RCU read-side critical sections, the daemon always honors the full `20 ms` wall-time cooldown before mutating the excluded slot.

The full bank-switch sequence runs as follows:

1. **Validate**: Run `validate_config()`, `acl_validate_policy_rules()`, `acl_validate_antilockout()`, and management/probe conflict checks against the candidate.
2. **Allocate generation**: Assign a unique, monotonically increasing microsecond `gen_id` from `CLOCK_REALTIME`.
3. **Journal staging files**: Write `<CONFIG>.staging-<GEN>.conf` and `<CONFIG>.staging-<GEN>.conf.acl.json`, `fsync()` both files, and `fsync()` the parent directory.
4. **Cooldown and stage inactive bank**: Wait out the `20 ms` RCU cooldown, populate the excluded slot in `cfg_bundles[2]` and `policy_maps`, stage programmable ACL maps via `acl_writer_stage_slot()` (writing mmapable `acl_bmp_pool`/`acl_meters`, swapping inner map FDs in `ARRAY_OF_MAPS` tables `acl_lpm_v4_slots`, `acl_lpm_v6_slots`, `acl_ep_v4_slots`, `acl_ep_v6_slots`, and `acl_tss_slots` for kernel RCU auto-free, scrubbing inactive `acl_bind_map`, `acl_tuples`, `acl_complex_rules`, `acl_ext_match`, and per-CPU `acl_stats`, and replaying live dynamic endpoint sessions plus the active schedule bitmask), and reconcile `svc_policy`.
5. **Arm transaction**: Issue `ADMIN_ARM_TX` with `gen_id`, target `slot`, and `deadline_boot_ns = boot_ns() + seconds * 10^9`.
6. **Confirm or expire**:
   - On `CONFIRM`, issue `ADMIN_CONFIRM_TX`.
   - On `ROLLBACK`, `CANCEL-COMMIT`, or timer expiry, issue `ADMIN_EXPIRE_TX`. Even if the userspace daemon hangs or crashes, the XDP data plane compares `CLOCK_BOOTTIME` directly against `deadline_boot_ns`, autonomously reverts to `fallback_slot`, and ignores any auto-block entries stamped with `created_gen_id == rejected_gen_id`.

## Transactional configuration and confirmed commit

LAPIS implements an RFC 6241-inspired candidate/running datastore with explicit candidate locking and confirmed commits.

### Candidate locking

An `OPS` or `ADMIN` peer MAY acquire an exclusive candidate lock before staging edits:

```text
LOCK [ttl=<1..3600>]
UNLOCK [--discard-dirty]
```

- The default lock TTL is `300` seconds.
- Locks bind to the caller's `SO_PEERCRED` UID, PID, control session ID, and `@actor` label (RFC 6241 Section 7.5).
- Acquiring a lock requires a clean candidate datastore.
- The lock is frozen during asynchronous commit preparation and automatically releases (discarding uncommitted candidate edits) on TTL expiry or peer disconnect.
- `UNLOCK --discard-dirty` unconditionally requires `ADMIN` tier.

### Confirmed-commit lifecycle (RFC 6241 Section 8.4)

All live configuration changes use `COMMIT`:

```text
COMMIT [seconds] [IF <GEN>] [PERSIST [<ID>]] [persist-id=<ID>] [LABEL <TEXT>]
```

- **Default and maximum trial window**: `LAPIS_CTL_DEFAULT_CONFIRM_S = 30` seconds; maximum `3600` seconds.
- **Asynchronous preparation**: `COMMIT` spawns a `commit_writer` worker thread (with a `60`-second preparation timeout) and returns immediately with `OK preparing-commit [persist_id=<ID>]`. Clients MUST poll `GET running` until `pending_confirm=1` before running reachability probes or issuing `CONFIRM`. While `commit_preparing=1`, mutating candidate commands and `SET acl ep-session` are rejected (`src/daemon/ctl/ctl_set.c`).
- **Session-bound versus persistent commits (RFC 6241 Section 8.4.1)**:
  - Without `PERSIST`, the trial commit is bound to the originating control socket session and automatically rolls back if that session disconnects before confirmation.
  - With `PERSIST [<ID>]`, the trial decouples from the originating session. If `<ID>` is omitted, the daemon generates `p-<24-HEX>` via `getrandom()`. Explicit IDs MUST be 1 to 32 characters from `[0-9A-Za-z._-]`. Subsequent `CONFIRM`, `ROLLBACK`, and `CANCEL-COMMIT` commands MUST supply the matching `PERSIST <ID>` or `persist-id=<ID>` token (verified in constant time).
- **Follow-up confirmed commits**: Issuing a new `COMMIT [seconds] persist-id=<ID>` with a clean candidate while a persistent trial is active atomically extends the active trial deadline in-place via `ADMIN_EXTEND_TX` while preserving `cur_slot`, `rollback_cfg`, and `fallback_slot` without exposing the fallback policy. Because the dataplane uses two bundle slots (active + fallback), replacing the trial policy requires an explicit `ROLLBACK` or `CANCEL-COMMIT` before staging and committing the replacement candidate.
- **Asynchronous confirmation persistence**: `CONFIRM` immediately arms `ADMIN_CONFIRM_TX` in the kernel and returns `OK confirmed persistence=pending` while `confirmation_writer` atomically writes the running `.conf`, `.acl.json`, and revision history snapshot to disk and updates `runtime_meta.active_gen_id`. Clients waiting for durable storage completion MUST poll until `pending_confirm=0`.
- **Out-of-band mode switch**: When `lapis_run` starts with both `--oob-mode-switch` and `--control-user`, a trusted caller with a `WITH <INSTANCE_HEX> <OP_HEX>` envelope and a clean candidate MAY issue `COMMIT MODE observe|enforce IF <GEN>` directly (`direct_mode`; bare `COMMIT MODE observe` and `PERSIST` still require `ADMIN` tier).

### TCP confirmation probe and anti-lockout guard

When XDP is attached and `--confirm-probe <IPV4:PORT>` is configured, non-root peers MUST prove live data-plane reachability before `CONFIRM` succeeds (root CLI sessions MAY confirm directly):

1. The probe address MUST be a non-loopback IPv4 address (`127.0.0.0/8` is rejected).
2. Allowed client CIDRs come from `--confirm-probe-allow` (up to 16 CIDRs). If omitted, the daemon falls back to the candidate's `mgmt.src/32` address; if neither is configured, the trial fails with `EACCES`.
3. During the trial window only, the daemon binds a TCP listener to the ingress interface using `SO_BINDTOIFINDEX` and generates a 16-byte random token (32 lowercase hexadecimal characters) via `getrandom()`.
4. An `OPS` or `ADMIN` client retrieves the active token with `GET confirm-probe` and sends `<32_HEX_TOKEN>\n` to `<IPV4:PORT>`.
5. The listener enforces up to `16` concurrent peers (`LAPIS_CONFIRM_PEERS`), at most `1` connection per source IP, and a `250 ms` per-connection deadline. On a constant-time token match, it replies `OK\n`, marks the trial `verified=1`, zeroes the token with `explicit_bzero()`, and closes the listener.

To prevent operators from locking themselves out during a trial or normal operation, the anti-lockout guard (`ctl_sync_confirm_probe_guard()`, `acl_validate_antilockout()`) rejects manual blocks, permanent blocks, and programmable ACL drop rules that cover `mgmt.src`, the active management TCP flow, or the confirmation probe endpoint and allowlist.

## Storage namespace layout and boot reconciliation

Packaged deployments store persistent state under `/var/lib/lapis/config` (configured in `deploy/systemd/lapisd.service` and installed by `Makefile`). When you invoke `lapis_run` manually without `--config`, the daemon defaults to `/run/lapis/lapisd.conf` (or `/run/lapis/lapisd-production.conf` in builds without proposal extensions).

### Namespace files and path isolation

Every file in a configuration namespace derives from the `<CONFIG>` base path:

| Path pattern | Purpose |
| :--- | :--- |
| `<CONFIG>` | Running framed `.conf` record. |
| `<CONFIG>.acl.json` | Companion programmable ACL JSON policy, updated atomically alongside `<CONFIG>` with hardlink backup rollback if the second `renameat()` fails. |
| `<CONFIG>.lock` | Mode `0600` regular file (`euid`-owned, link count 1) locked with `flock(LOCK_EX \| LOCK_NB)`. |
| `<CONFIG>.staging-<GEN>.conf`, `<CONFIG>.staging-<GEN>.conf.acl.json` | Per-generation staging journal written before `ADMIN_ARM_TX`; pruned once unreferenced by disk, running state, or `tx_ctrl`. |
| `<CONFIG>.tmp.<6_ALNUM>` | Atomic write temporary files; abandoned leftovers are cleaned on startup under `.lock`. |
| `<CONFIG>.history/rev-<N>.conf`, `rev-<N>.conf.acl.json` | Branching revision snapshots recording `parent_rev`, `tree_id`, and `label`. The running revision, draft base, and newest snapshot are protected from deletion. |

`storage_paths.c` walks every path component with `O_NOFOLLOW`, rejecting parent, leaf, or dangling symlinks, and verifies that no two operational paths (BPF object, telemetry log and `.lapis-1..N` archives, audit log and archives, config namespace, control socket and `.lock`, TC lease and `.lock`, and `--pin-dir`) overlap or share an inode.

### Framed CRC32 v2 record format

Every persisted `.conf` file uses storage format v2:

```text
storage_format=2
<KEY>=<VALUE>
...
record_crc32=<8_HEX_CHARS>
```

Records MUST NOT exceed `1 MiB` (`CONFIG_RECORD_MAX`) and MUST NOT contain embedded NUL bytes. The `record_crc32` trailer stores the zlib CRC32 checksum computed over the exact header and body bytes preceding it. Unframed legacy configuration files are rejected at startup unless `LAPIS_ALLOW_LEGACY_CONFIG=1` is set in the environment.

### `boot_id` reconciliation and crash recovery

At startup, `lapis_run` reads the 36-character lowercase kernel boot UUID from `/proc/sys/kernel/random/boot_id` into `daemon_boot_id` and generates a 128-bit random `daemon_instance` identifier.

- **Reboot detection**: Every saved `.conf` file stores `saved_boot_id=<UUID>` and `saved_mono_ns=<NS>`. On load, if `saved_boot_id` differs from the current `daemon_boot_id`, the daemon discards `saved_mono_ns` (sets it to `0`) so monotonic timestamps from a previous boot are never compared against the new boot's `CLOCK_MONOTONIC`.
- **Console correlation**: Telemetry logs, audit logs, `GET identity`, and `GET kernel json` expose both `boot_id` and `instance_id` so the WebUI and history indexer detect host reboots and daemon restarts unambiguously.
- **Warm-start `tx_ctrl` reconciliation**: When starting with `--pin-dir`, `init_generation()` inspects the pinned `tx_ctrl` map:
  - If `tx_ctrl` is in `TX_PENDING`, the daemon expires the interrupted trial via `ADMIN_EXPIRE_TX`.
  - If `tx_ctrl` is `TX_CONFIRMED` with an `active_gen_id` that differs from the running disk record (indicating a crash between kernel `ADMIN_CONFIRM_TX` and disk rename), the daemon recovers the confirmed generation from `<CONFIG>.staging-<GEN>.conf` and its companion `.acl.json`, reconciles the running files on disk, and updates `runtime_meta.active_gen_id`.

## Systemd hardening and deployment units

`make install` installs five systemd units (`lapisd.service`, `lapis-webui.service`, `lapis-exporter.service`, `lapis-topology.socket`, and `lapis-topology@.service`); both `lapisd.service` and `lapis-webui.service` reference `Documentation=file:/usr/local/share/doc/lapis/control_plane.md`:

- **`lapisd.service`**: Runs as `User=root`, `Group=lapis-audit`, `SupplementaryGroups=lapis-ctl`, loading optional overrides from `/etc/lapis/lapisd.env`. Retains only `CAP_BPF`, `CAP_NET_ADMIN`, `CAP_PERFMON`, `CAP_CHOWN`, and `CAP_SYS_ADMIN` (required on Linux 6.8+ for `BPF_PROG_TEST_RUN` on `lapis_admin` and `BPF_MAP_GET_FD_BY_ID`). Sets `ProtectKernelTunables=no` with explicit `ReadOnlyPaths=/proc/sys /sys/kernel /sys/module` and `ReadWritePaths=/sys/fs/bpf`, preserves `/run/lapis` across restarts (`RuntimeDirectoryPreserve=restart`), and bounds resources to `MemoryMax=512M` and `TasksMax=32`.
- **`lapis-webui.service`**: Runs unprivileged as `User=lapis-webui`, `Group=lapis-webui`, `SupplementaryGroups=lapis-audit`, with optional `EnvironmentFile=-/etc/lapis/lapis-webui.env` (`$LAPIS_WEBUI_ARGS`), `TasksMax=48`, and an empty capability bounding set. Loads administrator credentials via `LoadCredential=admin:/etc/lapis/admin.json`, binds `127.0.0.1:8080`, connects to `/run/lapis/lapisd.sock`, enables `--secure-cookie`, stores its replay journal in `%S/lapis-webui/operations.sqlite3`, and applies cgroup v2 resource limits (`MemoryHigh=144M`, `MemoryMax=192M`, `CPUQuota=15%`, `Nice=15`, `OOMScoreAdjust=500`).

### Save a daemon startup topology

An Admin can select Host or Inline under **Network (`#network`) → Interfaces & Packet Path**. **Save & Restart Engine** activates the selection and checks the resulting packet path. **Save for Next Restart** only saves it. The browser displays saved settings and the active path separately. Use out-of-band access if restarting the engine could interrupt your management connection.

The host CLI reads and writes the same settings:

```bash
sudo lapisctl net topology show
sudo lapisctl net topology set inline ens18 ens20 --xdp-mode native --restart
sudo lapisctl net topology set host ens18 --xdp-mode auto --restart
```

Omit `--restart` to save only. After a CLI restart, use `net topology show` to verify which interfaces are active. The built-in Web CLI accepts the same commands with WebUI Admin authorization for writes.

The local `lapis-topology.socket` service validates the selected interfaces and atomically saves a root-owned startup override. The normal WebUI and CLI flows do not edit `/etc/lapis/lapisd.env`. The override supplies only the topology and XDP mode, and clears the host-only TCP observer during Inline startup. Systemd reads it after the original environment file. To recover the original host startup settings from the console, remove `/etc/lapis/lapisd-topology.env` and restart `lapisd.service`.

## WebUI installation and token setup

The LAPIS WebUI is a single-process Python 3 standard-library console installed at `/usr/local/share/lapis/lapis_webui.py`. Follow these steps to install LAPIS, initialize the administrator account, and optionally configure scoped Bearer tokens for automation.

### Connect a browser terminal for this deployment

The WebUI embeds a configured Linux terminal in a bottom panel for admins. It uses the same frontend for LAN, VPN, and Internet deployments. It does not open SSH ports or configure DNS, TLS, or gateway access. The browser connects to the terminal endpoint directly and must be able to reach it. Use a real browser terminal backed by SSH such as ttyd with OpenSSH.

The embedded terminal delegates browser clipboard permissions only to the configured terminal origin. In a terminal, `Ctrl+C` sends an interrupt; use `Ctrl+Shift+C` to copy selected text and `Ctrl+Shift+V` to paste, or use the terminal's context menu.

Set these values in a systemd override for `lapis-webui.service`, then reload systemd and restart the WebUI:

```ini
[Service]
Environment=LAPIS_BROWSER_SSH_URL=https://terminal.lapis.lan:9443/
Environment=LAPIS_BROWSER_SSH_NETWORK=local
```

| Where the browser connects from | Example terminal URL | Network setting |
| --- | --- | --- |
| The same computer in development | `http://127.0.0.1:9022/` while the WebUI is on `http://127.0.0.1:8080` | `loopback` |
| The LAN, an office network, or a VPN | `https://terminal.lapis.lan:9443/` | `local` |
| Outside the LAN without a VPN | `https://ssh.example.org/` behind an identity gateway | `public` |

Set a dedicated origin for the terminal, such as another DNS name or port. Use HTTPS with a certificate trusted by client browsers for LAN and Internet access. Plain HTTP is available only to a loopback terminal from a loopback WebUI in development. The local network setting delegates browser local network access to the terminal origin. The public setting needs no such permission.

Serve the WebUI over HTTPS through a reverse proxy that preserves the WebUI Host header. On the terminal origin, set a `Content-Security-Policy: frame-ancestors ...` header naming only the WebUI origin and forward WebSocket upgrades to the terminal service. Keep the raw terminal bridge on the server's loopback or another restricted interface. On a LAN, access the terminal from the intended network and authenticate via OpenSSH. On the Internet, use a gateway that authenticates users before forwarding both HTTP and WebSocket traffic, and retain SSH login. An HTTPS tunnel alone provides connectivity without user authorization.

Minimize keeps the SSH session alive, and Close ends the browser connection. If a gateway requires a top-level sign-in, use **Open terminal separately** to authenticate, then reopen the panel. The built-in LAPIS console is available independently for command previews.

### Run LAPIS commands remotely

The built-in Web CLI runs the installed `lapisctl` on the WebUI host. Enter commands such as `inspect status`, `net topology show` or `help net topology`. The transcript shows the process output and exit code. The authenticated WebUI role and command confirmation rules still apply, and commands run without an operating-system shell. For `inspect traffic detail` and `inspect latency detail`, use `--once` for the native text snapshot. With no `--once`, the browser continues with its live charts.

Unique command prefixes work as in the interactive LAPIS CLI. For example, `inspect traffi detail` opens the traffic view, and `inspect traffi ?` shows help for that command. Use **Tab** to complete the token at the cursor. If several choices match, cycle through them with **Tab** or the arrow keys and accept with **Enter**. Use `use inspect` to run verbs in the Inspect group, then `..` or `exit` to return to the main prompt. Each terminal tab keeps its own prompt, command group and output while the page is open. All tabs operate on the same daemon and shared configuration candidate.

### Install binaries, units, and system accounts

Build and install the daemon, `lapisctl`, BPF objects, WebUI assets, and systemd units, then create the `lapis-webui`, `lapis-exporter`, `lapis-audit`, and `lapis-ctl` accounts:

```bash
make
sudo make install
sudo systemd-sysusers /etc/sysusers.d/lapis.conf
sudo systemctl start lapis-topology.socket
```

### Initialize or reset the WebUI administrator account

Create `/etc/lapis` with restricted permissions and run `--init-admin` to create `/etc/lapis/admin.json` (interactive password prompt):

```bash
sudo install -d -m 0750 /etc/lapis
sudo python3 /usr/local/share/lapis/lapis_webui.py \
  --auth-file /etc/lapis/admin.json \
  --init-admin
```

To rotate or recover the primary administrator password later, run the same command with `--reset-admin`:

```bash
sudo python3 /usr/local/share/lapis/lapis_webui.py \
  --auth-file /etc/lapis/admin.json \
  --reset-admin
```

`lapis-webui.service` passes `/etc/lapis/admin.json` to the unprivileged `lapis-webui` process through systemd's `LoadCredential=admin:/etc/lapis/admin.json`, so the file can remain root-owned (`0600`).

### Configure scoped Bearer tokens and transport security

Browser logins use `HttpOnly; SameSite=Strict` session cookies with CSRF protection. Because `lapis-webui.service` enables `--secure-cookie` and binds `127.0.0.1:8080`, place a local HTTPS reverse proxy (or Tailscale Serve with `--trust-tailscale-serve`) in front of the listener.

For automation, CI pipelines, or monitoring clients that authenticate with `Authorization: Bearer <TOKEN>`, pass `--bearer-tokens-file <PATH>` to `lapis_webui.py` via a systemd drop-in override. Store only SHA-256 hashes of your tokens in that JSON file, never plaintext secrets.

### Enable and verify the services

Reload systemd, start both services, and verify their health:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now lapisd.service lapis-webui.service
sudo systemctl status lapisd.service lapis-webui.service
```

For reverse-proxy templates, Bearer token schema details, and WebUI workflow walkthroughs, see the [WebUI operations guide](../operations/webui_guide.md) and the [CLI and HTTP API reference](../reference/cli_and_api.md).

## Normative references

- **[RFC2119]** Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, March 1997.
- **[RFC6241]** Enns, R., Ed., Bjorklund, M., Ed., Schoenwaelder, J., Ed., and A. Bierman, Ed., "Network Configuration Protocol (NETCONF)", RFC 6241, June 2011.
- **[RFC8174]** Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174, May 2017.
- **[RFC8342]** Bjorklund, M., Schoenwaelder, J., Shafer, P., Watsen, K., and R. Wilton, "Network Management Datastore Architecture (NMDA)", RFC 8342, March 2018.
- **[RFC8343]** Bjorklund, M., "A YANG Data Model for Interface Management", RFC 8343, March 2018.

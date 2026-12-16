# LAPIS CLI and HTTP API reference

**Document Type:** Reference
**ABI Target:** LAPIS 0.x

This reference documents the complete `lapisctl` hierarchical command-line interface, the underlying Unix-domain socket wire protocol, and the canonical `/api/v1` HTTP API for LAPIS 0.x. For architectural internals of the transactional control plane, see [Control plane architecture](../architecture/control_plane.md). For browser workflows and deployment procedures, see [WebUI operations guide](../operations/webui_guide.md).

## Control-plane model and authorization

LAPIS separates configuration and runtime state into three Network Management Datastore Architecture (RFC 8342) datastores:

- `candidate`: Staged configuration draft edited by `ddos`, `acl`, and `net service` commands before validation and commit.
- `running`: Active persistent configuration committed to the dataplane and stored on disk as the last-known-good revision.
- `operational`: Live runtime kernel state, telemetry counters, dynamic blocks, live endpoint sessions (`acl ep-session`), and live schedule masks (`acl sched-mask`). Rolling back `running` preserves active `operational` entries.

Every Unix-socket command is authenticated by kernel `SO_PEERCRED` credentials and mapped to one of three authorization tiers:

| Tier | Typical local principal | Scope of access |
| :--- | :--- | :--- |
| `RO` | `lapis-ro` group or read-only user | Read-only inspection, validation, and telemetry queries. |
| `OPS` | `lapis-ops` group (including non-root `lapis-webui`) | Staged edits, `tx` commit lifecycle, live operational blocks, and interface attachment. |
| `ADMIN` | `uid == 0` (`root`) or `lapis-admin` group | Destructive or privileged actions: `net detach`, `acl clear`, `acl import-json`, `ddos management`, `ddos mode observe`, `ddos ip protected|gateway`, `tx discard` (unconditionally `ADMIN`), `tx unlock --discard-dirty`, `tx restore`, and `tx delete-revision`. |

## `lapisctl` CLI reference

The `lapisctl` binary provides a hierarchical `lapisctl <GROUP> <VERB>` interface, an interactive REPL (`lapisctl shell`), and backward-compatible pass-through for legacy flat wire commands.

In the interactive REPL, unambiguous prefixes can abbreviate groups, verbs, and subverbs. For `net topology set`, topology choices, `--xdp-mode`/`--restart`, and XDP mode values also accept unambiguous prefixes; interface names are passed literally. For example:

```text
lapis> n t se in ens18 ens20 --x a --r
```

### Global flags and environment variables

Pass global flags before `<GROUP>` or append supported output flags (`--json`, `--format`, `--dry-run`, `--trace-wire`, `--redact`, `--canonical`, `--help`, `--help-json`) at the end of a hierarchical command. Use `--` to end option parsing.

| Flag | Argument | Default | Description |
| :--- | :--- | :--- | :--- |
| `--socket` | `<PATH>` | `/run/lapis/lapisd.sock` | Connects to a specific Unix-domain control socket path. |
| `--instance` | `<NAME>` | Unset | Selects `/run/lapis/<NAME>.sock`. `<NAME>` allows 1 to 64 characters in `[A-Za-z0-9_.-]` without `..`. |
| `--timeout` | `<MS>` | `5000` | Sets the socket read/write timeout in milliseconds (`1` to `60000`). |
| `--json` | None | Disabled | Emits structured JSON output (equivalent to `--format json`). Encodes 64-bit unsigned integers as decimal strings (RFC 7951). |
| `--format` | `text\|json\|jsonl` | `text` | Selects output encoding. Use `jsonl` for line-delimited streaming records such as `inspect acl logs`. |
| `--canonical` | None | Disabled | Implies `--format json` and wraps output in a deterministic RFC 8785 JCS envelope with `schema_version` and `config_sha256`. |
| `--dry-run` | None | Disabled | Translates the command locally and prints the wire command without contacting `lapisd`. |
| `--trace-wire` | None | Disabled | Prints the translated wire command to `stderr` before sending it. |
| `--redact` | None | Disabled | Replaces sensitive management fields (`mgmt_src`, `mgmt_dst`, `mgmt_port`, `mgmt_gcra`) with `[REDACTED]`. |
| `--actor` | `<USER>` | Unset | Sets the operator identity sent via `@actor=<USER>` for daemon audit logging. |
| `--help`, `-h` | None | Disabled | Prints usage help for the CLI or the specified `<GROUP>`/`<VERB>`. |
| `--help-json` | None | Disabled | Emits the declarative command registry metadata from `src/cli/cli_registry.h` as JSON. |

Environment variables respected by `lapisctl`:

- `LAPIS_INSTANCE`: Sets the default instance name (`/run/lapis/<NAME>.sock`) when `--socket` and `--instance` are not provided.
- `NO_COLOR`: Disables ANSI color output when set. Output is also uncolored when `stdout` is not a TTY; data writes to `stdout` and diagnostics write to `stderr`.
- `LAPIS_HISTFILE`: Overrides the interactive shell history file path (default `$HOME/.lapis_history`, mode `0600`, max `500` entries). Set `LAPIS_HISTFILE=/dev/null` to disable history persistence. Lines containing `management`, `mgmt_src`, `mgmt_dst`, `mgmt_port`, or `mgmt_gcra` are never saved to history.

All JSON and wire formatting uses the `C` locale for deterministic parsing across hosts.

### Exit codes

`lapisctl` returns deterministic POSIX exit codes defined in `src/cli/cli_registry.h`:

| Code | Constant | Meaning |
| :--- | :--- | :--- |
| `0` | `LAPIS_EXIT_OK` | Command succeeded. |
| `1` | `LAPIS_EXIT_DAEMON_ERR` | Daemon returned a runtime error or an unexpected response format. |
| `2` | `LAPIS_EXIT_SYNTAX_ERR` | Local syntax, argument validation, unsupported LAPIS 0.x command, or wire-length error. |
| `3` | `LAPIS_EXIT_TX_CONFLICT` | Transaction lock conflict, generation mismatch, or `VALIDATE` failure. |
| `4` | `LAPIS_EXIT_CONNECT_TIMEOUT` | Control socket missing, connection refused, or timeout expired. |
| `5` | `LAPIS_EXIT_PERM_DENIED` | Insufficient `SO_PEERCRED` privilege tier or socket permission denied. |

### Canonical JSON output (`--canonical`)

Passing `--canonical` emits a deterministic JSON document suitable for artifact verification and cross-host hashing (`src/cli/cli_canonical.h`). The outer envelope keys appear in strict RFC 8785 UTF-16 lexicographical order:

```json
{"config_sha256":"<64_CHAR_LOWERCASE_HEX>","payload":{},"schema_version":"lapis.v5.1"}
```

Canonicalization applies the following rules:

- `schema_version` is fixed to `"lapis.v5.1"`.
- `payload` is serialized using RFC 8785 JSON Canonicalization Scheme (JCS), with `config_sha256` computed as the FIPS 180-4 SHA-256 digest of the exact JCS bytes of `payload`.
- IPv6 addresses and prefixes are normalized to RFC 5952 form with host bits masked to zero.
- IPv4 CIDR prefixes have host bits masked to zero.
- MAC addresses are normalized to lowercase colon-separated hex (`xx:xx:xx:xx:xx:xx`).
- The canonicalizer rejects duplicate object keys, unescaped control characters, lone UTF-16 surrogates, overlong UTF-8 sequences, trailing garbage, and JSON nesting deeper than `32` levels.

### Atomic batch staging (`tx batch -`)

`lapisctl tx batch - [--gen <GENERATION>]` reads staged configuration commands from `stdin` and sends them as a single atomic `STAGE <GENERATION> <CMD1>|<CMD2>|...` wire transaction.

- Supported only in non-interactive mode (rejected inside `lapisctl shell`).
- Blank lines and `#` comment lines are skipped.
- Rejects NUL bytes, carriage returns (`\r`), and literal `|` separators with exit code `2`.
- Accepts only staged `SET` commands; rejects live-runtime commands (`acl ep-session`, `acl sched-mask`, `block *`) and bulk `memfd` commands (`acl import-json`).
- Enforces the `2048`-byte single-line `STAGE` wire limit.
- When `--gen` is omitted, `lapisctl` queries `GET running` to obtain the current `candidate_generation` automatically (under `--dry-run`, it substitutes generation `0`).

```bash
lapisctl tx batch - << 'EOF'
ddos mode enforce
ddos window-ms 1000
acl default-action ingress pre global permit-inspect
EOF
```

### Command group 1: `inspect`

All `inspect` subcommands are `read-only` and require `RO` privileges, except `inspect confirm-probe` which requires `OPS`.

| Subcommand | Syntax | Wire command | Notes |
| :--- | :--- | :--- | :--- |
| `status` | `inspect status` | `STATUS` | Returns daemon attachment, mode, generation, and traffic summary. |
| `kernel` | `inspect kernel` | `GET kernel json` | Returns BPF link IDs, program tags, parser depth limits, and offload/CPU state. |
| `config` | `inspect config [running\|candidate] [--redact]` | `GET running-config` / `GET config` | Defaults to `running`. Marked sensitive; supports `--redact`. |
| `diff` | `inspect diff [--source running] [--target candidate]` | `GET diff json` | Restricted in LAPIS 0.x to comparing `--source running --target candidate`; other combinations exit with code `2`. |
| `services` | `inspect services [running\|candidate]` | `GET services` / `GET candidate-services` | Defaults to `running`. |
| `interfaces` | `inspect interfaces` | `GET interfaces json` | Lists host network interfaces and attachment eligibility. |
| `traffic` | `inspect traffic [directional\|detail [--interval <MS>] [--once]]` | `GET traffic` / `GET directional-traffic` / `GET class-traffic` | Supports live polling with `detail`. |
| `latency` | `inspect latency [detail [--interval <MS>] [--once]]` | `GET latency` / `GET latency-history` | Reports per-stage XDP latency histograms. |
| `ddos` | `inspect ddos <status\|sources\|mode>` | `GET ddos-status` / `GET ddos-sources` / `GET mode` | Displays two-tier DDoS detector state, active sources, or per-class mode. |
| `blocks` | `inspect blocks [count]` | `GET blocked` / `GET blocked-count` | Lists active runtime blocks or returns the total count. |
| `revisions` | `inspect revisions [list \| show <REV> [services]]` | `GET revisions json` / `GET revision <REV>` / `GET revision-services <REV>` | Inspects saved configuration revision history. |
| `acl` | `inspect acl policy [running\|candidate\|effective\|--effective]` | `GET acl-policy json` / `GET candidate-acl-policy json` / `GET acl-policy effective json` | `--effective` includes NMDA `origin` and `apply_state`. |
| `acl` | `inspect acl stats [offset=<N> limit=<M>]` | `GET acl-stats [offset=<N> limit=<M>]` | Returns paginated per-rule hit/drop counters and `counter_epoch`. |
| `acl` | `inspect acl analyze [candidate\|running]` | `GET acl-analyze [candidate\|running]` | Detects inter-ACL shadowing, unreachable rules, and DNS fragmentation conflicts. |
| `acl` | `inspect acl logs [after_seq=<N> limit=<M>]` | `GET acl-logs [after_seq=<N> limit=<M>]` | Reads the daemon 4096-entry ACL log ring buffer with monotonic cursor (`next_seq`, `gap_detected`, `acl_log_dropped`). |
| `confirm-probe` | `inspect confirm-probe` | `GET confirm-probe` | Requires `OPS`. Reports TCP confirmation probe configuration and status. |
| `running` | `inspect running` | `GET running` | Returns authoritative `running_gen`, `candidate_generation`, and commit state. |
| `identity` | `inspect identity` | `GET identity` | Returns daemon `instance_id` and `boot_id`. |
| `tcp-observer` | `inspect tcp-observer` | `GET tcp-observer` | Returns SYN/ACK observer metrics. |
| `storage` | `inspect storage` | `GET storage json` | Returns revision store health and disk persistence metrics. |

### Command group 2: `ddos`

All `ddos` subcommands modify the `candidate` datastore (`staged` lifecycle). Every verb requires `OPS`, except `ddos management` (always `ADMIN`, sensitive), `ddos mode observe` (`ADMIN` enforced in `ctl_set.c`), and `ddos ip protected|gateway` (`ADMIN` enforced in `ctl_set.c`).

| Subcommand | Syntax | Wire command |
| :--- | :--- | :--- |
| `mode` | `ddos mode <observe\|enforce>` | `SET mode <MODE>` |
| `detection-mode` | `ddos detection-mode <macro-only\|two-tier\|shadow>` | `SET detection-mode <MODE>` |
| `macro-engine` | `ddos macro-engine <rule\|r-plus\|hst\|loda>` | `SET macro-engine <ENGINE>` |
| `rebaseline` | `ddos rebaseline` | `SET rebaseline` |
| `window-ms` | `ddos window-ms <100..60000>` | `SET window-ms <MS>` |
| `flag` | `ddos flag <challenge\|udp-defdrop\|drop-unsup\|strict-sockets\|host-dnat\|ipv6-guard\|ipv6-multicast\|blind-egress> <0\|1>` | `SET flag <NAME> <0\|1>` |
| `gcra` | `ddos gcra <TARGET> [<CLASS>] <RATE> <BURST>` | `SET gcra ...` |
| `floor` | `ddos floor <CLASS> <PPS>` | `SET floor <CLASS> <PPS>` |
| `reserve` | `ddos reserve <CLASS> <PPS>` | `SET reserve <CLASS> <PPS>` |
| `ttl` | `ddos ttl <verified\|block-min\|block-max\|probation\|micro-probation\|micro-block\|micro-ver-host> <SECONDS>` | `SET ttl <KEY> <SECONDS>` |
| `flow-idle` | `ddos flow-idle <SECONDS>` | `SET flow-idle <SECONDS>` |
| `settle-ms` | `ddos settle-ms <MS>` | `SET settle-ms <MS>` |
| `hh` | `ddos hh <CLASS> min <PKTS>` or `ddos hh mult <VALUE>` | `SET hh <CLASS> min <PKTS>` / `SET hh mult <VALUE>` |
| `escalate` | `ddos escalate <WINDOWS>` | `SET escalate <WINDOWS>` |
| `l3-scale` | `ddos l3-scale <normal\|suspect\|attack> <PERMILLE>` | `SET l3-scale <STATE> <PERMILLE>` |
| `overload` | `ddos overload <PPS> <FACTOR> \| off` | `SET overload ...` |
| `management` | `ddos management <SRC> <DST> <PORT> <PPS> <BURST> \| off` | `SET management ...` |
| `tcp-cps` | `ddos tcp-cps <DST> <PORT> <CPS> <BURST> \| <DST> <PORT> off` | `SET tcp-cps ...` |
| `ip` | `ddos ip <protected\|gateway\|outside-net\|outside-mask\|inside-net\|inside-mask> <IPV4>` | `SET ip <KEY> <IPV4>` |
| `allow` | `ddos allow <IDX> <NET> <MASK>` | `SET allow <IDX> <NET> <MASK>` |
| `refl-port` | `ddos refl-port <IDX> <PORT>` | `SET refl-port <IDX> <PORT>` |

For `ddos gcra`, class targets (`l1v`, `l1u`, `l2`, `l3`, `l4`) take `<CLASS>` in `{arp, icmp, tcp, udp, dns}`, while guard targets (`arp-known`, `dns-unmatched`, `icmp-error`, `icmp-unpaired`, `ipv4-frag`, `challenge`, `probation-rl`) omit `<CLASS>`.

### Command group 3: `acl`

Programmable ACL commands manage staged policy in `candidate` or live operational state (`ep-session`, `sched-mask`).

| Subcommand | Syntax | Lifecycle | Tier | Wire command |
| :--- | :--- | :--- | :--- | :--- |
| `rule` | `acl rule <add\|del> seq=<N> [dir=...] [stage=...] [if=...] [act=...] [match tokens...]` | `staged` | `OPS` | `SET acl rule <add\|delete> ...` |
| `default-action` | `acl default-action <DIR> <STAGE> <IF> <drop\|permit-inspect\|permit-bypass>` | `staged` | `OPS` | `SET acl def-action ...` |
| `frag-miss-action` | `acl frag-miss-action <DIR> <STAGE> <IF> <drop\|permit-inspect>` | `staged` | `OPS` | `SET acl frag-miss-action ...` |
| `static-block` | `acl static-block <add\|del> <SRC> <tcp\|udp\|tcp-udp\|icmp-echo> <DST> <PORTS\|any>` | `staged` | `OPS` | `SET block <add\|delete> ...` |
| `attach` | `acl attach <set\|del> dir=<ingress\|egress> hook=<xdp\|tc> stage=<pre\|post> if=<IF\|global> acls=<IDS> [global-first=0\|1] [def-act=...]` | `staged` | `OPS` | `SET acl attach <set\|del> ...` |
| `set` | `acl set <pfx4\|pfx6\|port\|proto> <add\|del\|clear> <0..63> [<VALS>...] [--cascade]` | `staged` | `OPS` | `SET acl set ...` |
| `aux` | `acl aux <mac-set\|icmp-tc\|ep-app> <add\|del> <0..63> <PARAMS...> [--cascade]` | `staged` | `OPS` | `SET acl aux ...` |
| `fqdn` | `acl fqdn <add\|del> <HOST> [pfx-set=<0..63>] [family=v4\|v6] [ttl=<S>] [--allow-private]` | `staged` | `OPS` | `SET acl fqdn <add\|del> ...` |
| `ep4` | `acl ep4 <add\|del> <CIDR> [ugrp=<MASK>] [dgrp=<MASK>] [ttl=<S>]` | `staged` | `OPS` | `SET acl ep4 <add\|del> ...` |
| `ep6` | `acl ep6 <add\|del> <CIDR> [ugrp=<MASK>] [dgrp=<MASK>] [ttl=<S>]` | `staged` | `OPS` | `SET acl ep6 <add\|del> ...` |
| `ep-session` | `acl ep-session <add\|del\|revoke> <IPV4>[/<PLEN>] [ugrp=<MASK>] [dgrp=<MASK>] [ttl=<S>]` | `live-runtime` | `OPS` | `SET acl ep-session ...` |
| `schedule` | `acl schedule <set\|del> <0..63> [days=<MASK>] [start=<HH:MM>] [end=<HH:MM>] [tz=UTC] [overnight=next-day] [name=<STR>]` | `staged` | `OPS` | `SET acl schedule <set\|del> ...` |
| `sched-mask` | `acl sched-mask <U64_MASK>` | `live-runtime` | `OPS` | `SET acl sched-mask <U64_MASK>` |
| `import-json` | `acl import-json <PATH>` | `staged` | `ADMIN` | `SET acl policy-json memfd` or `SET acl policy-json <PATH>` |
| `clear` | `acl clear` | `staged` | `ADMIN` | `SET acl clear` |

Important LAPIS 0.x constraints for `acl`:

- `acl parse-err-action` is **unsupported in LAPIS 0.x**. The dataplane does not provide a configurable parse-error action slot. Both `lapisctl acl parse-err-action` (`src/cli/lapisctl.c`) and the daemon wire parser (`SET acl parse-err-action` in `src/daemon/acl/acl_cli_parse.c`) fail closed with `parse-err-action: unsupported in dataplane` (exit code `2` in `lapisctl`).
- `acl static-block add|del` is the active interface for permanent staged block entries (`SET block add/delete` via `change_acl()` in `src/daemon/acl/acl_blocks.c`), mutating `candidate_cfg->acl[]`. These entries take effect only after `tx validate` and `tx commit`.
- `acl import-json <PATH>` transfers the JSON file over a sealed `memfd` via `SCM_RIGHTS` whenever the caller is non-root or the payload exceeds the inline bulk threshold (wire transport cap `LAPIS_CTL_MAX_BULK_BYTES = 4 MiB`; ACL JSON payload cap `LAPIS_ACL_JSON_MAX_BYTES = 2 MiB`).

### Command group 4: `net`

| Subcommand | Syntax | Lifecycle | Tier | Wire command |
| :--- | :--- | :--- | :--- | :--- |
| `attach` | `net attach <OUT_IF> [<IN_IF>] [--xdp-mode auto\|native\|generic]` | `live-runtime` | `OPS` | `ATTACH <OUT_IF> [<IN_IF>] [<MODE>]` |
| `detach` | `net detach` | `live-runtime` | `ADMIN` | `DETACH` |
| `service` | `net service <add\|del> <PARAMS...>` | `staged` | `OPS` | `SET service <add\|delete> ...` |
| `probe` | `net probe <enable\|disable\|status> [--interval <MS>] [--timeout <MS>]` | `live-runtime` | `OPS` | `PROBE <ACTION> ...` |
| `topology` | `net topology [show \| set <host\|inline> <OUT_IF> [<IN_IF>] [--xdp-mode auto\|native\|generic] [--restart]]` | `live-runtime` | `ADMIN` | Local topology helper (`lapis-topology@.service`) |

### Command group 5: `block`

All `block` subcommands operate directly on the `operational` datastore (`live-runtime` lifecycle, `OPS` tier) with bounded TTLs (`1` to `86400` seconds). The `--permanent` flag is rejected on `block add` and `block multi-add|multi-del` with exit code `2`; use `lapisctl acl static-block add|del` for staged permanent blocks.

| Subcommand | Syntax | Wire command | Status |
| :--- | :--- | :--- | :--- |
| `add` | `block add <IP> <icmp\|tcp\|udp\|dns\|all> [<TTL_S> \| --ttl <S>]` | `BLOCK <IP> <CLASS> [<TTL_S>]` | Active |
| `del` | `block del <IP> <icmp\|tcp\|udp\|dns\|all>` | `UNBLOCK <IP> <CLASS>` | Active |
| `v4-add` | `block v4-add <SRC\|any> <tcp\|udp\|tcp-udp\|icmp-echo> <DST> <PORT\|any> <TTL_S \| --ttl <S>>` | `BLOCK-IPV4 <SRC> <PROTO> <DST> <PORT> <TTL_S>` | Active |
| `v4-del` | `block v4-del <SRC\|any> <tcp\|udp\|tcp-udp\|icmp-echo> <DST> <PORT\|any>` | `UNBLOCK-IPV4 <SRC> <PROTO> <DST> <PORT>` | Active |
| `v6-add` | `block v6-add <IPV6[/64\|/128]> [<TTL_S> \| --ttl <S>]` | `BLOCK-IPV6 <IPV6> [<TTL_S>]` | Active |
| `v6-del` | `block v6-del <IPV6[/64\|/128]>` | `UNBLOCK-IPV6 <IPV6>` | Active |
| `multi-add` | `block multi-add <SRC> <PROTO> <DST> <PORTS\|any> <TTL_S \| --ttl <S>>` | `BLOCK-MULTI <SRC> <PROTO> <DST> <PORTS> <TTL_S>` | **Disabled in LAPIS 0.x** |
| `multi-del` | `block multi-del <SRC> <PROTO> <DST> <PORTS\|any>` | `UNBLOCK-MULTI <SRC> <PROTO> <DST> <PORTS>` | **Disabled in LAPIS 0.x** |

Distinction between disabled runtime `BLOCK-MULTI` and active permanent `SET block add/delete`:

- **Disabled runtime `BLOCK-MULTI` / `UNBLOCK-MULTI` (`src/daemon/acl/acl_blocks.c`)**: Calls `change_acl(..., permanent=0)`. Because the `multi_blocks` BPF map is disabled in LAPIS 0.x (`multi_blocks_fd < 0`), the daemon immediately returns `ERR block multi-add/multi-del is unavailable in LAPIS 0.x (multi_blocks map disabled); use acl rule add or block v4-add`.
- **Active permanent `SET block add/delete` (`src/daemon/acl/acl_blocks.c`)**: Exposed in the CLI as `lapisctl acl static-block add|del`, this path calls `change_acl(..., permanent=1)` and updates `candidate_cfg->acl[]`. It remains fully active in LAPIS 0.x and commits atomically with the rest of the candidate configuration.

### Command group 6: `tx`

The `tx` group implements RFC 6241-style candidate-to-running transactions with lease-based locking and confirmed commits.

| Subcommand | Syntax | Lifecycle | Tier | Wire command |
| :--- | :--- | :--- | :--- | :--- |
| `lock` | `tx lock [ttl=<S> \| --ttl <S>]` | `staged` | `OPS` | `LOCK [ttl=<1..3600>]` (default `300` s; rejects if candidate is dirty) |
| `unlock` | `tx unlock [--discard-dirty]` | `staged` | `OPS` (`ADMIN` for `--discard-dirty`) | `UNLOCK [--discard-dirty]` |
| `stage` | `tx stage <GEN> <SET_CMD1\|SET_CMD2...>` | `staged` | `OPS` | `STAGE <GEN> <CMDS>` |
| `validate` | `tx validate [IF <GEN>]` | `read-only` | `RO` | `VALIDATE [IF <GEN>]` |
| `commit` | `tx commit [--timeout <S>] [--label <TEXT>] [--persist [<ID>] \| --persist-id <ID>] [IF <GEN>]` | `live-runtime` | `OPS` | `COMMIT [<1..3600>] [IF <GEN>] [PERSIST [<ID>]] [LABEL <TEXT>]` |
| `confirm` | `tx confirm [--persist-id <ID> \| <ID>] [IF <GEN>]` | `live-runtime` | `OPS` | `CONFIRM [PERSIST <ID>] [IF <GEN>]` |
| `rollback` | `tx rollback [--persist-id <ID>] [IF <GEN>]` | `live-runtime` | `OPS` | `ROLLBACK [PERSIST <ID>] [IF <GEN>]` |
| `discard` | `tx discard [IF <GEN>]` | `staged` | `ADMIN` | `DISCARD [IF <GEN>]` |
| `restore` | `tx restore <REV>` | `staged` | `ADMIN` | `SET restore <REV>` |
| `cancel` | `tx cancel [--persist-id <ID>] [IF <GEN>]` | `live-runtime` | `OPS` | `CANCEL-COMMIT [PERSIST <ID>] [IF <GEN>]` |
| `delete-revision` | `tx delete-revision <REV> <GEN>` | `staged` | `ADMIN` | `DELETE-REVISION <REV> IF <GEN>` |
| `batch` | `tx batch - [--gen <GEN>]` | `staged` | `OPS` | `STAGE <GEN> <CMDS>` (reads `stdin`) |

### Command groups 7 and 8: `help` and `shell`

- `lapisctl help [<GROUP>] [<VERB>] [<SUBVERB>]` (`RO`, local): Displays syntax, lifecycle stage, and tier from `src/cli/cli_registry.h`. Use `--help-json` to export the full machine-readable command tree.
- `lapisctl shell` (`RO`, interactive): Starts a vendored `linenoise` REPL with neutral prompts (`lapis>`, `lapis/<GROUP>>`, and `[confirm!]` when a confirmed commit is awaiting confirmation). Built-in shell directives: `use <GROUP>` (enter context), `..` (return to root), `clear`, `?` (contextual help), and `exit` / `quit`. Unambiguous verb prefixes expand automatically.

## Legacy flat Unix-socket wire protocol

`lapisd` listens on `/run/lapis/lapisd.sock` (or `/run/lapis/<NAME>.sock`) and speaks a line-delimited ASCII protocol with a maximum line size of `LAPIS_CTL_MAX_LINE = 2048` bytes (`src/daemon/control.h`) and a maximum bulk `SCM_RIGHTS` `memfd` transport payload of `LAPIS_CTL_MAX_BULK_BYTES = 4 MiB` (`4194304` bytes; ACL JSON policy imports are further capped at `LAPIS_ACL_JSON_MAX_BYTES = 2 MiB` in `src/daemon/acl/acl_policy_json.h`). Both `lapisd` and `lapisctl` ignore `SIGPIPE` and use `MSG_NOSIGNAL`. Embedded `\r`, `\n`, and `\0` bytes inside a line are rejected.

For bulk `SCM_RIGHTS` transfers (`SET acl policy-json memfd`), `lapisd` verifies that the received descriptor is a regular file with `F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE` seals and size `<= 4 MiB`, reads into a private buffer, and closes all ancillary descriptors immediately.

### Wire prefix wrappers

Clients such as the WebUI backend can prepend correlation and actor headers before any flat command:

- `@actor=<USER> <CMD>`: Records the authenticated operator identity in the daemon audit log.
- `WITH <INSTANCE_ID> <OP_ID> <CMD>`: Attaches a daemon instance check and idempotency operation ID.
- `ACTOR <NAME>`: Sets the session operator identity for daemon audit logging (`RO`+ tier; replies `OK actor set`).

### Flat wire command catalog

| Handler module | Wire commands |
| :--- | :--- |
| `ctl_query.c` | `STATUS`, `GET status`, `GET kernel [json]`, `GET storage json`, `GET ddos-status` (`GET v5-status`), `GET ddos-sources` (`GET v5-sources`), `GET config`, `GET running-config`, `GET running`, `GET services`, `GET candidate-services`, `GET mode`, `GET tcp-observer`, `GET confirm-probe`, `GET identity`, `GET directional-traffic`, `GET traffic-history`, `GET latency`, `GET latency-history [<SOURCE>]`, `GET class-traffic`, `GET traffic`, `GET blocked-count`, `GET blocked`, `GET interfaces [json]`, `GET acl-stats [offset=<N> limit=<M>]`, `GET acl-policy json\|file=<PATH>\|effective json`, `GET candidate-acl-policy json\|file=<PATH>`, `GET acl-analyze [candidate\|running]`, `GET acl-logs [after_seq=<N>] [limit=<M>]`, `GET diff [json]`, `REVISIONS`, `GET revisions json`, `GET revision <REV>`, `GET revision-services <REV>` |
| `ctl_set.c` | `SET label`, `SET restore <REV>`, `SET block add\|delete ...` (active permanent staged block), `SET acl clear`, `SET acl rule add\|delete ...`, `SET acl def-action ...`, `SET acl frag-miss-action ...`, `SET acl parse-err-action ...` (unsupported in LAPIS 0.x; returns `ERR`), `SET acl set ...`, `SET acl aux ...`, `SET acl fqdn ...`, `SET acl schedule ...`, `SET acl attach ...`, `SET acl ep4\|ep6 ...`, `SET acl sched-mask <U64>`, `SET acl policy-json memfd\|<PATH>`, `SET acl ep-session ...`, `SET detection-mode\|v5-mode`, `SET macro-engine`, `SET rebaseline\|v5-rebaseline`, `SET mode`, `SET window-ms`, `SET flag`, `SET floor`, `SET overload`, `SET management`, `SET tcp-cps`, `SET gcra`, `SET reserve`, `SET ttl`, `SET flow-idle`, `SET settle-ms`, `SET hh`, `SET escalate`, `SET l3-scale`, `SET ip`, `SET allow`, `SET refl-port`, `SET service add\|delete ...` |
| `ctl_tx.c` | `LOCK [ttl=<1..3600>]`, `UNLOCK [--discard-dirty]`, `STAGE <GEN> <SET_CMD1\|...>`, `VALIDATE [IF <GEN>]`, `COMMIT [<S>] [IF <GEN>] [PERSIST [<ID>]] [persist-id=<ID>] [LABEL <TEXT>]`, `COMMIT MODE <observe\|enforce> [IF <GEN>]`, `CONFIRM [PERSIST <ID>\|persist-id=<ID>] [IF <GEN>]`, `ROLLBACK [PERSIST <ID>\|persist-id=<ID>] [IF <GEN>]`, `CANCEL-COMMIT [PERSIST <ID>\|persist-id=<ID>] [IF <GEN>]`, `DISCARD [IF <GEN>]`, `DELETE-REVISION <REV> [IF] <GEN>`, `ATTACH <OUT_IF> [<IN_IF>] [<MODE>] [strict-offload]`, `DETACH`, `PROBE <enable\|disable\|status> ...` |
| `ctl_blocks.c` | `BLOCK <IP> <CLASS> [<TTL_S>]`, `UNBLOCK <IP> <CLASS>`, `BLOCK-IPV4 ...`, `UNBLOCK-IPV4 ...`, `BLOCK-IPV6 <IPV6> [<TTL_S>]`, `UNBLOCK-IPV6 <IPV6>`, `BLOCK-MULTI ...` (disabled in LAPIS 0.x), `UNBLOCK-MULTI ...` (disabled in LAPIS 0.x) |

## HTTP API reference (`/api/v1`)

The WebUI backend (`src/webui/backend/lapis_webui.py` and `src/webui/backend/lapis_ui/`) serves the canonical HTTP/1.1 API at `/api/v1` alongside OpenMetrics at `/metrics`.

### Transport, limits, and security headers

- **Bind policy**: Defaults to `127.0.0.1:8080`. The server binds only to loopback addresses or RFC 6598 Tailscale CGNAT (`100.64.0.0/10`) addresses.
- **Allowed methods**: `GET`, `POST`, `PATCH`, and `OPTIONS`. Other methods (`PUT`, `DELETE`, `HEAD`) return `405 Method Not Allowed`.
- **Request limits**: `MAX_BODY_BYTES = 65536` (`413` if exceeded), `MAX_JSON_DEPTH = 16`, `MAX_PATCH_OPS = 256`, and strict unknown-field rejection (`422`).
- **Concurrency isolation**: `12` main request slots and `8` isolated Server-Sent Events (SSE) slots (`SSE_QUEUE_MAX = 64` frames, `SSE_POLL_INTERVAL = 1.5` seconds). SSE connections release their main slot immediately so streaming clients never block `/api/v1/health` or `rollback`. Exceeding the SSE quota returns `503` with `Retry-After: 2`.
- **Host and CORS protection**: Requests with an unrecognized `Host` header fail with `421 Misdirected Request`. Cross-origin requests are denied by default (`403 cors_denied`).
- **Security headers**: Responses include `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `X-Correlation-Id`. Configuration and review endpoints send `Cache-Control: no-store, no-transform`.

### Authentication and authorization

The API supports two primary authentication mechanisms plus two compatibility/proxy modes (`src/webui/backend/lapis_ui/auth.py`):

| Mechanism | Header or cookie | Roles and scopes | CSRF protection |
| :--- | :--- | :--- | :--- |
| Bearer token (RFC 6750) | `Authorization: Bearer <TOKEN>` | Configured via `--bearer-tokens-file` or `bearer_tokens` in `--auth-file` (stored as SHA-256 digests). Roles: `observer`, `operator`, `admin`. Scopes: `read`, `write`, `metrics`, `admin` (`admin` implies all scopes). | Stateless; exempt from cookie CSRF checks when no session cookie is sent. |
| Session cookie | `Cookie: lapis_session=<ID>` | Issued by `POST /api/v1/auth/login` (scrypt password verification, `n=32768, r=8, p=3`; `10` attempts per `60` s per peer; `3` concurrent scrypt workers). Cookie flags: `HttpOnly; SameSite=Strict; Path=/` (plus `Secure` with `--secure-cookie`). Absolute TTL: `28800` s (`8` h), idle timeout: `3600` s (`1` h, `SESSION_IDLE_SECONDS`), max `64` sessions per role and `8` per user. | Enforced on mutating requests via `Sec-Fetch-Site` (`same-origin` or `none`), same-origin `Origin`, or `X-Requested-With: lapis-webui`. |
| Legacy token header | `X-Lapis-Token: <TOKEN>` | Same role/scope resolution as Bearer tokens for backward compatibility. | Exempt when no session cookie is present. |
| Tailscale Serve headers | `Tailscale-User-Login`, `Tailscale-User-Role` | Enabled only with `--trust-tailscale-serve` (requires loopback bind and `--secure-cookie`). | Enforced when paired with browser sessions. |

### Wire conventions: RFC 9457, RFC 7951, `If-Match`, and `Idempotency-Key`

- **RFC 9457 Problem Details**: Every `4xx` and `5xx` error returns `Content-Type: application/problem+json; charset=utf-8` with sanitized details and no internal stack traces:

```json
{
  "ok": false,
  "type": "urn:lapis:problem:precondition_required",
  "title": "Precondition Required",
  "status": 428,
  "detail": "If-Match header with strong ETag is required.",
  "code": "precondition_required",
  "correlation_id": "9f8e7d6c5b4a3210",
  "error": "If-Match header with strong ETag is required."
}
```

- **RFC 7951 64-bit integer strings**: Unsigned 64-bit fields (packet/byte counters, `sched_mask`, `ugrp`, `dgrp`, `seq`, `after_seq`, `next_seq`, `acl_log_dropped`, `running_gen`, `candidate_gen`, `running_revision`) are serialized as decimal JSON strings to avoid IEEE 754 precision loss above $2^{53}-1$.
- **Strong `ETag` and `If-Match` preconditions**: `GET /api/v1/config`, `GET /api/v1/config/candidate`, `GET /api/v1/diff`, and `GET /api/v1/review` return a strong `ETag` formatted as `"<INSTANCE_ID>:<GENERATION>"`. Both `PATCH /api/v1/config/candidate` and `PATCH /api/v1/v5/config` require an exact `If-Match` header:
  - Missing `If-Match` returns `428 Precondition Required`.
  - Wildcard `*`, weak ETags (`W/"..."` or `w/"..."`), malformed values, or stale generations return `412 Precondition Failed` (stale responses include `current_etag`).
- **`Idempotency-Key` (RFC 9651) and operation journal**: `POST /api/v1/operations` accepts an `Idempotency-Key` header containing either an RFC 9651 quoted string or a bare token matching `[A-Za-z0-9_.:-]{1,128}`. The server derives a 32-character hex operation ID (or verifies it matches the body `id`) and persists operations in a SQLite WAL journal (`operations.sqlite3`, mode `0600`, retention capped at `10,000` operations or `30` days, `125,000` events, and `256 MiB`).
  - Replaying a completed key with an identical `(actor, payload_fingerprint)` returns `200 OK` (or `202 Accepted` with `Location` when state is `unknown`) and `"replayed": true`.
  - Replaying a key while still `pending` returns `409 Conflict` (`operation_in_flight`) with `Location` and `Retry-After: 2`.
  - Replaying a key whose previous execution was `rejected` returns `409 Conflict` (`operation_rejected`).
  - Reusing a key with a different payload returns `422 Unprocessable Entity` (`idempotency_payload_mismatch`).

### Public and authentication routes

| Method | Path | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/health` | Public | Lightweight liveness probe for the HTTP server. |
| `GET` | `/`, `/index.html`, `/admin`, `/favicon.ico` | Public | Serves static WebUI assets. |
| `POST` | `/api/v1/auth/login` | Public | Authenticates username/password and sets the `lapis_session` cookie. |
| `POST` | `/api/v1/auth/logout` | Authenticated | Revokes the active `lapis_session` cookie (requires an authenticated session or Bearer token). |

### Authenticated read routes (`GET`)

| Method | Path | Required scope / role | Query parameters and response notes |
| :--- | :--- | :--- | :--- |
| `GET` | `/metrics` | `metrics` or `read` | OpenMetrics 1.0.0 text exposition format for Prometheus scraping. |
| `GET` | `/api/v1/ready` | `read` | Readiness probe verifying `lapisd` socket reachability. |
| `GET` | `/api/v1/openapi.json` | `read` | OpenAPI 3.1.0 JSON specification for all 57 documented API paths (`/api/v1/*` and `/metrics`, 60 operations). |
| `GET` | `/api/v1/status` | `read` | Current daemon status, attachment state, and generations. |
| `GET` | `/api/v1/kernel` | `read` | BPF link IDs, program tags, parser limits, and offload status. |
| `GET` | `/api/v1/live` | `read` | Live traffic, latency, and active mitigation snapshot. |
| `GET` | `/api/v1/overview` | `read` | Combined dashboard overview payload. |
| `GET` | `/api/v1/links` | `read` | Interface link states and XDP attachment details. |
| `GET` | `/api/v1/readiness` | `read` | Dataplane readiness checks and preflight warnings. |
| `GET` | `/api/v1/threats` | `read` | Active DDoS source classifications and recent threat events. |
| `GET` | `/api/v1/events` | `read` | JSON poll by default; streams `text/event-stream` when `Accept: text/event-stream`, `?stream=1`, or `?format=sse`. Supports `Last-Event-ID` replay and `?oneshot=1`. |
| `GET` | `/api/v1/history` | `read` | Traffic and latency time-series history. |
| `GET` | `/api/v1/v5` | `read` | Two-tier v5 detector status, sources, and TCP observer stats. |
| `GET` | `/api/v1/storage` | `read` | Revision persistence storage diagnostics. |
| `GET` | `/api/v1/daemon` | `read` | Daemon process identity, socket status, and lifecycle availability. |
| `GET` | `/api/v1/interfaces` | `read` | Host network interface inventory. |
| `GET` | `/api/v1/services` | `read` | `?view=running\|candidate` (default `running`). |
| `GET` | `/api/v1/blocked` | `read` | Active runtime blocked entries. |
| `GET` | `/api/v1/mode` | `read` | Per-class protection mode status. |
| `GET` | `/api/v1/scaler` | `read` | Removed in `/api/v1`; returns `501 Not Implemented` with `Deprecation: true` and `Sunset` headers. |
| `GET` | `/api/v1/config` | `read` | Candidate configuration with strong `ETag` and optional `?redact=1`. |
| `GET` | `/api/v1/config/candidate` | `read` | Alias for candidate configuration with strong `ETag`. |
| `GET` | `/api/v1/config/running` | `read` | Active running configuration with optional `?redact=1`. |
| `GET` | `/api/v1/diff` | `read` | Authoritative `running` versus `candidate` diff with strong `ETag`. |
| `GET` | `/api/v1/review` | `read` | Consistent review bundle (`candidate`, `running`, `diff`, services, revisions) with strong `ETag`; returns `409 review_changed` if state shifts mid-read. |
| `GET` | `/api/v1/revisions` | `read` | Lists saved revisions; accepts `?rev=<N>` to inspect a single revision. |
| `GET` | `/api/v1/revisions/{rev}` | `read` | Returns metadata, config, and services for revision `<REV>`. |
| `GET` | `/api/v1/confirm-probe` | `operator` or `admin` | TCP confirmation probe status. |
| `GET` | `/api/v1/acl/policy` | `read` | `?view=running\|candidate\|effective` (default `running`). |
| `GET` | `/api/v1/acl/stats` | `read` | `?offset=<N>&limit=<1..4096>` (defaults `0`, `256`). |
| `GET` | `/api/v1/acl/logs` | `read` | `?after_seq=<U64>&limit=<1..500>` (defaults `0`, `100`). Uses daemon ring buffer with JSONL tail fallback. |
| `GET` | `/api/v1/acl/analyze` | `read` | `?view=candidate\|running` (default `candidate`). |
| `GET` | `/api/v1/operations` | `read` | Lists recent journaled operations. |
| `GET` | `/api/v1/operations/{id}` | `read` | Retrieves a single journaled operation by its 32-char hex ID. |
| `GET` | `/api/v1/auth/sessions` | `admin` + `admin` scope | Lists active browser cookie sessions (opaque SHA-256 digests). |
| `GET` | `/api/v1/audit` | `admin` + `admin` scope | Paginated/filtered daemon audit log (`limit`, `cursor`, `action`, `result`, `operation_id`, `since_ms`, `until_ms`, `format=json\|csv`). |
| `GET` | `/api/v1/history/latency` | `read` | Historical latency time-series from the telemetry/operations store. |
| `GET` | `/api/v1/history/benchmark-latency` | `read` | Historical benchmark latency series (when `--benchmark-history-dir` is configured). |
| `GET` | `/api/v1/daemon/startup-config` | `read` | Inspects daemon startup and topology configuration (`writable: true` only for `admin`). |
| `GET` | `/api/v1/latency` | `read` | Live XDP/passive latency histogram summary. |
| `GET` | `/api/v1/latency/history` | `read` | Short-term rolling latency history. |
| `GET` | `/api/v1/traffic/history` | `read` | Short-term rolling traffic rate history. |
| `GET` | `/api/v1/traffic/classes` | `read` | Per-protocol-class traffic breakdown (`arp`, `icmp`, `tcp`, `udp`, `dns`). |
| `GET` | `/api/v1/probe` | `read` | Application reachability probe report (when `--probe-report` is configured). |
| `GET` | `/api/v1/identity` | `read` | Daemon `instance_id` and `boot_id`. |
| `GET` | `/api/v1/browser-ssh` | `read` | Browser SSH terminal availability metadata (when `--browser-ssh-url` is configured). |
| `GET` | `/api/v1/cli/catalog` | `read` | Machine-readable Web CLI allowlisted command catalog. |
| `GET` | `/api/v1/cli/banner` | `read` | Startup status banner for the integrated Web CLI console. |
| `GET` | `/api/v1/cli/stream` | `read` | Dedicated SSE stream for live Web CLI TUI monitors (`inspect traffic detail`, `inspect latency detail`). |
| `GET` | `/terminal/ssh` | `admin` | Live non-OpenAPI route: browser SSH terminal proxy/redirect when `--browser-ssh-url` is configured. |

### Authenticated mutation and dry-run routes (`PATCH` and `POST`)

| Method | Path | Required scope / role | Content type and precondition | Description |
| :--- | :--- | :--- | :--- | :--- |
| `PATCH` | `/api/v1/config/candidate` | `write` (`operator` / `admin`) | `application/merge-patch+json` (RFC 7396) or `application/json-patch+json` (RFC 6902); requires `If-Match` | Unjournaled draft staging against `candidate`. Admin-only fields require `admin`. |
| `PATCH` | `/api/v1/v5/config` | `write` (`operator` / `admin`) | `application/merge-patch+json`; requires `If-Match` | Unjournaled staging for v5 detector settings. |
| `POST` | `/api/v1/blocks/preview` | `read` | `application/json` | Read-only dry-run normalization for IPv4 ingress block selectors (`ip`, `dst`, `protocol`, `dport`, `ports`, `ttl`). |
| `POST` | `/api/v1/operations` | `write` (`operator` / `admin`) | `application/json`; supports `Idempotency-Key` | Executes a journaled, idempotent control-plane operation. Returns `200 OK` for synchronous actions or `202 Accepted` with `Location: /api/v1/operations/{id}` for asynchronous actions (`commit`, `acl/commit`, uncertain delivery). |
| `POST` | `/api/v1/daemon/lifecycle` | `admin` + `admin` scope | `application/json` | Opt-in systemd lifecycle control (`start`, `stop`, `restart`). Disabled by default (`403 lifecycle_api_disabled`). |
| `POST` | `/api/v1/auth/sessions/revoke` | `admin` + `admin` scope | `application/json` | Revokes an active browser cookie session by opaque `id`. |
| `POST` | `/api/v1/daemon/startup-config` | `admin` + `admin` scope | `application/json` | Updates daemon startup and topology configuration via the topology helper. |
| `POST` | `/api/v1/cli/execute` | `read` / `write` / `admin` (per command) | `application/json` | Executes an allowlisted Web CLI command (or `--dry-run` preview) with `shell=False`. |
| `POST` | `/api/v1/lock` | `write` (`operator` / `admin`) | `application/json` | Live non-OpenAPI route: acquires candidate datastore lock (prefer `POST /api/v1/operations` with `action: "lock"`). |

### Journaled `POST /api/v1/operations` actions

Every `POST /api/v1/operations` request takes a JSON body with `action`, an operation `id` (32-character lowercase hex string, or an equivalent `Idempotency-Key` header), `arguments`, and (except for lifecycle actions) `instance` (the daemon's 32-character lowercase hex `instance_id` from `GET /api/v1/identity`):

```json
{
  "id": "fedcba9876543210fedcba9876543210",
  "action": "commit",
  "instance": "0123456789abcdef0123456789abcdef",
  "arguments": {
    "generation": "42",
    "seconds": 60,
    "label": "enable-acl-update"
  }
}
```

Supported `action` values and minimum roles:

- **Transaction lifecycle (`operator`)**: `stage`, `validate`, `commit`, `confirm`, `rollback`, `cancel-commit`, `lock`, `unlock` (`admin` when `discard_dirty: true`).
- **Admin transaction actions (`admin`)**: `discard`, `restore`, `revision-delete`.
- **ACL operations (`operator`)**: `acl/stage` (rejects live `ep-session` and `sched-mask` commands), `acl/validate`, `acl/commit`, `acl/confirm`, `acl/rollback`, `acl/ep-session`, `acl/sched-mask`.
- **Admin ACL import (`admin`)**: `acl/import-json` (accepts inline `policy` object or `json` string sent via sealed `memfd`; `path` is rejected when the WebUI process is non-root).
- **Network and mode (`operator`, except `detach` and `mode: "observe"` are `admin`)**: `attach`, `detach`, `mode`, `net/probe`.
- **Live blocks (`operator`, `admin` when `permanent: true`)**: `block`, `unblock`. Note that multi-port runtime selectors (`ports` field) dispatch `BLOCK-MULTI` / `UNBLOCK-MULTI`, which the daemon rejects as disabled.
- **Daemon lifecycle (`admin`, requires `--enable-lifecycle-api`)**: `daemon/start`, `daemon/stop`, `daemon/restart`.
- **Removed actions**: `promote-scaler` returns `501 Not Implemented` with `Deprecation: true` and `Sunset` headers.

### Opt-in daemon lifecycle API (`--enable-lifecycle-api`)

Process lifecycle control is disabled by default so that the non-root `lapis_ui` service cannot start or stop `lapisd`.

- Without `--enable-lifecycle-api`, both `POST /api/v1/daemon/lifecycle` and `POST /api/v1/operations` with `daemon/start|stop|restart` return `403 Forbidden` (`lifecycle_api_disabled`).
- When `--enable-lifecycle-api` is passed at startup, requests require both the `admin` role and the `admin` scope.
- Lifecycle commands delegate exclusively to `systemctl --no-block <start|stop|restart> lapisd.service` (`src/webui/backend/lapis_ui/daemon_manager.py`).
- Any request supplying startup parameter overrides is rejected with `400 Bad Request` (`lifecycle_overrides_unsupported`).

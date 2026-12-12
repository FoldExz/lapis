# Production deployment and operations guide

**Document Type:** How-To Guide
**ABI Target:** LAPIS v5 (ABI 15)

This guide explains how to install, harden, monitor, upgrade, and roll back LAPIS v5 (`lapisd.service`, `lapis-webui.service`, and `lapis-exporter.service`) on a Linux production host.

For control-plane architecture and transactional datastore internals, see the [LAPIS v5 control plane specification](../architecture/control_plane.md). For `lapisctl` commands and HTTP API routes, see the [LAPIS CLI and HTTP API reference](../reference/cli_and_api.md). For browser console configuration and workflows, see the [WebUI operations guide](webui_guide.md). For threat-model boundaries, see the [LAPIS security policy](../../SECURITY.md).

## Prerequisites and environment check

Before installing LAPIS, verify that the target host meets the minimum kernel, toolchain, library, and `bpffs` requirements.

Run the environment verification script from the repository root:

```bash
bash scripts/check_env.sh
```

The script verifies the following requirements:

- Linux kernel `5.15` or newer (Linux `6.6` or newer is recommended for native TCX egress links; Linux `6.1` LTS requires `--tc-clsact`).
- `clang-18`, `cc`, `openssl`, `python3` (`3.10` or newer), and `bpftool`.
- Development headers for `libbpf`, `libelf`, `zlib`, and `openssl`.
- A mounted BPF filesystem (`bpf_fs`) at `/sys/fs/bpf`.
- At least two vCPUs for multi-CPU verification.

If `/sys/fs/bpf` is not mounted, mount it before starting `lapisd.service`:

```bash
sudo mount -t bpf bpf /sys/fs/bpf
```

## Permanent filesystem layout and permissions

The installation target (`make install` or `deploy/lapis_deploy.sh install`) places binaries, BPF objects, state directories, and systemd units at fixed paths with restricted ownership and permissions.

| Component | Permanent path | Owner | Mode | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| Daemon binary | `/usr/local/sbin/lapis_run` | `root:root` | `0755` | Sole owner of BPF objects, maps, and `rtnetlink` hooks. |
| CLI binary | `/usr/local/sbin/lapisctl` | `root:root` | `0755` | Unix-domain socket client for `/run/lapis/lapisd.sock`. |
| Timed-block helper | `/usr/local/lib/lapis/restore-timed-blocks` | `root:root` | `0755` | Migrates active timed blocks across `bpffs` namespaces during rollback. |
| BPF object | `/usr/local/lib/lapis/lapis.bpf.o` | `root:root` | `0644` | Compiled ABI 15 eBPF/XDP and TC/TCX object. |
| WebUI and exporter files | `/usr/local/share/lapis/` | `root:root` | `0755` | `lapis_webui.py`, `lapis_ui/`, `lapis_exporter.py`, `lapis_exporter_lib/`, `static/`, and `grafana_lapis_dashboard.json`. |
| Environment configuration | `/etc/lapis/lapisd.env` | `root:root` | `0640` | Topology, XDP mode, confirmation probe, and extra daemon flags. |
| WebUI credentials | `/etc/lapis/admin.json` | `root:root` | `0600` | Administrator password hashes loaded by systemd via `LoadCredential`. |
| Persistent state | `/var/lib/lapis/` | `root:root` | `0750` | `config-abi15`, `config-abi15.acl.json`, `config-abi15.history/`, and `backups/`. |
| BPF pin namespace | `/sys/fs/bpf/lapis` | `root:root` | `0700` | Pinned XDP/TCX links and ABI 15 maps (`cfg_bundles`, `tx_ctrl`, `abi_meta`, `ops_blocks`, `ops_block_ctrl`). |
| Event and audit logs | `/var/log/lapis/` | `root:root` | `0750` | `lapis.jsonl` (telemetry events) and `lapisd.audit` (control-plane audit log). |
| Runtime directory | `/run/lapis/` | `root:root` | `0755` | Managed by `RuntimeDirectory=lapis`; holds `lapisd.sock` (`0660`) and `tc_lease.json`. |
| Systemd units | `/etc/systemd/system/lapisd.service`, `lapis-webui.service`, `lapis-exporter.service` | `root:root` | `0644` | Hardened service units for daemon, WebUI, and Prometheus exporter. |
| Sysusers and logrotate | `/etc/sysusers.d/lapis.conf`, `/etc/logrotate.d/lapis` | `root:root` | `0644` | Service accounts and internal log rotation documentation. |

### Build profile and systemd unit generation

In LAPIS v5, `Makefile` sets `PROFILE ?= v5` and locks `ABI ?= 15` (any other `ABI` value fails the build). Because `PROFILE_FLAGS` is empty in `Makefile`, passing `PROFILE=production` or `PROFILE=v5` produces the same ABI 15 binary layout (`PROFILE_ID = v5-abi15-<BUILD_TYPE>`). The deployment script `deploy/lapis_deploy.sh` retains `PROFILE="${PROFILE:-production}"` as a legacy default for compatibility with existing automation.

When you run `make` or `make install`, `Makefile` generates `build/lapisd.service` from `deploy/systemd/lapisd.service` using `sed` (`UNIT_CONFIG_SUFFIX = -abi15`):

- Rewrites any `/sys/fs/bpf/lapis/abi15` reference to `/sys/fs/bpf/lapis`.
- Rewrites `--config /var/lib/lapis/config` to `--config /var/lib/lapis/config-abi15`.

Always install the generated `build/lapisd.service` through `make install` or `deploy/lapis_deploy.sh install` rather than copying `deploy/systemd/lapisd.service` manually. Manual copies omit the `-abi15` config suffix and fail live rollback validation.

### System accounts and RBAC group separation

The packaged `deploy/sysusers/lapis.conf` file creates two unprivileged system users and two filesystem-access groups:

- `lapis-webui`: Unprivileged user for `lapis-webui.service`. Passed to `lapis_run` via `--control-user lapis-webui` so the daemon grants the WebUI UID `OPS`-tier access over `SO_PEERCRED`.
- `lapis-exporter`: Unprivileged user for `lapis-exporter.service` with read-only access to `/var/log/lapis/lapis.jsonl`.
- `lapis-audit`: Primary group of `lapisd.service` (`Group=lapis-audit`), separating audit log file ownership from control socket access.
- `lapis-ctl`: Supplementary group of `lapisd.service` (`SupplementaryGroups=lapis-ctl`) for control-socket filesystem separation.

`lapis-audit` and `lapis-ctl` govern filesystem access only and do not grant `SO_PEERCRED` RBAC tiers inside `lapis_run`. The three daemon RBAC groups (`lapis-admin`, `lapis-ops`, and `lapis-ro`) are optional and are not created by `deploy/sysusers/lapis.conf`. To delegate `lapisctl` access to local operator accounts beyond `root` and `lapis-webui`, create the required RBAC group on the host, add the operator account to that group, and grant the account access to `/run/lapis/lapisd.sock`. For the full RBAC command matrix, see the [LAPIS v5 control plane specification](../architecture/control_plane.md#three-tier-so_peercred-rbac).

## Initial production installation

Follow these steps to build, install, configure, and start LAPIS in production.

1. Build and install binaries, BPF objects, WebUI assets, systemd units, and system accounts:

   ```bash
   make all
   sudo bash deploy/lapis_deploy.sh install
   ```

   `deploy/lapis_deploy.sh install` runs `make install`, invokes `systemd-sysusers` on `deploy/sysusers/lapis.conf`, reloads systemd, and verifies file permissions (`verify-perms`).

2. Configure `/etc/lapis/lapisd.env` (mode `0640`, owner `root:root`) for your host topology and operational requirements. Edit `/etc/lapis/lapisd.env` and set one topology option plus any optional flags:

   ```ini
   # Select one topology:
   # Standby (attach interfaces later from CLI or WebUI):
   LAPIS_TOPOLOGY_ARGS="--standby"
   # Host 1-NIC endpoint IPS:
   #LAPIS_TOPOLOGY_ARGS="--host eth0"
   # Inline 2-NIC NIPS (OUTSIDE_IF INSIDE_IF):
   #LAPIS_TOPOLOGY_ARGS="ens18 ens20"

   # Require native XDP driver mode once hardware support is verified:
   LAPIS_XDP_MODE_ARGS="--require-native"

   # Telemetry event log path:
   LAPIS_LOG_PATH="/var/log/lapis/lapis.jsonl"

   # Remote confirmed-commit TCP probe (non-loopback IPv4 on ingress):
   LAPIS_CONFIRM_PROBE_ARGS="--confirm-probe 192.0.2.10:9876 --confirm-probe-allow 192.0.2.20/32"

   # Optional cgroup v2 TCP observer (valid for --standby and --host):
   LAPIS_TCP_OBSERVER_ARGS="--tcp-observer-cgroup /sys/fs/cgroup"

   # Optional extra flags (for example, --tc-clsact on Linux 6.1 LTS or
   # --oob-mode-switch when the WebUI is strictly out-of-band):
   LAPIS_EXTRA_ARGS=""
   ```

   Note that `lapisd.service` expands these variables unbraced (`$LAPIS_TOPOLOGY_ARGS`) so systemd splits multi-word arguments on whitespace and omits empty optional variables.

3. Create the WebUI administrator credentials file:

   ```bash
   sudo install -d -m 0750 /etc/lapis
   sudo python3 /usr/local/share/lapis/lapis_webui.py --init-admin --auth-file /etc/lapis/admin.json
   sudo chmod 0600 /etc/lapis/admin.json
   ```

4. Enable and start `lapisd.service` and `lapis-webui.service`, then verify daemon status:

   ```bash
   sudo systemctl enable --now lapisd.service lapis-webui.service
   sudo /usr/local/sbin/lapisctl --socket /run/lapis/lapisd.sock inspect status
   ```

   If you are migrating from temporary development units (`lapis-live.service` or `lapis-webui-local.service`), stop and disable them first:

   ```bash
   sudo systemctl disable --now lapis-webui-local.service lapis-live.service
   ```

## Systemd hardening and log rotation

All three packaged systemd units apply strict sandboxing, capability reduction, and resource ceilings.

- **`lapisd.service`**: Runs as `User=root`, `Group=lapis-audit`, `SupplementaryGroups=lapis-ctl` with `Documentation=file:/usr/local/share/doc/lapis/control_plane.md`. Retains only `CAP_BPF`, `CAP_NET_ADMIN`, `CAP_PERFMON`, `CAP_CHOWN`, and `CAP_SYS_ADMIN` (Linux 6.8 requires `CAP_SYS_ADMIN` for `BPF_MAP_GET_FD_BY_ID` during `ARRAY_OF_MAPS` bundle reuse and pinned-link recovery, and for `BPF_PROG_TEST_RUN` on `lapis_admin`). Sets `ProtectKernelTunables=no` with explicit `ReadOnlyPaths=/proc/sys /sys/kernel /sys/module` and `ReadWritePaths=/sys/fs/bpf` so `systemd` 255 does not remount `/sys/fs/bpf` read-only. Enforces `ProtectSystem=strict`, `ProtectHome=yes`, `NoNewPrivileges=yes`, `PrivateTmp=yes`, `RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6`, `MemoryMax=512M`, `TasksMax=32`, and `RuntimeDirectoryPreserve=restart`.
- **`lapis-webui.service`**: Runs unprivileged as `User=lapis-webui`, `Group=lapis-webui` with empty `CapabilityBoundingSet=` and `AmbientCapabilities=`. Reads `/etc/lapis/admin.json` via `LoadCredential=admin:/etc/lapis/admin.json`, binds `127.0.0.1:8080`, and applies cgroup v2 isolation (`MemoryHigh=144M`, `MemoryMax=192M`, `CPUQuota=15%`, `Nice=15`, `CPUSchedulingPolicy=batch`, `IOSchedulingClass=idle`, `TasksMax=48`, `OOMScoreAdjust=500`) so WebUI load cannot starve `lapis_run` or XDP softirqs.
- **`lapis-exporter.service`**: Runs unprivileged as `User=lapis-exporter`, `Group=lapis-exporter` with empty `CapabilityBoundingSet=` and `AmbientCapabilities=`, `UMask=0077`, `ProtectProc=invisible`, `MemoryDenyWriteExecute=yes`, `SystemCallFilter=@system-service`, `ReadOnlyPaths=/var/log/lapis`, `MemoryMax=128M`, and `TasksMax=24`. Explicitly blocks access to `/etc/lapis`, `/var/lib/lapis`, `/run/lapis`, `/sys/fs/bpf/lapis`, and `/var/log/lapis/lapisd.audit*` via `InaccessiblePaths`.

LAPIS manages log rotation internally rather than through external `logrotate` truncation (documented in `/etc/logrotate.d/lapis`). The daemon rotates streams only at complete record boundaries:

- Event log (`/var/log/lapis/lapis.jsonl`): rotates at `50 MiB`, retaining four archives (`.lapis-1` through `.lapis-4`).
- Audit log (`/var/log/lapis/lapisd.audit`): rotates at `10 MiB`, retaining four archives (`.lapis-1` through `.lapis-4`).
- Sending `SIGHUP` (`systemctl reload lapisd.service`) reopens log descriptors. If rotation fails, the daemon retains the active stream and reports degraded logging.

## Monitoring with Prometheus and Grafana

LAPIS includes a zero-dependency Python Prometheus exporter (`lapis_exporter.py`), a sample Prometheus configuration (`deploy/monitoring/prometheus.yml`), a Grafana dashboard (`deploy/monitoring/grafana_lapis_dashboard.json`), and a provisioning script (`deploy/setup_monitoring.sh`).

### Configure the Prometheus exporter

`lapis-exporter.service` runs `/usr/local/share/lapis/lapis_exporter.py` with:

```text
--jsonl /var/log/lapis/lapis.jsonl --state-file /var/lib/lapis-exporter/tail.json $LAPIS_EXPORTER_ARGS
```

Key operational properties of the exporter:

- **Unprivileged execution**: Runs as `lapis-exporter:lapis-exporter` with zero Linux capabilities and read-only access to `/var/log/lapis`. Because `lapisd.service` passes `--console-logs`, verify that `/var/log/lapis/lapis.jsonl` is readable by `lapis-exporter` on your host.
- **Checkpoint persistence (`--state-file`)**: Periodically writes an atomic JSON checkpoint (`tempfile` + `fsync` + `replace`) to `/var/lib/lapis-exporter/tail.json` containing the file path, `(st_dev, st_ino)` identity, byte offset, a 128-byte tail anchor, line-discard state, and the last raw monotonic verdict/challenge counter baseline. Across exporter restarts, the exporter validates the inode, size, and 128-byte anchor before seeking to the saved offset so Prometheus counters do not replay from offset `0` or double-count events.
- **Mutual TLS for remote scraping**: By default, the exporter binds `127.0.0.1:9108`. Binding to a non-loopback `--host` fails at startup unless you configure mutual TLS (`--tls-cert`, `--tls-key`, and `--tls-client-ca`) or explicitly pass `--allow-insecure-plaintext` (not recommended outside isolated labs). The mTLS server enforces TLS 1.2 or higher, hardened AEAD cipher suites, client certificate verification (`CERT_REQUIRED`), optional CRL checking (`--tls-crl`), and optional client CN/SAN allowlisting (`--tls-allowed-client`).

To enable remote scraping over mutual TLS, create `/etc/lapis/lapis-exporter.env` (replace the example management address and certificate paths with your own):

```ini
LAPIS_EXPORTER_ARGS="--host 192.0.2.10 --tls-cert /etc/lapis-exporter/tls/server.pem --tls-key /etc/lapis-exporter/tls/server.key --tls-client-ca /etc/lapis-exporter/tls/client-ca.pem --tls-allowed-client prometheus.example.com"
```

Enable and start the exporter:

```bash
sudo systemctl enable --now lapis-exporter.service
```

Configure Prometheus to scrape the endpoint over HTTPS with client certificates:

```yaml
scrape_configs:
  - job_name: "lapis"
    scrape_interval: 2s
    scheme: https
    metrics_path: /metrics
    tls_config:
      ca_file: /etc/prometheus/tls/server-ca.pem
      cert_file: /etc/prometheus/tls/client.pem
      key_file: /etc/prometheus/tls/client.key
    static_configs:
      - targets:
          - "192.0.2.10:9108"
```

After rotating TLS certificates, restart the exporter with `sudo systemctl restart lapis-exporter.service`. For additional Prometheus TLS options, see the [Prometheus TLS configuration documentation](https://prometheus.io/docs/prometheus/latest/configuration/configuration/#tls_config).

### Provision Prometheus and Grafana

For a local or dedicated monitoring host, `deploy/setup_monitoring.sh` installs Prometheus and Grafana OSS (verifying the Grafana APT GPG signing key fingerprint), configures Prometheus scrape targets, provisions `/var/lib/grafana/dashboards/lapis/grafana-lapis-dashboard.json`, disables anonymous Grafana access, and disables iframe embedding:

```bash
sudo LAPIS_EXPORTER_TARGETS="127.0.0.1:9108" bash deploy/setup_monitoring.sh
```

> **Security warning (`GRAFANA_HTTP_ADDR`):** `deploy/setup_monitoring.sh` writes `GRAFANA_HTTP_ADDR` (default `127.0.0.1`) directly into `/etc/grafana/grafana.ini` without requiring a loopback address. If an untrusted actor can modify the privileged provisioning environment, setting `GRAFANA_HTTP_ADDR=0.0.0.0` exposes Grafana beyond localhost. Keep `GRAFANA_HTTP_ADDR` set to `127.0.0.1` and expose Grafana only through an authenticated HTTPS reverse proxy or SSH tunnel.

## Controlled upgrades and rollbacks

`deploy/lapis_deploy.sh` serializes all `install`, `upgrade`, and `rollback` operations with an exclusive non-blocking `flock` on `/run/lapis-deploy/deploy.lock` (`0700` directory, `0600` regular file, symlink-rejected) so concurrent deployments cannot corrupt state.

### Upgrade a live deployment

Run `upgrade` from the updated repository root:

```bash
sudo bash deploy/lapis_deploy.sh upgrade
```

The `upgrade` command performs the following steps:

1. Verifies that no interrupted rollback record (`/var/lib/lapis/config-abi15.rollback-recovery`) is pending.
2. Captures the active packet path (`topology`, `out`, `in`, `xdp_out`, `xdp_in`) from `lapisctl STATUS` if `lapisd.service` is active.
3. Creates an atomic snapshot under `/var/lib/lapis/backups/<UTC_TIMESTAMP>/` and updates `/var/lib/lapis/backups/latest`. Each snapshot archives:
   - Binaries (`lapis_run`, `lapisctl`, `restore-timed-blocks`), `lapis.bpf.o`, and `/usr/local/share/lapis/`.
   - Systemd units (`lapisd.service`, `lapis-webui.service`, `lapis-exporter.service`), `lapis.conf`, `lapis` logrotate note, and `/etc/lapis/lapisd.env`.
   - Persistent ABI 15 state: `config-abi15`, `config-abi15.acl.json`, `config-abi15.history/`, and any `.staging-*.conf`, `.staging-*.ml`, or `.staging-*.acl.json` files.
   - `packet-path` (captured active attachment path) and `SHA256SUMS` (mode `0600`, covering every file in the snapshot).
4. Rebuilds and installs the new artifacts without overwriting `/etc/lapis/lapisd.env`.
5. Reloads systemd, restarts active LAPIS services (`lapisd.service`, `lapis-webui.service`, `lapis-exporter.service`), verifies that `lapisd` restored the prior packet path, and runs `verify-perms`.

### Roll back to a previous snapshot

Run rollback during a maintenance window over out-of-band management access. To restore the latest snapshot:

```bash
sudo bash deploy/lapis_deploy.sh rollback
```

To restore a specific snapshot by timestamp:

```bash
sudo BACKUP_ID=20261127T163000Z bash deploy/lapis_deploy.sh rollback
```

Before stopping any service, `deploy/lapis_deploy.sh rollback` validates:

- Snapshot integrity against `<SNAPSHOT>/SHA256SUMS` (`sha256sum -c --quiet`).
- Presence of an ABI 15 configuration (`version=15`), valid policy fields, and no `lapisd.service` drop-in overrides or unsupported custom `--pin-dir`, `--config`, or `--control-socket` flags.
- Mode safety: if the snapshot was saved in `observe` mode, rollback aborts before stopping services if the restored unit or `/etc/lapis/lapisd.env` passes `--enforce`.

The rollback sequence then runs as follows:

1. **Record recovery state**: Writes `/var/lib/lapis/config-abi15.rollback-recovery` (mode `0600`) with the current kernel `boot_id`, snapshot path, expected packet path, service start flags, preserved `bpffs` namespace identity (`dev:ino`), and pre-rollback snapshot ID. If a rollback is interrupted by a crash or signal, this file blocks new `install` or `upgrade` runs until you retry the same rollback snapshot.
2. **Stop services and save pre-rollback snapshot**: Stops `lapis-exporter.service`, `lapis-webui.service`, and `lapisd.service`, acquires the configuration and pin directory locks, confirms no pinned XDP/TCX links remain, saves a `pre-rollback-<UTC_TIMESTAMP>` recovery snapshot, and moves `/sys/fs/bpf/lapis` to a sibling directory on `bpffs` (`/sys/fs/bpf/lapis-pre-rollback-<UTC_TIMESTAMP>`).
3. **Restore files and verify ACL checksum**: Restores binaries, BPF objects, WebUI/exporter files, units, `/etc/lapis/lapisd.env`, `config-abi15`, `config-abi15.acl.json` (verifying its SHA-256 checksum against the snapshot), history, and staging files, removing post-snapshot leftovers.
4. **Restart daemon and migrate timed blocks**: Starts `lapisd.service`, verifies the restored `running_revision`, `running_tree_id`, `mode`, `window_ms`, `v5_mode`, `macro_engine`, `macro_eval_mask`, and `blind_egress`, and invokes `/usr/local/lib/lapis/restore-timed-blocks` to copy active timed entries (`ops_blocks` and double-buffered `ops_block_ctrl`) from the preserved `bpffs` namespace with their original `CLOCK_BOOTTIME` deadlines.
5. **Restore packet path and clear recovery state**: Re-attaches interfaces if the daemon started in `--standby` and the snapshot recorded an active packet path, re-verifies the running policy, clears `/var/lib/lapis/config-abi15.rollback-recovery`, and restarts `lapis-webui.service` and `lapis-exporter.service`.

If policy verification or timed-block restoration fails, the script stops `lapisd.service`, preserves the previous `bpffs` namespace, and prints the `pre-rollback-*` recovery snapshot path. For older snapshots without a `packet-path` record and no readable live path, rollback requires an active attachment after startup unless you explicitly pass `ROLLBACK_STANDBY=1`. For offline packaging or staging tests, set `DESTDIR=<STAGING_DIR>` to run file-only restore without touching live systemd services.

## Pre-deployment qualification checklist

Before enabling `enforce` mode on production hardware, qualify the target kernel, NIC driver, and network topology against the following boundaries. For full trust boundaries and external controls (such as L7 WAF pairing, CGNAT handling, symmetric routing, and upstream volumetric scrubbing), see the [LAPIS security policy](../../SECURITY.md).

- **Multi-buffer `xdp.frags` and jumbo MTU**: The XDP parser reads headers within the linear head buffer (`data` to `data_end`). On NICs with jumbo MTU (`9000`) or split-buffer `xdp.frags`, verify with wire captures that L2 to L4 headers (including TCP options, DNS queries, and ICMPv6 Packet Too Big payloads) reside in the linear head and that valid jumbo frames incur zero unexpected drops or `XDP_ABORTED` counts.
- **IPv6 GSO Packet Too Big (PTB) validation**: `valid_ptb` tracks the base TCP sequence number (`base_seq`). On links with IPv6 GSO enabled, verify path MTU discovery behavior when a downstream router returns a PTB referencing the second or later GSO segment.
- **Physical NIC multi-queue RSS, `XDP_TX`, and BIG TCP**: Test on the exact target physical driver (`ixgbe`, `i40e`, `ice`, `mlx5_core`) with production RSS queue counts, TSO/GSO/GRO, and BIG TCP (`gro_ipv4_max_size > 65536`) enabled. Verify that TX queues are greater than or equal to RX queues for `XDP_TX` SYN-cookie challenges, that challenge frames on the wire are at least 60 bytes with valid checksums, and that per-CPU softnet and NIC RX ring drops remain within budget under load.
- **Linux 6.1 LTS `clsact` compatibility**: If deploying on Linux `6.1` LTS (kernels older than `6.6`), pass `--tc-clsact` in `LAPIS_EXTRA_ARGS`, verify `loader --load-only /usr/local/lib/lapis/lapis.bpf.o` passes the 6.1 verifier, and test daemon restart and crash-recovery behavior to confirm the TC `clsact` egress observer reattaches cleanly alongside pinned XDP links.
- **ARM64 JIT execution**: Although `BPF_ARCH=arm64` builds pass verifier load checks during cross-verification, live ARM64 JIT code generation and weak memory-ordering behavior have not been qualified on physical ARM64 hardware. Do not deploy to ARM64 production hosts without completing full kernel-suite and multi-core soak qualification on the target ARM64 platform.
- **IPv4-only `--confirm-probe`**: The remote confirmed-commit TCP probe accepts only non-loopback IPv4 addresses (`--confirm-probe <IPV4:PORT>` and `--confirm-probe-allow <IPV4_CIDR>`). IPv6 probe endpoints are not supported; plan an IPv4 ingress reachability path or out-of-band root CLI confirmation when managing IPv6-only edges.
- **Shadow observe burn-in**: Attach in `observe` mode (`--require-native`, without `--enforce`) on production or mirrored traffic first, verify `would_drop` and `valid` window rates, and confirm `COMMIT` plus `CONFIRM` and auto-rollback timing over your out-of-band management path before switching to `enforce`.

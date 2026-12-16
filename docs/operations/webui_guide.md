# WebUI operations guide

**Document Type:** How-To Guide
**Release Track:** LAPIS 0.x (active control-plane contract)

This guide walks you through building, deploying, securing, and operating the LAPIS WebUI (`lapis_webui.py`), a single-process Python 3 standard-library management console for the LAPIS eBPF/XDP Anti-DDoS and Access Control List (ACL) appliance (`0.x` pre-release, active contract).

For control-plane architecture and Unix-socket internals, see the [LAPIS control plane specification](../architecture/control_plane.md). For complete HTTP API routes, headers, and error schemas, see the [LAPIS CLI and HTTP API reference](../reference/cli_and_api.md). For host installation, systemd hardening, and rollback procedures, see the [Production deployment and operations guide](deployment_production.md).

## Build and deploy the WebUI

The WebUI backend uses only the Python 3 standard library and serves pre-built static assets (`app.js`, `app.css`, `licenses.md`, fonts, and icons) with no runtime Node.js or external CDN dependencies.

### Verify and install the WebUI

1. Run the WebUI syntax and unit-test suite from the repository root:

   ```bash
   make webui-check
   ```

   Running `make webui` prints a quick pointer to the WebUI setup documentation.

2. If you modified TypeScript, Preact, or Tailwind CSS sources under `src/webui/frontend/`, rebuild the Vite production bundle before installing:

   ```bash
   cd src/webui/frontend
   npm ci
   npm run build
   ```

   `npm run build` executes `tsc --noEmit && vite build` and writes `app.js`, `app.css`, and `licenses.md` to `src/webui/static/dist/assets/`.

3. Install the WebUI backend, static bundle, and `lapis-webui.service` unit, then ensure the `lapis-webui` system account exists:

   ```bash
   sudo make install
   sudo systemd-sysusers /etc/sysusers.d/lapis.conf
   ```

   `make install` copies `lapis_webui.py`, `lapis_ui/*.py`, and `static/` into `/usr/local/share/lapis/` and installs `/etc/systemd/system/lapis-webui.service`.

### Review the systemd service defaults

The packaged `lapis-webui.service` unit starts the console as the unprivileged `lapis-webui:lapis-webui` user (`SupplementaryGroups=lapis-audit`, optional `EnvironmentFile=-/etc/lapis/lapis-webui.env` passing `$LAPIS_WEBUI_ARGS`) with empty Linux capabilities and cgroup v2 resource limits (`MemoryHigh=144M`, `MemoryMax=192M`, `CPUQuota=15%`, `TasksMax=48`, `OOMScoreAdjust=500`):

```text
/usr/bin/python3 /usr/local/share/lapis/lapis_webui.py \
  --bind 127.0.0.1:8080 \
  --socket /run/lapis/lapisd.sock \
  --secure-cookie \
  --auth-file %d/admin \
  --operations-db %S/lapis-webui/operations.sqlite3 \
  --telemetry-log /var/log/lapis/lapis.jsonl \
  --audit-log /var/log/lapis/lapisd.audit \
  $LAPIS_WEBUI_ARGS
```

Key runtime flags and environment variables supported by `lapis_webui.py`:

| Flag | Environment variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--bind <ADDR:PORT>` | None | `127.0.0.1:8080` | Loopback or RFC 6598 Tailscale CGNAT (`100.64.0.0/10`) IPv4 bind address and port. |
| `--socket <PATH>` | None | `/run/lapis/lapisd.sock` | Unix-domain control socket for `lapisd`. |
| `--auth-file <PATH>` | None | `$HOME/.config/lapis/admin.json` | Administrator and user credentials JSON file (passed via `LoadCredential=admin:/etc/lapis/admin.json` under systemd). |
| `--bearer-tokens-file <PATH>` | None | Unset | Separate JSON file containing SHA-256 hashed scoped Bearer tokens. |
| `--allowed-host <HOST>` | None | Loopback and bind IP | Repeatable allowlisted `Host` header values required behind a reverse proxy or Tailscale Serve. |
| `--trusted-proxy <IP\|CIDR>` | None | Unset | Repeatable trusted reverse-proxy IP or CIDR allowed to supply `X-Forwarded-For` and `X-Forwarded-Proto` (ignored from untrusted peers). |
| `--secure-cookie` | None | Disabled | Marks the `lapis_session` cookie `Secure` and requires HTTPS at the reverse proxy. |
| `--trust-tailscale-serve` | None | Disabled | Trusts `Tailscale-User-Login` and `Tailscale-User-Role` headers from a loopback Tailscale Serve proxy (requires loopback `--bind` and `--secure-cookie`). |
| `--operations-db <PATH>` | None | `$XDG_STATE_HOME/lapis/operations.sqlite3` | SQLite WAL operation and history journal (`/var/lib/lapis-webui/operations.sqlite3` under systemd). |
| `--history-days <1..30>` | None | `7` | Retention window in days for indexed telemetry and audit history. |
| `--telemetry-log <PATH>` | `LAPIS_TELEMETRY_LOG` | Auto-detected | Path to the daemon JSONL telemetry stream (`/var/log/lapis/lapis.jsonl`). |
| `--audit-log <PATH>` | `LAPIS_AUDIT_LOG` | Unset | Path to the daemon JSONL audit stream (`/var/log/lapis/lapisd.audit`). |
| `--grafana-url <URL>` | `LAPIS_GRAFANA_URL` | Unset | Optional external Grafana dashboard URL (`/d/<UID>`) linked from the History view. |
| `--probe-report <PATH>` | `LAPIS_PROBE_REPORT` | Unset | Optional application service probe JSON file for the Command Center service outage banner and application reachability status. |
| `--enable-lifecycle-api` | None | Disabled | Opt-in flag enabling `POST /api/v1/daemon/lifecycle` for `admin` accounts (`admin` scope). |
| `--browser-ssh-url <URL>` | `LAPIS_BROWSER_SSH_URL` | Unset | Optional upstream browser SSH terminal URL exposed via `/terminal/ssh`. |
| `--browser-ssh-network <local|public|loopback>` | `LAPIS_BROWSER_SSH_NETWORK` | `local` | Controls the `Permissions-Policy` network directive (`local-network` / `loopback-network`) and whether loopback HTTP is permitted for `--browser-ssh-url`. |
| `--latency-metrics-file <PATH>` | `LAPIS_LATENCY_METRICS_FILE` | Unset | Optional output path where the WebUI writes Prometheus latency bucket metrics (`lapis_daemon_latency_seconds_bucket`) every 15 seconds for a local exporter. |
| `--benchmark-history-dir <PATH>` | `LAPIS_BENCHMARK_HISTORY_DIR` | Unset | Optional directory of benchmark latency history JSON files served by `/api/v1/history/benchmark-latency`. |

## Provision administrator credentials and Bearer tokens

`lapis_webui.py` requires an initialized credentials file before starting in non-interactive service mode.

### Create or reset the administrator account

1. Create `/etc/lapis` and run `--init-admin` to prompt interactively for the username and password:

   ```bash
   sudo install -d -m 0750 /etc/lapis
   sudo python3 /usr/local/share/lapis/lapis_webui.py \
     --init-admin \
     --auth-file /etc/lapis/admin.json
   sudo chmod 0600 /etc/lapis/admin.json
   ```

   Passwords require at least `12` characters and at most `1024` UTF-8 bytes. The backend derives a 64-byte hex digest using `scrypt` (`n=32768`, `r=8`, `p=3`) with a 16-byte random hex salt and stores only the username, salt, and digest. Because `lapis-webui.service` uses `LoadCredential=admin:/etc/lapis/admin.json`, keep the file owned by `root:root` with mode `0600`.

2. To rotate the primary administrator password later without altering additional user entries or roles, run `--reset-admin` and restart the service:

   ```bash
   sudo python3 /usr/local/share/lapis/lapis_webui.py \
     --reset-admin \
     --auth-file /etc/lapis/admin.json
   sudo systemctl restart lapis-webui.service
   ```

3. To add extra browser accounts (`admin`, `operator`, or `observer` roles), generate a salt and `scrypt` hash with Python and add an entry to the `users` array in `/etc/lapis/admin.json`:

   ```bash
   python3 -c '
   import getpass, hashlib, json, secrets
   pw = getpass.getpass("Password (min 12 chars): ")
   salt = secrets.token_hex(16)
   digest = hashlib.scrypt(pw.encode("utf-8"), salt=bytes.fromhex(salt), n=32768, r=8, p=3, maxmem=64 * 1024 * 1024).hex()
   print(json.dumps({"username": "auditor", "role": "observer", "salt": salt, "hash": digest}, indent=2))
   '
   ```

Browser sessions issue an `HttpOnly; SameSite=Strict` cookie (`lapis_session`, `8`-hour absolute TTL, `1`-hour idle timeout `SESSION_IDLE_SECONDS = 3600`, capped at `64` sessions per role and `8` per user) and throttle login attempts to `10` per `60` seconds per peer across `3` concurrent `scrypt` workers.

### Provision scoped Bearer tokens for automation

Automation scripts, CI checks, and Prometheus scrapers can authenticate with RFC 6750 Bearer tokens (`Authorization: Bearer <TOKEN>`) without browser cookies or CSRF headers. Store only lowercase 64-character SHA-256 hex digests on disk, never plaintext tokens.

1. Generate a high-entropy token and its SHA-256 digest:

   ```bash
   python3 -c '
   import hashlib, secrets
   raw = secrets.token_urlsafe(36)
   print("Plaintext token (save once):", raw)
   print("SHA-256 digest:", hashlib.sha256(raw.encode("utf-8")).hexdigest())
   '
   ```

2. Save the digest in `/etc/lapis/bearer-tokens.json` (`0600 root:root`), choosing the minimum required `role` (`observer`, `operator`, or `admin`) and `scopes` (`read`, `write`, `metrics`, `admin`):

   ```json
   {
     "tokens": [
       {
         "user": "ci-observer",
         "role": "observer",
         "scopes": ["read", "metrics"],
         "sha256": "<64_CHAR_LOWERCASE_HEX_SHA256>"
       }
     ]
   }
   ```

   If you omit `scopes`, default scopes apply per role: `observer` gets `["read", "metrics"]`, `operator` gets `["read", "write", "metrics"]`, and `admin` gets `["read", "write", "metrics", "admin"]`. You can also place the array under a top-level `"bearer_tokens"` key inside `/etc/lapis/admin.json` instead of using a separate file.

3. Pass the token file to `lapis-webui.service` through a systemd drop-in override using `LoadCredential` so the file stays `0600 root:root`:

   ```bash
   sudo systemctl edit lapis-webui.service
   ```

   Add the following drop-in content (replacing `<YOUR_CONSOLE_HOST>` if you also configure a proxy hostname):

   ```ini
   [Service]
   LoadCredential=bearer_tokens:/etc/lapis/bearer-tokens.json
   ExecStart=
   ExecStart=/usr/bin/python3 /usr/local/share/lapis/lapis_webui.py --bind 127.0.0.1:8080 --socket /run/lapis/lapisd.sock --secure-cookie --auth-file %d/admin --bearer-tokens-file %d/bearer_tokens --operations-db %S/lapis-webui/operations.sqlite3 --telemetry-log /var/log/lapis/lapis.jsonl --audit-log /var/log/lapis/lapisd.audit
   ```

4. Reload systemd, restart `lapis-webui.service`, and verify the token:

   ```bash
   sudo systemctl daemon-reload
   sudo systemctl restart lapis-webui.service
   curl -sS -H "Authorization: Bearer <RAW_TOKEN>" http://127.0.0.1:8080/api/v1/status
   ```

## Expose the WebUI over Tailscale Serve or a reverse proxy

Because `lapis-webui.service` binds `127.0.0.1:8080` and sets `--secure-cookie`, browsers require HTTPS termination in front of the loopback listener. The server also validates the HTTP `Host` header and rejects unrecognized hostnames with `421 Misdirected Request`, so you need to allowlist your external management hostname with `--allowed-host`.

### Option 1: Expose with Tailscale Serve

Tailscale Serve terminates HTTPS on your tailnet and proxies requests to `127.0.0.1:8080` while injecting authenticated identity headers.

1. Add `--allowed-host <TAILSCALE_HOSTNAME>` and optionally `--trust-tailscale-serve` to `lapis-webui.service` via `sudo systemctl edit lapis-webui.service`:

   ```ini
   [Service]
   ExecStart=
   ExecStart=/usr/bin/python3 /usr/local/share/lapis/lapis_webui.py --bind 127.0.0.1:8080 --socket /run/lapis/lapisd.sock --secure-cookie --trust-tailscale-serve --allowed-host <TAILSCALE_HOSTNAME> --auth-file %d/admin --operations-db %S/lapis-webui/operations.sqlite3 --telemetry-log /var/log/lapis/lapis.jsonl --audit-log /var/log/lapis/lapisd.audit
   ```

   Only enable `--trust-tailscale-serve` when the WebUI binds loopback (`127.0.0.1:8080`) with `--secure-cookie` and untrusted local users cannot send spoofed `Tailscale-User-Login` headers to loopback.

2. Optionally map specific Tailscale logins to the read-only `observer` role by adding `"observers"` or `"tailscale_roles"` to `/etc/lapis/admin.json`:

   ```json
   {
     "observers": ["auditor@example.com"],
     "tailscale_roles": {
       "auditor@example.com": "observer"
     }
   }
   ```

3. Restart `lapis-webui.service` and enable Tailscale Serve:

   ```bash
   sudo systemctl daemon-reload
   sudo systemctl restart lapis-webui.service
   sudo tailscale serve --bg http://127.0.0.1:8080
   ```

4. Verify the Serve mapping:

   ```bash
   tailscale serve status
   ```

### Option 2: Expose with an Nginx HTTPS reverse proxy

If you terminate TLS with Nginx on the same host, keep `lapis-webui.service` bound to `127.0.0.1:8080` with `--secure-cookie`, `--allowed-host lapis.example.com`, and `--trusted-proxy 127.0.0.1/32` (so `X-Forwarded-For` and `X-Forwarded-Proto` are accepted only from the local proxy), and disable proxy buffering on `/api/v1/events` so Server-Sent Events (SSE) stream without delay:

```nginx
server {
    listen 443 ssl http2;
    server_name lapis.example.com;

    ssl_certificate     /etc/nginx/tls/lapis.example.com.pem;
    ssl_certificate_key /etc/nginx/tls/lapis.example.com.key;

    location /api/v1/events {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
    }

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
    }
}
```

## Console navigation and views

The sidebar groups views under Monitor, Protect, and System. The header shows the running protection mode and pending change count. Click the search icon to open Quick Jump or press `?` for keyboard shortcuts.

### Monitor

- **Overview (`#overview`):** Real-time NOC dashboard with RX/Pass/Drop KPIs, **Active Blocks** breakdown (`timed`, `perm`, `LODA`), **Passive eBPF RTT** summary, **Protected Service Outage** banner, interactive **Live traffic telemetry** chart (`Protocols`, `PASS / DROP`, `Directional` with `PPS`/`bps` toggle), **Protocol detection matrix**, **Operational status** (`XDP Engine`, `Interfaces`, `Protection Modules`, `Daemon / Service`), **Active attacks & feed**, and **System & data plane resources**.
- **History (`#history`):** Historical telemetry event timeline and full-width **Latency Heatmap** (with optional external Grafana link when `--grafana-url` is configured).

### Protect

- **Threats (`#threats`):** Unified table combining **Active & Timed Blocks (Runtime)** (filterable by `All`, `Dataplane`, `Manual`, and `LODA` anomaly detections, with LODA/CUSUM scores and one-click unblock) and **Permanent (ACL Static · Staged)** rules.
- **Policy (`#policy`):** Five-tab policy workbench:
  - **Protection:** Strict preset, protection modules, global rate controls, protocol rate limiters, and reflection ports.
  - **Budgets:** Per-protocol detection floors, verified reserves, zone addressing, and bogon allowlist.
  - **TCP CPS:** Per-service TCP connections-per-second rules.
  - **Services:** Protected service endpoints and management reserve (`admin`).
  - **Detection:** Live anomaly detector status, rebaseline detector, anomaly detection engine (`Decision mode`, `Macro engine`, state TTLs), and windows and lifetimes.
- **ACL (`#acl`):** Four-tab ACL management (**Rules**, **Objects**, **Live**, **Analysis**) supporting candidate rule staging, JSON import, compile/shadowing analysis, and default/frag-miss actions.

### System

- **Network (`#network`):** Interface inventory, inline/host attachment path, and service probes.
- **Daemon (`#network/daemon`):** XDP/BPF map status, **TCP Observer** telemetry, daemon lifecycle controls (when `--enable-lifecycle-api` is enabled), and storage health (`Event log`, `Audit log`, `Config`).
- **Commits (`#commit`):** **Candidate Diff & Commit** (filterable by `All`, `DDoS Policy`, `ACL`, `Network`), RFC 6241 candidate lock, TCP confirm probe status, and **Revision Tree** (`#commit/revisions`) for inspecting or restoring saved revisions.
- **Journal (`#commit/operations`):** Persistent audit log of mutating API operations, actors, idempotency keys, and outcomes.

## Integrated Web CLI console

The WebUI includes an integrated Web CLI console built on a hardened zero-shell architecture. Commands never invoke a system shell (`shell=False`): the backend validates every command against a strict command catalog and allowlist, enforces caller RBAC (`observer`, `operator`, `admin`) and token scopes, and attaches actor attribution for audit logging. Depending on the command, the backend either forwards translated wire commands directly to `lapisd` over its Unix control socket (`LapisSocket`) or executes the installed `lapisctl` binary directly through a bounded, non-interactive subprocess (`cli_process.py` via `subprocess.Popen(..., shell=False)` with fixed argv, sanitized environment, concurrency limit, output cap, and timeout). The console uses `GET /api/v1/cli/banner` for its startup status banner, `POST /api/v1/cli/execute` for command execution and `--dry-run` previews, and a dedicated real-time Server-Sent Events (SSE) stream at `GET /api/v1/cli/stream` for live monitoring views.

### Native `lapisctl` parity

- **Startup banner and prompt:** Opening the console displays the pixel startup logo and control-plane status banner (active contract version, Unix socket path, daemon connectivity, caller role, running revision, and candidate state) followed by the native `lapis>` prompt.
- **Exact help output and editing:** `help`, `?`, `help <group>`, and `help <group> <verb>` match native `lapisctl` output 1:1. Use `Tab` for completion, `Up`/`Down` to browse history, `Ctrl+C` to cancel the current line, and `clear` or `Ctrl+L` to clear the transcript.
- **Safety and offline mode:** Use `--dry-run` to preview the translated wire command without contacting `lapisd`. Destructive commands require explicit confirmation. When `lapisd` is offline, the banner reports the offline state while local `help`, `?`, and `--dry-run` previews remain available.

### Window and layout controls

- **Open and dock:** Click the terminal icon in the header, select an inline **CLI** action, or press `Ctrl+\`` to toggle the drawer. Choose **Dock Bottom** (default) or **Dock Right** (on wider screens).
- **Resize and fullscreen:** Drag the drawer border to resize, click **Expand Height** for a taller pane, or toggle **Fullscreen** (100% viewport) using the header button or `Ctrl+Shift+F`.
- **Layered `Esc` behavior:** Pressing `Esc` unwinds active states in order: exit an active live TUI → dismiss overlays → exit fullscreen → close the drawer.

### Real-time monitoring TUI

- **Traffic monitor (`inspect traffic detail [--interval <ms>] [--once]`):** Streams live snapshots over `/api/v1/cli/stream` across three tabs—**Protocols** (stacked area), **PASS/DROP** (mirrored pass/drop rates), and **Directional**—alongside a 10-second rolling history. Shortcuts: `1`–`3`, `←`/`→`, or `Tab` to switch tabs; `g` to toggle grid/scale; `p` to pause or resume; `r` to reset; `+`/`-` to adjust the refresh interval; and `q` or `Esc` to exit. Pass `--once` to render a single static snapshot without streaming.
- **Latency monitor (`inspect latency detail [--interval <ms>] [--once]`):** Streams an 8-stop latency heatmap over `/api/v1/cli/stream`. Shortcuts: `m` to switch display mode; `s` to switch latency source; `p` to pause or resume; `+`/`-` to adjust the refresh interval; and `q` or `Esc` to exit. Pass `--once` for a single snapshot.

## Operate policies and transactions from the UI

The LAPIS WebUI follows the Network Management Datastore Architecture (RFC 8342) split between `candidate` (staged edits), `running` (active committed policy), and `operational` (live runtime blocks, endpoint sessions, and telemetry).

### Stage and validate candidate changes

1. Sign in with an `operator` or `admin` account and open **DDoS Policy** or **Access Control List**.
2. Acquire a candidate lock in **Commit & Revisions** if multiple operators share the console (`LOCK`, default `300`-second TTL) to prevent concurrent edits.
3. Make your DDoS threshold, service, or Access Control List (ACL) changes. The UI sends merge-patch or JSON-patch updates (`PATCH /api/v1/config/candidate` or `PATCH /api/v1/v5/config`) with a strong `If-Match` `ETag` (`"<INSTANCE_ID>:<GENERATION>"`) so stale browser tabs fail cleanly with `412 Precondition Failed` instead of overwriting newer edits.
4. Open **Commit & Revisions** (`GET /api/v1/review`) to inspect the authoritative `Effective vs Candidate` diff, then run **Validate** (`validate` / `acl/validate`) and **Compile / Shadow Check** (`GET /api/v1/acl/analyze`) to catch anti-lockout conflicts, shadowed ACL rules, or invalid parameters before committing.

### Commit, verify reachability, and confirm

1. Click **Commit / Commit-Confirm** (`POST /api/v1/operations` with `action: "commit"`), choose a trial timeout (`30` seconds default, up to `3600` seconds), and enter an optional revision label.
2. The WebUI requests a persistent confirmed commit (`PERSIST`) so temporary HTTP disconnects do not cancel the trial, and polls until the daemon completes asynchronous A/B bank preparation (`pending_confirm=1`).
3. If `lapisd` is configured with `--confirm-probe <IPV4:PORT>` and XDP is attached, complete the TCP reachability check over the protected ingress path so the daemon marks the trial `verified=1`.
4. Click **Confirm** before the countdown expires to lock in the new revision and persist the active daemon configuration, ACL policy JSON, and revision history snapshot to disk.
5. If reachability fails or the countdown reaches zero without confirmation, the XDP data plane automatically reverts to the fallback bank (`fallback_slot`) in kernel space without operator intervention.

If `lapisd.service` runs with `--oob-mode-switch` in a strictly out-of-band management network, an operator can switch between `OBSERVE` and `ENFORCE` directly from the WebUI header whenever the attachment is healthy and the candidate datastore is clean (`OBSERVE` still requires `admin` privileges).

### Inspect revisions, restore, and roll back

- **Active trial rollback:** While a confirmed commit is pending, click **Rollback** (`rollback` or `cancel-commit`) to revert immediately to the previous running bank.
- **Discard uncommitted draft:** Click **Discard Candidate** (`discard`, unconditionally `admin`) to reset `candidate` back to `running`.
- **Restore an earlier revision:** Open **Commit & Revisions → Revision Tree** (`GET /api/v1/revisions`) to compare saved configuration revisions (`rev-<N>`), select a known-good revision, and click **Restore** (`restore`, `admin` role) to load it into `candidate`, then validate and commit it through the normal confirmed-commit workflow.

### Monitor live telemetry and the operation journal

- **Live dashboard and SSE stream:** **Command Center**, **Blocks & Threats**, and **Network & Services** stream real-time verdict counters, per-protocol modes, interface stats, and ACL logs from `/api/v1/events` over an isolated 8-slot SSE pool so live viewers never block API mutations or emergency rollbacks.
- **Operation Journal (`operations.sqlite3`):** Every mutating operation (`POST /api/v1/operations`) is recorded with its `Idempotency-Key`, actor, timestamp, and outcome in `/var/lib/lapis-webui/operations.sqlite3` (mode `0600`, capped at `10,000` operations, `30` days, `125,000` events, and `256 MiB`). Under systemd, `StateDirectory=lapis-webui` manages this directory automatically; for manual runs, pass `--operations-db <PATH>` if you want to reuse an existing journal. If the database fails to initialize, the background indexer retries every `3` seconds and recovers automatically once the underlying storage issue is resolved.
- **Read-Only Audit Query & Export (`GET /api/v1/audit`):** Administrators (`admin` role with `admin` scope) can paginate and filter indexed daemon audit entries (`limit`, `cursor`, `action`, `result`, `operation_id`, `since_ms`, `until_ms`) and export pages as JSON (`format=json`) or formula-sanitized CSV (`format=csv`) with `Cache-Control: no-store`. Under systemd, grant `lapis-webui.service` read access to `/var/log/lapis/lapisd.audit` via `SupplementaryGroups=lapis-audit` so audit ingestion survives log rotation.
- **Admin Active-Session Management (`GET /api/v1/auth/sessions`, `POST /api/v1/auth/sessions/revoke`):** Administrators can list active browser cookie sessions (identified by opaque SHA-256 digests, never raw session cookies) and revoke a session by `id` (CSRF + mutation rate-limit protected); subsequent HTTP requests from the revoked session immediately fail with `401`. Multi-user CRUD management (`/api/v1/users`) is deferred to `0.2`; local credential files and systemd `LoadCredential` remain authoritative for `0.x`.
- **External Grafana link:** To link **Telemetry History** to an external Grafana dashboard, pass `--grafana-url https://grafana.example.com/d/lapis-console` (or set `LAPIS_GRAFANA_URL`) in a `lapis-webui.service` drop-in. The backend validates that the URL uses `http` or `https`, targets a `/d/<UID>` dashboard path, and contains no embedded credentials.

# Security policy

## Supported versions

LAPIS maintains security fixes for the current LAPIS 0.x release line only. Earlier ABI versions are end of life and do not receive security updates.

| Version | Schema | Security support |
| :--- | :--- | :--- |
| 0.x (`0.1.0`) | `LAPIS_SCHEMA_VERSION == 1` | Supported |
| Pre-0.1.0 | Earlier internal prototypes | Unsupported |

## Reporting a vulnerability

Do not report security vulnerabilities through public issue trackers or pull requests.

Send private vulnerability reports to `security@example.org` (replace with the published maintainer security contact upon camera-ready release). Include:

- Affected component (`src/bpf/`, `src/daemon/`, `src/cli/`, `src/webui/`, or `deploy/`) and LAPIS version or commit reference.
- Reproduction steps, kernel version, network topology (`--standby`, `--host`, or inline), and relevant configuration flags.
- Expected impact and any proof-of-concept packet captures or inputs.

### Response and disclosure timeline

- **Initial acknowledgment:** Within 14 calendar days of receiving your report.
- **Triage and remediation plan:** Confirmed vulnerabilities receive a severity assessment and target patch window.
- **Coordinated disclosure:** Maintainers follow a 90-day coordinated disclosure window from initial report receipt, with earlier coordinated release when a fix is verified and ready.

## Hardened deployment guidance

LAPIS ships hardened systemd unit files under `deploy/systemd/` and defaults management interfaces to loopback:

- **Daemon privileges (`lapisd.service`):** Runs with scoped Linux capabilities (`CAP_BPF`, `CAP_NET_ADMIN`, `CAP_PERFMON`, `CAP_CHOWN`, `CAP_SYS_ADMIN`), `ProtectSystem=strict`, `MemoryMax=512M`, `TasksMax=32`, and `LAPIS_TOPOLOGY_ARGS=--standby` by default so interfaces are not placed into `--enforce` mode until an operator explicitly configures them.
- **WebUI (`lapis-webui.service`):** Runs as the unprivileged `lapis-webui` user with zero capabilities, binds `127.0.0.1:8080`, enables `--secure-cookie`, and loads credentials via systemd `LoadCredential=admin:/etc/lapis/admin.json`.
- **Metrics exporter (`lapis-exporter.service`):** Runs as the unprivileged `lapis-exporter` user with read-only access to `/var/log/lapis` and `InaccessiblePaths` explicitly blocking `/etc/lapis`, `/var/lib/lapis`, `/run/lapis`, `/sys/fs/bpf/lapis`, `/var/log/lapis/lapisd.audit`, and rotated backups `/var/log/lapis/lapisd.audit.lapis-1` through `.lapis-4`.
- **Monitoring loopback warning (`GRAFANA_HTTP_ADDR`):** `deploy/setup_monitoring.sh` binds Prometheus to `127.0.0.1:9090` and defaults `GRAFANA_HTTP_ADDR` to `127.0.0.1` (`GRAFANA_HTTP_PORT=3000`), but writes `GRAFANA_HTTP_ADDR` directly to `/etc/grafana/grafana.ini` without restricting it to loopback. Setting `GRAFANA_HTTP_ADDR` to a non-loopback address such as `0.0.0.0` exposes Grafana beyond localhost. Keep `GRAFANA_HTTP_ADDR=127.0.0.1` and place an authenticated HTTPS reverse proxy in front of Grafana if remote access is needed.

See the [production deployment and operations guide](docs/operations/deployment_production.md) for full hardening and installation steps.

## Known architectural and scope boundaries

LAPIS is an L2–L4 eBPF/XDP network admission and volumetric mitigation engine. Operators deploying LAPIS in production account for the following deliberate scope boundaries:

- **Layer 7 blindness:** XDP inspects L2–L4 headers without terminating or decrypting TLS or QUIC. LAPIS does not mitigate post-handshake Layer 7 attacks such as HTTP/2 Rapid Reset, HTTP Slowloris, credential stuffing, or application-layer injection. Pair LAPIS with an L7 reverse proxy or web application firewall.
- **`--host` mode is not a full host intrusion prevention system:** The `lapis_egress` TC/TCX observer tracks network flows rather than process identity (PID, UID, binary path, or LSM context). A compromised local process can establish verified return paths. Pair `--host` deployments with Linux Security Modules (AppArmor, SELinux, or eBPF LSM) for local process containment.
- **CGNAT RFC 6269 `/32` trade-off:** Without Layer 7 session cookies, XDP cannot distinguish new benign clients from bots sharing a single public IPv4 `/32` carrier-grade NAT address once that `/32` is blocked. Tune heavy-hitter thresholds (`l1u` and `hh_min_pkts`) for known ISP CGNAT prefixes or enforce per-session isolation at Layer 7.
- **Symmetric routing requirement:** Stateful return-path evidence (`tcp_hs`, `tcp_flow`, `dns_q`, `udp_assoc`, `udp_server`, `ipv6_tx`) requires the LAPIS node to observe both ingress and egress traffic for protected flows, either via symmetric RSS/ECMP routing or `--host` deployment on the endpoint. Asymmetric routing breaks return-path verification and causes false positives.
- **Upstream link saturation and full IP reassembly:** XDP cannot mitigate volumetric floods that saturate the upstream physical link before packets reach the NIC, and LAPIS does not perform full IP fragment reassembly. Pair LAPIS with upstream scrubbing or BGP Flowspec/RTBH for link-capacity exhaustion.

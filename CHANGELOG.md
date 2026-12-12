# Changelog

All notable changes to LAPIS are documented in this file.

The format follows Keep a Changelog 1.1.0, and this project adheres to Semantic Versioning 2.0.0 coupled to the kernel dataplane ABI version (`LAPIS_ABI`).

## Versioning and ABI policy

- **Major version (`X.0.0`):** Increments on breaking changes to BPF map schemas (`src/bpf/maps.h`), shared ABI headers (`include/lapis/types.h`), `LAPIS_SCHEMA_HASH`, default pin layout (`/sys/fs/bpf/lapis`), or `lapisctl` wire framing. LAPIS `v5.x` corresponds to `ABI 15`.
- **Minor version (`5.Y.0`):** Adds backward-compatible features, CLI options, metrics, or model artifacts while preserving ABI 15 compatibility.
- **Patch version (`5.Y.Z`):** Delivers bug fixes, verifier hardening, documentation updates, and security patches without changing ABI 15 contracts.
- **Security entries:** Security fixes are listed under a dedicated `### Security` heading with affected component names and CVE identifiers (for example, `CVE-YYYY-NNNNN`) when assigned.

## [Unreleased]

### Added

- Open-source community and governance documentation (`CHANGELOG.md`, `CODE_OF_CONDUCT.md`, verbatim `LICENSES/BSD-2-Clause.txt` and `LICENSES/GPL-2.0-only.txt`, and `.github/` issue and pull request templates).
- Consolidated documentation overhaul across architecture specifications, operational runbooks, and tutorials targeting LAPIS v5 (ABI 15).

### Changed

- Updated `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, and `LICENSE` to reflect ABI 15 paths (`/sys/fs/bpf/lapis`, `include/lapis/`), hardened systemd defaults, and documented architectural scope boundaries.

### Security

- Documented the `GRAFANA_HTTP_ADDR` loopback deployment warning from `deploy/setup_monitoring.sh` and established a 14-day initial response SLA with a 90-day coordinated disclosure window in `SECURITY.md`.

## [5.0.0] - 2026-12-10

### Added

- LAPIS v5 (ABI 15) eBPF/XDP ingress (`lapis_in`), TC/TCX egress observer (`lapis_egress`, `lapis_egress_tc`), cgroup `sock_ops` (`lapis_sockops`), and periodic `bpf_timer` state machine.
- Two-tier in-kernel integer machine learning pipeline (`--detection-mode <macro-only|two-tier|shadow>`) with macro window engines (`--macro-engine <r-plus|hst|loda>`) and micro per-source anomaly scoring (`include/lapis/ml/micro_detector.h`).
- Control plane daemon (`lapis_run`) with role-separated Unix domain socket RBAC (`/run/lapis/lapisd.sock`), confirmed-commit transactions (`lapisctl`), and structured JSONL telemetry (`/var/log/lapis/lapis.jsonl`).
- Hardened systemd service units (`lapisd.service`, `lapis-webui.service`, `lapis-exporter.service`) with `--standby` startup default and loopback-bound WebUI (`127.0.0.1:8080`).
- Automated host, kernel verifier, protocol, fuzzing, and double-blind packaging verification gates (`make ae-smoke`, `make test-host`, `make dist-blind`).

### Security

- Scoped `lapisd.service` Linux capabilities (`CAP_BPF`, `CAP_NET_ADMIN`, `CAP_PERFMON`, `CAP_CHOWN`, `CAP_SYS_ADMIN`) and isolated `lapis-webui.service` and `lapis-exporter.service` under dedicated unprivileged accounts with empty capability sets.

# Changelog

All notable changes to LAPIS are documented in this file.

The format follows Keep a Changelog 1.1.0, and this project adheres to Semantic Versioning 2.0.0 (`0.x` pre-release track, currently `0.1.0` in `pyproject.toml`) coupled to the kernel dataplane ABI version (`LAPIS_SCHEMA_VERSION`).

## Versioning and ABI policy

- **Pre-release track (`0.x`):** LAPIS is currently on the `0.x` pre-release track (`0.1.0`) targeting kernel dataplane schema `LAPIS_SCHEMA_VERSION == 1`. Breaking changes to BPF map schemas (`src/bpf/maps.h`), shared ABI headers (`include/lapis/types.h`), `LAPIS_SCHEMA_HASH`, default pin layout (`/sys/fs/bpf/lapis`), or `lapisctl` wire framing increment `LAPIS_SCHEMA_VERSION`.
- **Minor version (`0.Y.0`):** Adds features, CLI options, metrics, or model artifacts while tracking the active ABI contract.
- **Patch version (`0.Y.Z`):** Delivers bug fixes, verifier hardening, documentation updates, and security patches without changing LAPIS 0.x contracts.
- **Security entries:** Security fixes are listed under a dedicated `### Security` heading with affected component names and CVE identifiers (for example, `CVE-YYYY-NNNNN`) when assigned.

## [Unreleased]

### Added

- Open-source community and governance documentation (`CHANGELOG.md`, `CODE_OF_CONDUCT.md`, verbatim `LICENSES/BSD-2-Clause.txt` and `LICENSES/GPL-2.0-only.txt`, and `.github/` issue and pull request templates).
- Consolidated documentation overhaul across architecture specifications, operational runbooks, reference guides, and tutorials targeting LAPIS 0.x.

### Changed

- Updated `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, and `LICENSE` to reflect LAPIS 0.x paths (`/sys/fs/bpf/lapis`, `include/lapis/`), hardened systemd defaults, and documented architectural scope boundaries.

### Security

- Documented the `GRAFANA_HTTP_ADDR` loopback deployment warning from `deploy/setup_monitoring.sh` and established a 14-day initial response SLA with a 90-day coordinated disclosure window in `SECURITY.md`.

## [0.1.0] - 2026-12-10

### Added

- LAPIS 0.x eBPF/XDP ingress (`lapis_in`), TC/TCX egress observer (`lapis_egress`, `lapis_egress_tc`), cgroup `sock_ops` (`lapis_sockops`), and periodic `bpf_timer` state machine.
- Two-tier in-kernel integer machine learning pipeline (`--detection-mode <macro-only|two-tier|shadow>`) with macro window engines (`--macro-engine <r-plus|hst|loda>` (with `rule` accepted as a legacy alias for `r-plus`), defaulting to engine R) and micro per-source anomaly scoring (`include/lapis/ml/micro_detector.h`).
- Control plane daemon (`lapis_run`) with role-separated Unix domain socket RBAC (`/run/lapis/lapisd.sock`), confirmed-commit transactions (`lapisctl`), and structured JSONL telemetry (`/var/log/lapis/lapis.jsonl`).
- Five hardened systemd units (`lapisd.service`, `lapis-webui.service`, `lapis-exporter.service`, `lapis-topology.socket`, `lapis-topology@.service`) with `--standby` startup default and loopback-bound WebUI (`127.0.0.1:8080`).
- Automated host, kernel verifier, protocol, fuzzing, and double-blind packaging verification gates (`make ae-smoke`, `make test-host`, `make dist-blind`).

### Security

- Scoped `lapisd.service` Linux capabilities (`CAP_BPF`, `CAP_NET_ADMIN`, `CAP_PERFMON`, `CAP_CHOWN`, `CAP_SYS_ADMIN`) and isolated `lapis-webui.service` and `lapis-exporter.service` under dedicated unprivileged accounts with empty capability sets.

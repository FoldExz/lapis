# LAPIS 0.x documentation

Welcome to the LAPIS 0.x documentation hub. The documentation follows the Diátaxis framework so you can move directly to the type of material you need: hands-on learning, task-oriented guides, exact technical specifications, or architectural background.

## Tutorials

Start here if you are building and running LAPIS 0.x for the first time.

- [LAPIS 0.x quickstart tutorial](tutorials/quickstart.md): Build the project, run the smoke test suite, launch `lapis_run` in standby mode, inspect status, and complete a safe candidate transaction cycle.

## How-to guides

Follow these goal-oriented guides to deploy, operate, and benchmark LAPIS 0.x.

- [Production deployment guide](operations/deployment_production.md): Install binaries, configure systemd units and cgroup limits, harden permissions, and bring up Inline or Host topologies in production.
- [WebUI operations guide](operations/webui_guide.md): Configure HTTPS reverse proxies, manage scoped Bearer tokens, inspect telemetry, and run transactional edits through the browser console.
- [Benchmark harness guide](../experiments/benchmarks/README.md): Run reproducible synthetic and replay benchmarks against the LAPIS 0.x detection engines.
- [Three-node testbed guide](../experiments/testbed/README.md): Provision and operate the multi-node evaluation testbed.
- [Node 1 benign traffic generator guide](../experiments/testbed/node1/benign/README.md): Generate realistic background client workloads on the traffic-generator node.

## Reference

Consult these authoritative specifications for LAPIS 0.x invariants, wire protocols, CLI commands, and HTTP endpoints.

- [LAPIS 0.x architecture specification](architecture/architecture_spec.md): Data-plane pipeline stages, XDP and TC hook invariants, Host-mode protocol handling, and LAPIS 0.x map schemas.
- [Programmable ACL architecture](architecture/acl_architecture.md): Two-slot compiled ACL tables, match stages, rate-limiting meters, and anti-lockout validation.
- [Macro detection specification](architecture/macro_detection_spec.md): Fixed-point feature extraction, macro anomaly engines (engine R / `r-plus`, `hst`, `loda`, `dt`, `rf`, `mlp`), and two-tier coordination.
- [LAPIS 0.x control plane specification](architecture/control_plane.md): Daemon startup modes, Unix socket framing, three-tier `SO_PEERCRED` RBAC, sealed `memfd` transfers, atomic A/B bank switching, RFC 6241 confirmed commits, storage namespaces, `boot_id` reconciliation, and WebUI installation.
- [CLI and HTTP API reference](reference/cli_and_api.md): Complete `lapisctl` command registry, wire-protocol mappings, exit codes, and WebUI HTTP API endpoints.
- [Testing, scenario matrix, and evaluation architecture](architecture/testing_architecture.md): Unified seven-pillar verification architecture, 22-engine matrix, and `S1`–`S11` evaluation catalog.
- [Reference index and RFC conformance mapping](reference/README.md): Conformance mapping for IETF RFCs (8519, 9669, 9899, 10065) and CLI/API index.

## Explanation

Read these design notes to understand the durability, concurrency, and crash-recovery guarantees behind the LAPIS 0.x control plane.

- [Asynchronous commit preparation](operations/reliability_notes/async_commit.md): How `commit_writer` stages A/B bank updates without blocking the control socket event loop.
- [Asynchronous confirmation persistence](operations/reliability_notes/async_confirmation.md): How `confirmation_writer` persists confirmed generations after kernel `ADMIN_CONFIRM_TX`.
- [Asynchronous telemetry and audit logging](operations/reliability_notes/async_logging.md): Non-blocking ring buffer consumption, audit reservation slots, and backpressure behavior.
- [Crash recovery and warm restarts](operations/reliability_notes/crash_recovery.md): Reconciling pinned BPF links, `tx_ctrl` state, and staging journals after an unexpected restart.
- [Shared storage recovery](operations/reliability_notes/shared_storage_recovery.md): Handling concurrent lock files and shared storage directories safely across restarts.
- [Storage exhaustion handling](operations/reliability_notes/storage_exhaustion.md): Preserving emergency recovery commands (`CONFIRM`, `ROLLBACK`, `CANCEL-COMMIT`) when disk space runs out.
- [Storage integrity and framing](operations/reliability_notes/storage_integrity.md): Storage format v2 framing, CRC32 verification, and atomic companion `.acl.json` pairing.
- [Storage namespaces and path isolation](operations/reliability_notes/storage_namespaces.md): Configuration storage namespace isolation (`<CONFIG>`), `O_NOFOLLOW` traversal checks, and inode overlap rejection.

## Artifact evaluation and paper reports

Use these documents and figures to reproduce empirical claims and inspect published evaluation results.

- [Artifact evaluation guide](../ARTIFACT.md): End-to-end artifact reproduction steps, hardware expectations, and verification checklist.
- [System evaluation report](../paper/reports/evaluation_report.md): Full system evaluation results covering throughput, latency, mitigation effectiveness, and resource overhead.
- [Six-engine macro detection benchmark](../paper/reports/benchmark_6engines.md): Comparative evaluation across all six macro detection engines.
- [External 10M-packet benchmark report](../paper/reports/external_benchmark_10m.md): High-volume external trace replay results.

### Paper figures inventory

- [Global DDoS mitigation architecture diagram (SVG)](../paper/figures/global_ddos_mitigation_diagram.svg): End-to-end mitigation pipeline overview.
- [Testbed topology diagram (SVG)](../paper/figures/testbed_topology.svg): Vector topology diagram of the multi-node evaluation testbed.
- [Testbed topology diagram (PNG)](../paper/figures/testbed_topology.png): Raster topology diagram of the multi-node evaluation testbed.

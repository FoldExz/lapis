# AGENTS.md — LAPIS Repository Guide for Codex

## Project Overview
LAPIS is a Linux eBPF/XDP + TC/TCX + user-space control-plane DDoS & network admission system (`ABI 15`).

- **Dataplane (`bpf/`, `include/`):** XDP ingress (`lapis_in`), TC/TCX egress observer (`lapis_egress`, `lapis_egress_tc`), cgroup `sock_ops` (`lapis_sockops`), and periodic `bpf_timer` state machine (`bpf/timer.h`).
- **Control Plane (`user/`, `ui/`):** `lapis_run` daemon (`cfg_store.c`, `ctl_server.c`, `netif_xdp.c`, `telemetry.c`, `async_log.c`, `local_scope.c`, `confirm_probe.c`), `lapisctl`, and stdlib WebUI (`ui/lapis_webui.py`).
- **In-Kernel ML (`ml_lapis/`, `ml_proposal/`, `models/`):** 13-feature per-class E13 models (`models/models.h`, `models/models.json`) and 9-feature `LAPIS+A` models (`models/models_prop.h`, `models/models_prop.json`).
- **Testbed & Evaluation (`testbed/`, `eval_suite/`, `tests/`):** 3-VM testbed (`node1`, `node2`, `node3`) configured via `testbed/config.env`, host/kernel tests, and preregistered evaluation suites.
- **Audit Reference:** See `docs/AUDIT-SYNTHESIS.md` for the consolidated 6-role technical audit and P0–P2 remediation priorities.

## Hard Invariants (Do Not Break)
- **ABI 15 contract.** Keep BPF map names (`bpf/maps.h`), the default pin path `/sys/fs/bpf/lapis/abi15`, `include/lapis.h` struct layouts/`LAPIS_SCHEMA_HASH`, and `lapisctl` protocol commands intact unless explicitly updating ABI.
- **eBPF Verifier:** Keep dataplane integer/Q14 fixed-point only (no float), explicit packet bounds checks, bounded loops, and stack < 512 bytes.
- **Pre-Action Invariance:** Never feed post-action drop metrics (`F_DROP`) into ML model inputs.

## Standard Verification Commands
- Build both profiles: `make clean && make all && make PROFILE=production all`
- Host & unit suites: `make test-host protocol-host stress-host test-testbed webui-check`
- Kernel load & verifier tests (requires `sudo -n`): `sudo -n build/loader --load-only build/lapis.bpf.o && sudo -n build/kern_test build/lapis.test.bpf.o`
- ML parity: `python3 ml_lapis/verify_parity_and_kernel.py`

## Tooling & Memory Discipline (MCP)
When `context-mode` and `lemmalog` MCP servers are enabled in Codex:
1. **Large Outputs (`context-mode`):** Prefer `ctx_execute` / `ctx_search` for commands or files with large output (e.g., `make test-*`, `llvm-objdump`, large JSON/CSV/log files) instead of dumping raw output into the context window.
2. **Verified Facts (`lemmalog`):** Query `lemmalog` at the start of a task for previously verified facts, architectural constraints, and known bugs; record newly confirmed facts with exact file paths and test evidence.

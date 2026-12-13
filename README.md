# LAPIS

**Layered Admission and Protection In-Kernel System** — Linux eBPF/XDP DDoS mitigation

> **Status: Active development (`0.x`)**
> LAPIS is currently under active development and is **not yet production-ready**. Internal APIs, control-plane behavior, WebUI workflows, and packaging are still evolving and may change without notice.

LAPIS filters volumetric and protocol-level L3/L4 floods at the Linux XDP ingress hook. It uses an optional TCX or TC egress hook for stateful tracking and provides a C control daemon (`lapis_run`), a CLI (`lapisctl`), and a browser WebUI (`lapis-webui`).

## Current Implementation Status

| Component | Status | Notes |
| :--- | :--- | :--- |
| **XDP / eBPF Data Plane (`src/bpf/`)** | Working (WIP) | BPF maps can be pinned under `/sys/fs/bpf/lapis`. Use `--tc-clsact` on Linux 6.4 and 6.5. |
| **Control Daemon & CLI (`lapis_run`, `lapisctl`)** | Working (WIP) | Unix-socket control protocol, atomic config apply/rollback, ACL & blocklist management. |
| **WebUI & Live CLI Console (`src/webui/`)** | Active Dev | Preact/uPlot dashboard, live telemetry, SSH/CLI console, and socket-activated startup topology helper (`lapis-topology.socket`). |
| **Systemd Deployment (`deploy/`)** | Active Dev | Hardened systemd units (`lapisd`, `lapis-webui`, `lapis-exporter`, `lapis-topology@.service`); deploy/rollback scripts still being refined. |
| **CI & Release Packaging** | Active Dev | GitHub Actions runs builds, host tests, WebUI checks, and archive validation on pushes and pull requests. |

## Requirements

- Linux `>= 6.4` is required for XDP dynamic pointers. Linux `>= 6.6` is recommended for native `tcx/egress`. See the eBPF references for [XDP dynamic pointers](https://docs.ebpf.io/linux/kfuncs/bpf_dynptr_from_xdp/) and [TCX](https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_SCHED_CLS/).
- **Build toolchain:** `clang-18`, `llvm`, `gcc`, `make`, `libbpf-dev`, `bpftool`, `pkg-config`, `python3` (`>= 3.10`).
- **Privileges:** Root or `CAP_BPF` + `CAP_NET_ADMIN` to load and attach XDP/TC programs.

## Quick Start (Development Build)

```bash
# 1. Check local build/kernel prerequisites
./scripts/check_env.sh

# 2. Build BPF objects, lapis_run, and lapisctl
make

# 3. Run host unit tests (no live NIC attachment required)
make test-host
```

To test locally against a pair of interfaces (use `veth` / network namespaces first—do not test on a production NIC):

```bash
sudo ./build/lapis_run build/lapis.bpf.o veth-out veth-in /tmp/lapis.jsonl
sudo ./build/lapisctl inspect status
```

See `docs/operations/webui_guide.md` and `docs/reference/cli_and_api.md` for WebUI startup, systemd units, and CLI commands.

## Repository Layout

```text
include/lapis/   Shared headers and packet parsers
src/bpf/         XDP ingress, tcx/TC egress, ACL, SYN cookies, and eBPF helpers
src/daemon/      lapis_run control daemon, map manager, telemetry, and Unix socket API
src/cli/         lapisctl interactive & scripted CLI
src/webui/       Python backend, startup_topology helper, and Preact frontend
deploy/          systemd units, sysusers, and deploy/rollback script
docs/            Architecture, operations, and CLI/API reference
tests/           Host unit tests, WebUI parity tests, and live netns integration tests
```

## Known Gaps & Next Steps

- Replace placeholder contacts in `SECURITY.md` and `CODE_OF_CONDUCT.md`.

## License

LAPIS is dual-licensed under BSD-2-Clause / GPL-2.0. The BPF object declares `Dual BSD/GPL`. See `LICENSE` and `LICENSES/`.

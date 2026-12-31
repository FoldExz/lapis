# LAPIS

**Layered Admission and Protection In-Kernel System** — Linux eBPF/XDP DDoS mitigation (`LAPIS 0.x`)

> **Status: Active development (`0.1.0`)**
> LAPIS is currently under active development and is **not yet production-ready**. Internal APIs, control-plane behavior, WebUI workflows, and packaging are still evolving and may change without notice.

LAPIS filters volumetric and protocol-level L3/L4 floods at the Linux XDP ingress hook. It uses an optional TCX or TC egress hook for stateful tracking and provides a C control daemon (`lapis_run`, installed as `/usr/local/sbin/lapis_run`), a CLI (`lapisctl`), and a browser WebUI (`lapis-webui`).

## Current implementation status

| Component | Status | Notes |
| :--- | :--- | :--- |
| **XDP / eBPF data plane (`src/bpf/`)** | Working (WIP) | BPF maps are pinned under `/sys/fs/bpf/lapis`. Use `--tc-clsact` on Linux 6.4 and 6.5. |
| **Control daemon and CLI (`lapis_run`, `lapisctl`)** | Working (WIP) | Unix-socket control protocol, atomic config apply/rollback, ACL and blocklist management. |
| **WebUI and live CLI console (`src/webui/`)** | Active dev | Preact/uPlot dashboard, live telemetry, zero-shell Web CLI console, and socket-activated startup topology helper (`lapis-topology.socket`). |
| **Systemd deployment (`deploy/`)** | Active dev | Five hardened systemd units (`lapisd.service`, `lapis-webui.service`, `lapis-exporter.service`, `lapis-topology.socket`, `lapis-topology@.service`); deploy/rollback scripts still being refined. |
| **CI and release packaging** | Active dev | GitHub Actions runs builds, host tests, WebUI checks, and double-blind archive validation on pushes and pull requests. |

## Requirements

- Linux `>= 6.4` is required for XDP dynamic pointers. Linux `>= 6.6` is recommended for native `tcx/egress`. See the eBPF references for [XDP dynamic pointers](https://docs.ebpf.io/linux/kfuncs/bpf_dynptr_from_xdp/) and [TCX](https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_SCHED_CLS/).
- **Build toolchain:** `clang-18`, `llvm`, `gcc`, `make`, `libbpf-dev`, `libelf-dev`, `zlib1g-dev`, `libssl-dev`, `openssl`, `bpftool`, `pkg-config`, `python3` (`>= 3.10`).
- **Privileges:** Root or `CAP_BPF` + `CAP_NET_ADMIN` to load and attach XDP/TC programs.

## Quick start (development build)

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
sudo ./build/lapis_run build/lapis.bpf.o veth-out veth-in /run/lapis/lapis.jsonl
sudo ./build/lapisctl inspect status
```

See the [documentation index](docs/README.md), [WebUI operations guide](docs/operations/webui_guide.md), [CLI and HTTP API reference](docs/reference/cli_and_api.md), and [artifact evaluation appendix](ARTIFACT.md) for deployment, operations, and reproducibility workflows.

## Repository layout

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

## Known gaps and next steps

- Replace `example.org` placeholder contacts in [SECURITY.md](SECURITY.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) upon camera-ready public release (retained intentionally during double-blind review so `make dist-blind` passes).

## License

LAPIS uses a split licensing model: user-space components are licensed under `BSD-2-Clause`, and kernel eBPF dataplane and shared ABI headers (`src/bpf/`, `include/lapis/`) are dual-licensed under `GPL-2.0-only OR BSD-2-Clause` (the compiled BPF object declares `Dual BSD/GPL`). See [LICENSE](LICENSE) and `LICENSES/` for full terms and third-party notices.

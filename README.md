# LAPIS

**Layered Admission and Protection In-Kernel System** — Linux eBPF/XDP DDoS mitigation

> **Status: Active Development (Early Stage / Pre-v1.0)**
> LAPIS is currently under active development and is **not yet production-ready**. Internal APIs, control-plane behavior, WebUI workflows, and packaging are still evolving and may change without notice.

LAPIS filters volumetric and protocol-level L3/L4 floods directly at the Linux XDP ingress hook, paired with an optional `tcx`/TC egress hook for stateful tracking and a local C control daemon (`lapisd`), CLI (`lapisctl`), and browser WebUI (`lapis-webui`).

## Current Implementation Status

| Component | Status | Notes |
| :--- | :--- | :--- |
| **XDP / eBPF Data Plane (`src/bpf/`)** | Working (WIP) | BPF maps pinned under `/sys/fs/bpf/lapis`; requires Linux `>= 6.4` (`>= 6.6` for `tcx/egress`, falls back to `tc` `clsact` on 6.4–6.5). |
| **Control Daemon & CLI (`lapisd`, `lapisctl`)** | Working (WIP) | Unix-socket control protocol, atomic config apply/rollback, ACL & blocklist management. |
| **WebUI & Live CLI Console (`src/webui/`)** | Active Dev | Preact/uPlot dashboard, live telemetry, SSH/CLI console, and socket-activated startup topology helper (`lapis-topology.socket`). |
| **Systemd Deployment (`deploy/`)** | Active Dev | Hardened systemd units (`lapisd`, `lapis-webui`, `lapis-exporter`, `lapis-topology@.service`); deploy/rollback scripts still being refined. |
| **CI & Release Packaging** | Planned | Automated GitHub Actions CI and tagged release binaries are not yet set up. |

## Requirements

- **Linux kernel:** `>= 6.4` required (`bpf_dynptr` kfuncs); `>= 6.6` recommended for native `tcx/egress` (tested on Linux `6.8`).
- **Build toolchain:** `clang`, `llvm`, `gcc`, `make`, `libbpf-dev`, `bpftool`, `pkg-config`, `python3` (`>= 3.10`).
- **Privileges:** Root or `CAP_BPF` + `CAP_NET_ADMIN` to load and attach XDP/TC programs.

## Quick Start (Development Build)

```bash
# 1. Check local build/kernel prerequisites
./scripts/check_env.sh

# 2. Build BPF objects, lapisd, and lapisctl
make

# 3. Run host unit tests (no live NIC attachment required)
make test-host
make webui-check
```

To test locally against a pair of interfaces (use `veth` / network namespaces first—do not test on a production NIC):

```bash
sudo ./build/lapisd --out <outside-iface> --in <inside-iface>
sudo ./build/lapisctl inspect status
```

See `docs/operations/webui_guide.md` and `docs/reference/cli_and_api.md` for WebUI startup, systemd units, and CLI commands.

## Repository Layout

```text
include/lapis/   Shared headers and packet parsers
src/bpf/         XDP ingress, tcx/TC egress, ACL, SYN cookies, and eBPF helpers
src/daemon/      lapisd control daemon, map manager, telemetry, and Unix socket API
src/cli/         lapisctl interactive & scripted CLI
src/webui/       Python backend, startup_topology helper, and Preact frontend
deploy/          systemd units, sysusers, and deploy/rollback script
docs/            Architecture, operations, and CLI/API reference
tests/           Host unit tests, WebUI parity tests, and live netns integration tests
```

## Known Gaps & Next Steps

- Align `SEC("license")` in `src/bpf/lapis.bpf.c` with the repository dual-license (`Dual BSD/GPL`).
- Switch `TICK_SETUP()` in `src/bpf/timer.h` from `bpf_ktime_get_ns()` to `bpf_ktime_get_boot_ns()` for suspend-safe monotonic time.
- Update `scripts/check_env.sh` and `ARTIFACT.md` kernel floor checks from `5.15` to `6.4`.
- Replace placeholder contacts in `SECURITY.md` and `CODE_OF_CONDUCT.md`.
- Add `.github/workflows/ci.yml` for build, `test-host`, and `webui-check` on every PR.

## License

Dual-licensed under BSD-2-Clause / GPL-2.0 — see `LICENSE` and `LICENSES/`.

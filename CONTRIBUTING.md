# Contributing to LAPIS

Thank you for your interest in contributing to LAPIS. This guide explains how to set up a development workflow, run the required verification gates, and submit pull requests that conform to LAPIS 0.x invariants.

All contributors participate under the [Code of Conduct](CODE_OF_CONDUCT.md). If you discover a security vulnerability, do not open a public issue; follow the private disclosure process in the [security policy](SECURITY.md).

## Development workflow

1. Fork the repository and create a topic branch from the default branch using a clear name such as `fix/macro-cusum-bounds` or `docs/control-plane-examples`.
2. Keep each pull request focused on a single logical change. Separate dataplane ABI updates, ML model retraining, and documentation edits into distinct pull requests when possible.
3. Preserve LAPIS 0.x invariants: keep BPF map names in `src/bpf/maps.h`, the default pin path `/sys/fs/bpf/lapis`, struct layouts in `include/lapis/types.h`, and `lapisctl` protocol framing compatible unless the change explicitly proposes a new ABI version.
4. Keep eBPF dataplane code strictly integer and Q14 fixed-point with explicit packet bounds checks, bounded loops, and stack usage under 512 bytes. Never feed post-action drop counters (`F_DROP`) into ML model inputs.
5. Run the local verification gates before opening your pull request.

## Licensing and Developer Certificate of Origin

LAPIS uses a split licensing model documented in the [license summary](LICENSE):

- **User-space components** (`src/daemon/`, `src/cli/`, `src/tools/`, `src/models/`, `src/webui/`, `ml/`, `scripts/`, `tests/`, `experiments/`, `deploy/`, `Makefile`): `BSD-2-Clause` (see [LICENSE](LICENSE) for existing per-file exceptions)
- **Kernel eBPF dataplane and shared ABI headers** (`src/bpf/`, `include/lapis/`): `GPL-2.0-only OR BSD-2-Clause`

Include the matching `SPDX-License-Identifier` header at the top of every new source file you add.

All commits are expected to certify the Developer Certificate of Origin (DCO 1.1) by adding a `Signed-off-by` line to commit messages:

```bash
git commit -s -m "Fix timer window boundary check"
```

By signing off on your commits, you certify that you have the right to submit the contribution under the open-source license indicated in the file and the [license summary](LICENSE).

## Verification gates

Run the following `make` targets before submitting a pull request:

```bash
make ae-smoke
```

`make ae-smoke` verifies the build environment, compiles all eBPF objects and host binaries, and runs the host unit tests (`make test-host`).

Run the host unit suite directly when iterating on C code:

```bash
make test-host
```

Run the anonymity and clean packaging check to confirm that no local filesystem paths, personal email addresses, or excluded directories leak into release archives:

```bash
make check-docs
make dist-blind
```

For dataplane, control-plane protocol, or WebUI changes, also run the relevant extended suites:

```bash
make codegen-check protocol-host stress-host verify-contracts fuzz-ctl webui-check
```

If you have root privileges on a Linux host with BPF support, verify kernel loading and eBPF unit tests:

```bash
sudo build/loader --load-only build/lapis.bpf.o
sudo build/loader --load-only build/lapis.test.bpf.o
sudo build/kern_test build/lapis.test.bpf.o
```

## Pull request checklist

When you open a pull request, fill out the pull request template completely:

- Explain the motivation and scope of the change.
- Confirm whether LAPIS 0.x map schemas, `/sys/fs/bpf/lapis` pin paths, or `lapisctl` commands are affected.
- Paste the passing verification commands you ran (`make ae-smoke`, `make test-host`, `make dist-blind`, and any kernel or WebUI checks).
- Confirm that new files include valid `SPDX-License-Identifier` headers and commits include DCO sign-off.

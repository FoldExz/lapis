# Pull request

## Summary

Describe the motivation for this change and the key files updated.

## Scope and LAPIS 0.x impact

- [ ] Preserves LAPIS 0.x BPF map schemas (`src/bpf/maps.h`), struct layouts (`include/lapis/types.h`), and default pin path (`/sys/fs/bpf/lapis`).
- [ ] Keeps eBPF dataplane code strictly integer and Q14 fixed-point with explicit bounds checks, bounded loops, and no post-action drop counters (`F_DROP`) in ML inputs.
- [ ] Updates documentation (`docs/`, `README.md`, or `CHANGELOG.md`) if user-facing behavior or CLI flags changed.

## Verification gates

Check every command you ran and confirmed passing:

- [ ] `make ae-smoke`
- [ ] `make test-host`
- [ ] `make check-docs`
- [ ] `make dist-blind`
- [ ] Extended host checks (`make codegen-check protocol-host stress-host verify-contracts fuzz-ctl webui-check`), if applicable
- [ ] Kernel load and verifier tests (`build/loader --load-only build/lapis.bpf.o`, `build/kern_test build/lapis.test.bpf.o`), if applicable

## Licensing and governance

- [ ] New source files include the matching `SPDX-License-Identifier` header (`BSD-2-Clause` for user-space, `deploy/`, and `Makefile`; `GPL-2.0-only OR BSD-2-Clause` for `src/bpf/` and `include/lapis/`).
- [ ] Commits include a Developer Certificate of Origin `Signed-off-by` line (`git commit -s`).
- [ ] Contribution complies with `CODE_OF_CONDUCT.md` and `SECURITY.md`.

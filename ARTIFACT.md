# LAPIS v5 (ABI 15) artifact evaluation appendix

## A.1 Abstract

This artifact provides the complete source code, eBPF/XDP dataplane, user-space control plane, automated verification suites, fixed-point machine learning (ML) parity harnesses, and multi-VM benchmarking framework for **LAPIS v5 (ABI 15)**, a two-tier in-kernel adaptive DDoS mitigation system and network intrusion prevention system (NIPS). Evaluators can validate build reproducibility, Linux eBPF verifier acceptance, host and kernel dataplane invariants, and bit-exact Q14 integer ML parity on a single Linux host (*Available*, *Functional*, and *Reusable* criteria). Evaluators with a 2-VM or 3-VM isolated testbed can additionally reproduce the live network-based and host-based empirical comparisons against six external inline engines (*Reproduced* criterion).

## A.2 Description and requirements

### Security, privacy, and ethical notice

- **Privileged kernel operations:** Loading eBPF programs, executing `BPF_PROG_TEST_RUN` kernel tests, attaching XDP/TCX hooks, and creating isolated Linux network namespaces require `root` privileges or the Linux capabilities `CAP_BPF`, `CAP_NET_ADMIN`, and `CAP_SYS_ADMIN` (for `/sys/fs/bpf` pinning and `unshare`).
- **Strict traffic isolation:** Live network-namespace tests execute inside disposable private namespaces (`unshare --mount --net --propagation private`). Multi-VM attack generators transmit exclusively over isolated lab bridges (`192.168.10.0/24`, `192.168.20.0/24`, and RFC 6890 / RFC 2544 benchmark space `198.18.0.0/15`) and require the explicit `--isolated-confirmed` safety flag before sending packets. Never run the traffic generators against production networks or public internet endpoints.
- **Zero external telemetry:** The artifact collects only local kernel, daemon, and testbed metrics. It sends no analytics, crash reports, or outbound telemetry.

### Archival permanence and release stage

- **Archival DOI:** `DOI: [Assigned upon camera-ready archival on Zenodo/ACM DL]`
- **Release lifecycle:**
  1. **Double-blind review (`dist-blind`):** Running `make dist-blind` creates a deterministic archive at `build/lapis-blind.tar.gz` (normalized `SOURCE_DATE_EPOCH=1767225600`, `0:0` numeric ownership, sorted entries, excluding `.git`, `CITATION.cff`, `experiments/results/`, and build outputs) and invokes `python3 scripts/ops/check_anonymity.py build/lapis-blind.tar.gz`. Documentation files in this repository are double-blind clean; however, pre-existing non-documentation Python scripts and test fixtures outside documentation scope still require separate code-level cleanup before `make dist-blind` exits with zero findings across the entire repository.
  2. **Single-blind artifact evaluation:** Evaluators build from the source archive, run the single-host kick-the-tires and Pillar 1 checks, and optionally execute the 2-VM and 3-VM reproduction campaigns.
  3. **Camera-ready open-source release:** Upon camera-ready publication, the permanent archival DOI and `CITATION.cff` metadata file are added to the public release.
- **Runtime outputs:** The `experiments/results/` and `build/` directories are gitignored and absent in clean checkouts. Archived empirical findings from the 261-run baseline and post-remediation study are recorded in [paper/reports/evaluation_report.md](paper/reports/evaluation_report.md), alongside archived v4 macro-engine studies in [paper/reports/benchmark_6engines.md](paper/reports/benchmark_6engines.md) and [paper/reports/external_benchmark_10m.md](paper/reports/external_benchmark_10m.md).

### Hardware and OS matrix

The hardware and operating system requirements match the topology diagram in [paper/figures/testbed_topology.svg](paper/figures/testbed_topology.svg) and the empirical audit in [paper/reports/evaluation_report.md](paper/reports/evaluation_report.md).

| Evaluation tier | Host or VM role | CPU and memory | Operating system and kernel | Network configuration |
| :--- | :--- | :--- | :--- | :--- |
| Core single-host | Local Linux host or VM | `>= 2` vCPUs, `>= 4 GB` RAM | Linux `>= 5.15` (tested on Ubuntu 24.04 LTS, Linux `6.8.0-151-generic`) | Mounted `bpffs` at `/sys/fs/bpf`; disposable `veth` pairs in private `netns` |
| 3-VM / 2-VM physical host | HP Z240 SFF workstation | Intel Core i5-6500 @ 3.20 GHz (4C/4T), 16 GB DDR4 RAM | Proxmox VE 9.2.2 (kernel `7.0.2-6-pve`) | Linux bridges `vmbr0` (`10.0.0.0/24` OOB), `vmbr10` (`192.168.10.0/24`), `vmbr20` (`192.168.20.0/24`) |
| 3-VM / 2-VM Node 1 | `node1-attacker` (generator, benign client, DNS reflectors) | 3 vCPUs, 4 GB RAM | Ubuntu 24.04 LTS (Linux 6.8) | Single-queue VirtIO MTU 1500; `ens21` (`192.168.10.100..107/24`), `ens19` (`10.0.0.101/24`), 4 DNS reflectors (`198.18.0.2, .6, .10, .14`) |
| 3-VM / 2-VM Node 2 | `node2-nips` (DUT inline router or `--host` target) | 2 vCPUs, 4 GB RAM | Ubuntu 24.04 LTS (Linux `6.8.0-151-generic`) | Single-queue VirtIO MTU 1500 (`XDP_FLAGS_DRV_MODE`); `ens18` outside (`192.168.10.2/24`), `ens20` inside (`192.168.20.2/24`), `ens19` (`10.0.0.102/24`) |
| 3-VM Node 3 | `node3-server` (protected victim server) | 2 vCPUs, 4 GB RAM | Ubuntu 24.04 LTS (Linux 6.8) | Single-queue VirtIO MTU 1500; `ens18` (`192.168.20.3/24`), `ens19` (`10.0.0.103/24`); HTTP `8080`, HTTPS `8443`, SSH `22`, DNS `53`, UDP Echo `9000–9002` |

### Software dependencies

Dependencies are split into the core single-host toolchain and the optional 3-VM competitor suite.

#### Core single-host dependencies

The script `scripts/check_env.sh` verifies every core prerequisite:

- **Kernel and filesystem:** Linux `>= 5.15` with `bpffs` mounted at `/sys/fs/bpf` and `>= 2` online CPUs for multi-CPU stress tests.
- **Compilers and utilities:** `clang-18`, `cc`, `make`, `bash`, `openssl`, `bpftool`, `python3 >= 3.10`, and `unshare` (`util-linux`).
- **Development headers:** `libbpf-dev`, `libelf-dev`, `zlib1g-dev`, and `libssl-dev` (OpenSSL headers).

#### Optional 3-VM competitor suite dependencies

Only Pillar 2 cross-engine comparisons on Node 2 require the six external competitor engines and lab utilities:

- **Six external competitor engines:** `nftables` (`nft`), `suricata` (2-queue NFQ inline mode), `snort3` (built from source with `libdaq` `v3.0.29` and Snort `3.13.2.0` into `/usr/local/snort` using `deploy/provisioning/install_snort3.sh` so it does not conflict with Ubuntu's Snort 2.9 package), `xdp-filter`, `ebpf-firewall`, and `xdpfw`.
- **Supporting lab tools:** `tc` (`iproute2`), `mpstat` (`sysstat`), `tshark`, `tcpdump`, `ping`, `arping`, and passwordless SSH (`BatchMode=yes`) with non-interactive `sudo -n` from Node 2 to Node 1 and Node 3.
- Verify competitor availability on Node 2 with `python3 experiments/benchmarks/compare_baselines.py --check-tools`.

## A.3 Setup and kick-the-tires basic test

Run the following single-host steps from the repository root to verify the environment, hardened build, kernel eBPF verifier acceptance, and bit-exact ML parity. Estimated effort: `[5–10 human-minutes (est.) + 0.10–0.20 compute-hours (est.) + 0.5–1.0 GB disk (est.)]`.

1. **Run the single-command smoke suite (`ae-smoke`):**

   This target runs `bash scripts/check_env.sh`, `make all` (default `PROFILE=v5`, `ABI=15`), and `make test-host` (unit, CLI contract, storage safety, ACL compiler, WebUI, and host-emulated dataplane suites). Note that `PROFILE=v5` is the default build profile in `Makefile`; `PROFILE_FLAGS` is empty, so passing `PROFILE=production` (as listed in `experiments/protocols/eval_protocol.json` line 61) is a harmless no-op that builds the same ABI 15 binaries.

   ```bash
   make ae-smoke
   ```

   Expected output ends with passing test summaries:

   ```text
   Environment check passed.
   ...
   src/webui/backend/lapis_webui.py + src/webui/backend/lapis_ui/: syntax OK
   ...
   OK
   ```

2. **Run the Linux kernel eBPF verifier and `BPF_PROG_TEST_RUN` suite:**

   This compiles and loads `build/lapis.bpf.o` and `build/lapis.test.bpf.o` into the running kernel and executes `build/kern_test`.

   ```bash
   sudo make test
   ```

   Expected output verifies both BPF objects load cleanly and all kernel test suites exit with status `0`:

   ```text
   load-only OK: build/lapis.bpf.o
   load-only OK: build/lapis.test.bpf.o
   ...
   PASS
   ```

3. **Verify in-kernel macro Q14 fixed-point parity:**

   Run the macro parity harness to verify 0 mismatches between pure-integer Python and compiled Host C (add `--kernel` with privileges to include Kernel BPF `t_v4_step`):

   ```bash
   python3 ml/pipelines/macro/verify_parity.py
   ```

   Expected output:

   ```text
   [Track A] Python_int vs Host C: <TOTAL_STEPS> steps verified, 0 mismatches ...
   Saved report to ...
   ```

4. **Verify per-source micro LODA Gate 0 falsification:**

   Run the micro-detector falsification harness (pass `--skip-kernel` if running without root privileges):

   ```bash
   python3 ml/pipelines/micro/micro_loda_falsify.py
   ```

   Expected JSON output reports a passing Gate 0 verdict and zero benign block false positives:

   ```json
   {
     "gate0_verdict": "PASS",
     "gate0_checks": {
       "all_benign_block_fpr_zero": true
     }
   }
   ```

5. **Run optional live network-namespace integration tests:**

   ```bash
   sudo unshare --mount --net --propagation private python3 -B tests/live_netns/acl_live.py
   sudo unshare --mount --net --propagation private python3 -B tests/live_netns/post_auth_cgnat_live.py
   sudo LAPIS_TEST_OUT=build python3 -B tests/live_netns/systemd_live.py
   ```

## A.4 Evaluation workflow

The artifact separates **single-host evaluation** (*Functional* and *Reusable* badges: Stage 0 software/kernel checks and Pillar 1 ML parity/falsification) from **multi-VM evaluation** (*Reproduced* badge: Pillar 2 3-VM network campaigns and Pillar 3 2-VM host campaigns).

All campaign parameters, durations, repeat counts, seeds, and pass/fail gates are defined centrally in [experiments/protocols/eval_protocol.json](experiments/protocols/eval_protocol.json) (`schema_version: lapis-eval-protocol-v5.2`, `abi: 15`) and orchestrated by `experiments/benchmarks/eval_protocol.py`.

### Validating and inspecting the evaluation protocol

Validate all scientific, RFC 9411, RFC 2544, and statistical invariants before launching any live stage:

```bash
python3 experiments/benchmarks/eval_protocol.py --validate --plan
```

Print the exact resolved commands for any stage (`stage0`, `p1_ml`, `p2_n1`, `p2_n2`, `p2_n3`, `p2_n3_confirm`, `p2_n4`, `p3_2vm`) without executing them:

```bash
python3 experiments/benchmarks/eval_protocol.py --stage p1_ml --print-commands
```

Execute a stage (append `--resume` to continue an interrupted multi-VM campaign):

```bash
python3 experiments/benchmarks/eval_protocol.py --stage p1_ml --execute
```

Live multi-VM stages (`p2_*` and `p3_2vm`) require a valid Stage 0 qualification stamp (`stage0_passed.json` under `output_root`, written by `--stage stage0 --execute`) unless you pass `--skip-stage0-check`. During `stage0` and live stages, `eval_protocol.py` automatically stops `grafana-server`, `prometheus`, and `prometheus-node-exporter` before execution and restarts them on exit.

### Claim-to-experiment mapping and resource estimates

Lower-bound compute-hours for Pillar 2 and Pillar 3 are derived mathematically from `experiments/protocols/eval_protocol.json` using each campaign's minimum warmup (`warmup_min_s = 25.0 s` or `baseline_s = 25.0 s`), `sustain_s`, and `recovery_s = 60.0 s` (excluding inter-run setup/teardown and any adaptive warmup extension up to `warmup_max_s = 90.0 s`). Human-minutes and disk footprints are explicitly labeled estimated ranges.

| Claim | Experiment and environment | Command | Resource estimate | Primary evidence |
| :--- | :--- | :--- | :--- | :--- |
| `(C1)` Hardened ABI 15 build, Linux BPF verifier acceptance, dataplane/control-plane correctness, and WebUI/testbed unit integrity | `(E1)` Single-host Stage 0 software and kernel suite | `make ae-smoke && sudo make test && make protocol-host stress-host test-testbed webui-check` | `[5–10 human-minutes (est.) + 0.10–0.20 compute-hours (est.) + 0.5–1.0 GB disk (est.)]` | `build/lapis.bpf.o`, `build/lapis_run`, `build/lapisctl`, `tests/` |
| `(C2)` Bit-exact Q14 integer parity (`Python == Host C == Kernel BPF`) and per-source micro LODA Gate 0 falsification and sensitivity ablation | `(E2)` Single-host Pillar 1 ML suite | `python3 experiments/benchmarks/eval_protocol.py --stage p1_ml --execute` | `[5–10 human-minutes (est.) + 0.15–0.30 compute-hours (est.) + 0.2–0.5 GB disk (est.)]` | `ml/pipelines/macro/verify_parity.py`, `ml/pipelines/micro/micro_loda_falsify.py`, `ml/pipelines/micro/ablation_sensitivity.py` |
| `(C3)` Zero-false-block benign stability under clean stress (`s3_benign_stress`) | `(E3)` 3-VM Pillar 2 `N1_clean_baseline` (4 engines × 10 repeats × 385 s = 40 runs) | `python3 experiments/benchmarks/eval_protocol.py --stage p2_n1 --execute` | `[10–15 human-minutes (est.) + >=4.28 compute-hours + 0.5–1.5 GB disk (est.)]` | `experiments/results/final_eval_r2/p2_n1_clean_baseline/summary.json`, [paper/reports/evaluation_report.md](paper/reports/evaluation_report.md) |
| `(C4)` High 5-vector multi-attack mitigation (`>=96%` L3 reduction post-R1) and benign survival at 50 kpps matched load versus six external engines | `(E4)` 3-VM Pillar 2 `N2_matched_load_multi_attack` (9 engines × 10 repeats × 385 s = 90 runs) | `python3 experiments/benchmarks/eval_protocol.py --stage p2_n2 --execute` | `[15–20 human-minutes (est.) + >=9.63 compute-hours + 1.5–3.0 GB disk (est.)]` | `experiments/results/final_eval_r2/p2_n2_matched_load_50k/multi5_summary.json`, [paper/reports/evaluation_report.md](paper/reports/evaluation_report.md) |
| `(C5)` Unsaturated 100 kpps operation (`rx_gap <= 5%`) and higher throughput ceiling up to wire-max | `(E5)` 3-VM Pillar 2 `N3_breaking_point_sweep` (270 sweep runs × 145 s + 18 MSR confirm runs × 385 s = 288 runs) | `python3 experiments/benchmarks/eval_protocol.py --stage p2_n3 --execute && python3 experiments/benchmarks/eval_protocol.py --stage p2_n3_confirm --execute` | `[15–20 human-minutes (est.) + >=12.80 compute-hours + 2.0–4.0 GB disk (est.)]` | `experiments/results/final_eval_r2/p2_n3_breaking_point/breaking_summary.json`, [paper/reports/evaluation_report.md](paper/reports/evaluation_report.md) |
| `(C6)` Tier 2B per-source LODA blocks stealthy low-rate pulsing bots (`s1_lowrate_pulsing`) with zero false blocks and safely abstains on shared-`/24` mimicry (`s2_shared24_mixed`) | `(E6)` 3-VM Pillar 2 `N4_tier2b_live_ablation` (2 scenarios × 3 engines × 10 repeats × 385 s = 60 runs) | `python3 experiments/benchmarks/eval_protocol.py --stage p2_n4 --execute` | `[10–15 human-minutes (est.) + >=6.42 compute-hours + 0.8–2.0 GB disk (est.)]` | `experiments/results/final_eval_r2/p2_n4_tier2b_ablation/summary.json`, [paper/reports/evaluation_report.md](paper/reports/evaluation_report.md) |
| `(C7)` 2-VM host-mode (`--host ens18`) clean egress, attack mitigation, RFC 6192 management isolation, NIST SP 800-94 accounting, and adversarial protocol compliance | `(E7)` 2-VM Pillar 3 `H1` + `H2_H3` (18 + 40 = 58 runs × 385 s) plus targeted security scenarios | `python3 experiments/benchmarks/eval_protocol.py --stage p3_2vm --execute && python3 experiments/benchmarks/host_2vm_security_scenarios.py` | `[15–20 human-minutes (est.) + >=6.20 compute-hours + 1.0–2.5 GB disk (est.)]` | `experiments/results/final_eval_r2/p3_host_2vm_abi15/`, `experiments/benchmarks/host_2vm_security_scenarios.py` |

### Exact lower-bound compute-hour derivation

Summing all campaigns in [experiments/protocols/eval_protocol.json](experiments/protocols/eval_protocol.json):

- **Pillar 2 (3-VM network):** `40` (`N1`, `15,400 s`) + `90` (`N2`, `34,650 s`) + `270` (`N3` sweep, `39,150 s`) + `18` (`N3` MSR confirm, `6,930 s`) + `60` (`N4`, `23,100 s`) = `478` runs (`119,230 s` = `33.12` compute-hours).
- **Pillar 3 (2-VM host):** `18` (`H1`, `6,930 s`) + `40` (`H2_H3`, `15,400 s`) = `58` runs (`22,330 s` = `6.20` compute-hours).
- **Combined Pillar 2 + Pillar 3 total:** **`536` runs = `141,560 s` = `>= 39.32` compute-hours** (excluding Stage 0 live smoke: `2` runs × `145 s` = `0.08` compute-hours, which brings the full protocol including Stage 0 live smoke to `538` runs and `>= 39.40` compute-hours).

### Pass/fail acceptance gates and statistical protocol

The protocol validator (`eval_protocol.py`) and statistical helper (`experiments/benchmarks/eval_stats.py`) enforce these exact gates from `experiments/protocols/eval_protocol.json`:

- **Measurement validity (RFC 9411 / RFC 2544):** `sustain_s >= 300.0 s` for confirmatory campaigns (`>= 60.0 s` for breaking-point sweeps), `sampling_interval_s = 1.0 s < 2.0 s`, `|rx_gap_pct| <= 5.0%`, `clean_failed_tx <= 0.001%` over `>= 100,000` clean operations, and `require_zero_gen_miss_in_stage0 = true`.
- **Warmup and recovery bounds:** `warmup_min_s = 25.0 s`, `warmup_max_s = 90.0 s`, `v5_warmup_min_pop_obs >= 128`, `require_ml_ready = true` (verifying `ml_ready == 1` via `GET v5-status` before attack onset), and `recovery_s = 60.0 s >= v5_block_ttl_s (30.0 s) + recovery_min_margin_s (15.0 s)` with zero stuck blocks (`recovery_stuck_blocks == 0`).
- **Paired inferential statistics:** Two-sided Wilcoxon signed-rank test (`alpha = 0.05`, `min_n_wilcoxon_two_sided = 6`, `recommended_n_holm_multi_engine = 10`) with Holm-Bonferroni multiple-comparison correction, Cliff's delta effect size, 95% bootstrap percentile confidence intervals (`10,000` resamples), and per-repeat engine-order shuffling (`shuffle_engines_per_repeat = true`).
- **Archived reports versus confirmatory protocol:** The archived 261-run study in [paper/reports/evaluation_report.md](paper/reports/evaluation_report.md) used `n = 3` repeats per cell (`mean ± sd` / `mean ± CI95`), whereas `eval_protocol.json` specifies `n = 6..10` repeats per cell (`536` Pillar 2 + Pillar 3 runs) to satisfy two-sided Wilcoxon + Holm-Bonferroni statistical power across all compared engines.

## A.5 Notes on reusability

- **Zero-hardcode protocol customization:** Copy `experiments/protocols/eval_protocol.json`, adjust durations, repeat counts, offered PPS, or engine lists, and pass `--config <CUSTOM_PROTOCOL_JSON>` to `eval_protocol.py`. The validator refuses any `output_root` that overlaps `protected_output_dirs` so archived datasets cannot be overwritten accidentally.
- **Portable testbed configuration:** Override SSH targets, NIC names, MACs, and lab paths without editing scripts by setting `LAPIS_*` environment variables or passing `--env <CUSTOM_CONFIG_ENV>` (see [experiments/testbed/README.md](experiments/testbed/README.md)).
- **Extending engines and workloads:** Add new inline or host competitors in `experiments/benchmarks/baselines.py`, register canonical engine selectors in `experiments/benchmarks/engine_names.py`, or call the standalone seven-protocol benign probe package documented in [experiments/testbed/node1/benign/README.md](experiments/testbed/node1/benign/README.md).
- **Production deployment and control plane:** For production systemd installation, RBAC socket hardening, WebUI setup, and CLI/HTTP API references, see [docs/operations/deployment_production.md](docs/operations/deployment_production.md), [docs/architecture/control_plane.md](docs/architecture/control_plane.md), and [docs/reference/cli_and_api.md](docs/reference/cli_and_api.md).

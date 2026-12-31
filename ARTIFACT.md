# LAPIS `0.x` artifact evaluation appendix

## A.1 Abstract

This artifact provides the complete source code, eBPF/XDP dataplane, user-space control plane, automated verification suites, fixed-point machine learning (ML) parity harnesses, and multi-VM benchmarking framework for **LAPIS `0.x`**, a two-tier in-kernel adaptive DDoS mitigation system and network intrusion prevention system (NIPS). Evaluators can validate build reproducibility, Linux eBPF verifier acceptance, host and kernel dataplane invariants, and bit-exact Q14 integer ML parity on a single Linux host (*Available*, *Functional*, and *Reusable* criteria). Evaluators with a 2-VM or 3-VM isolated testbed can additionally execute the active `campaign` evaluation protocol against external inline and host baselines (*Reproduced* criterion).

## A.2 Description and requirements

### Security, privacy, and ethical notice

- **Privileged kernel operations:** Loading eBPF programs, executing `BPF_PROG_TEST_RUN` kernel tests, attaching XDP/TCX hooks, and creating isolated Linux network namespaces require `root` privileges or the Linux capabilities `CAP_BPF`, `CAP_NET_ADMIN`, and `CAP_SYS_ADMIN` (for `/sys/fs/bpf` pinning and `unshare`).
- **Strict traffic isolation:** Live network-namespace tests execute inside disposable private namespaces (`unshare --mount --net --propagation private`). Multi-VM attack generators transmit exclusively over isolated lab bridges using RFC 2544 / RFC 6890 benchmark address space (`198.18.0.0/15`, IPv6 `2001:2::/48`) and require explicit isolation confirmation (`--isolated-confirmed` or `--live` against a configured lab `config.env`). Never run traffic generators against production networks or public internet endpoints.
- **Zero external telemetry:** The artifact collects only local kernel, daemon, and testbed metrics. It sends no analytics, crash reports, or outbound telemetry.

### Archival permanence and release stage

- **Archival DOI:** `DOI: [Assigned upon camera-ready archival on Zenodo/ACM DL]`
- **Release lifecycle:**
  1. Run `make dist-blind` to build `build/lapis-blind.tar.gz` from eligible Git-tracked files. The target normalizes file order, ownership (`0:0`), and timestamps (`SOURCE_DATE_EPOCH`) and verifies anonymity with `scripts/ops/check_anonymity.py`.
  2. **Artifact evaluation:** Evaluators build from the source archive, run the single-host smoke and ML parity checks, and optionally execute multi-VM campaigns via `experiments.benchmarks.campaign.orchestrator`.
  3. **Camera-ready open-source release:** Upon publication, the permanent archival DOI and `CITATION.cff` metadata file are added to the public release.
- **Runtime outputs:** The `experiments/results/` and `build/` directories are gitignored and absent in clean checkouts. Archived empirical findings from the prior v1/v4 studies are preserved in [paper/reports/evaluation_report.md](paper/reports/evaluation_report.md), [paper/reports/benchmark_6engines.md](paper/reports/benchmark_6engines.md), and [paper/reports/external_benchmark_10m.md](paper/reports/external_benchmark_10m.md).

### Hardware and OS matrix

Active multi-VM defaults are defined in [experiments/testbed/config.env.example](experiments/testbed/config.env.example) and provisioned by `experiments/testbed/setup_testbed_v2.sh` (visualized in [paper/figures/testbed_topology.svg](paper/figures/testbed_topology.svg)).

| Evaluation tier | Host or VM role | CPU and memory | Operating system and kernel | Active dual-stack network defaults (`config.env.example`) |
| :--- | :--- | :--- | :--- | :--- |
| Core single-host | Local Linux host or VM | `>= 2` vCPUs, `>= 4 GB` RAM | Linux `>= 6.4` (tested on Ubuntu 24.04 LTS / Linux `6.8` and Ubuntu 26.04 LTS / Linux `7.0`) | Mounted `bpffs` at `/sys/fs/bpf`; disposable `veth` pairs in private `netns` |
| 3-VM / 2-VM Node 1 | Generator, 7-protocol benign client, DNS reflectors | 4 vCPUs, 4 GB RAM | Ubuntu 24.04 LTS (Linux `6.8`) or Ubuntu 26.04 LTS (Linux `7.0`) | Single-queue VirtIO MTU 1500; `ens21` benign pool `198.18.10.10..17`, reflectors `198.18.200.{2,6,10,14}`, OOB `ens19` (`10.0.0.101/24`) |
| 3-VM / 2-VM Node 2 | DUT inline router or `--host` target | 2 vCPUs, 4 GB RAM | Ubuntu 24.04 LTS (Linux `6.8`) or Ubuntu 26.04 LTS (Linux `7.0`) | Single-queue VirtIO MTU 1500 (`XDP_FLAGS_DRV_MODE`); `ens18` outside, `ens20` inside, OOB `ens19` (`10.0.0.102/24`) |
| 3-VM Node 3 | Protected target server | 2 vCPUs, 4 GB RAM | Ubuntu 24.04 LTS (Linux `6.8`) or Ubuntu 26.04 LTS (Linux `7.0`) | Single-queue VirtIO MTU 1500; VIP `198.18.20.10` / `2001:2:0:20::10`, OOB `ens19` (`10.0.0.103/24`); HTTP `8080`, HTTPS `8443`, benchmark SSH `2222`, DNS `53`, UDP Echo `9000–9002` |

### Software dependencies

#### Core single-host dependencies

`scripts/check_env.sh` checks the following core prerequisites:

- **Kernel, filesystem, and CPUs:** Linux `>= 6.4` (Linux `>= 6.6` recommended for native `tcx/egress`; pass `--tc-clsact` on Linux 6.4–6.5), `bpffs` mounted at `/sys/fs/bpf`, and `>= 2` online CPUs (warning if `< 2`).
- **Compilers and tools checked by `scripts/check_env.sh`:** `clang-18`, `cc`, `openssl`, `bpftool`, and `python3 >= 3.10`.
- **Development headers checked by `scripts/check_env.sh`:** `libbpf-dev`, `libelf-dev`, `zlib1g-dev` (`zlib-dev`), and `libssl-dev` (`openssl-dev`).
- **Additional build and test utilities (not checked by `scripts/check_env.sh`):** `make`, `bash`, and `unshare` (`util-linux`, required for live `netns` tests). On fresh VMs before running `tests/live_netns/systemd_live.py`, provision system accounts/groups once with `sudo systemd-sysusers deploy/sysusers/lapis.conf`.

#### Optional 3-VM competitor suite dependencies

Cross-engine comparisons on Node 2 require the external competitor engines and lab utilities:

- **External competitor engines:** `nftables` (`nft`), `suricata` (7.x / 8.x NFQ inline mode), `snort3` (built with `libdaq` `v3.0.29` and Snort `3.13.2.0` into `/usr/local/snort` via `deploy/provisioning/install_snort3.sh`), `xdp-filter`, `ebpf-firewall`, and `xdpfw`.
- **Supporting lab tools:** `tc` (`iproute2`), `mpstat` (`sysstat`), `tshark`, `tcpdump`, `ping`, optional `arping` (default ARP probes use raw 60 B frames), and passwordless SSH (`BatchMode=yes`) with non-interactive `sudo -n` from Node 2 to Node 1 and Node 3.
- Verify competitor availability on Node 2 with:

```bash
python3 experiments/benchmarks/baselines.py --check-tools
```

## A.3 Setup and kick-the-tires basic test

Run these single-host steps from the repository root to verify the environment, hardened build, Linux eBPF verifier acceptance, and bit-exact Q14 ML parity. Estimated effort: `[5–10 human-minutes (est.) + 0.10–0.20 compute-hours (est.) + 0.5–1.0 GB disk (est.)]`.

1. **Run the single-command smoke suite (`ae-smoke`):**

   This target runs `bash scripts/check_env.sh`, builds the default release profile with `make all`, and executes `make test-host`.

   ```bash
   make ae-smoke
   ```

   Stage 1 prints `Environment check passed.`, followed by build output and passing host unit test summaries (exit code `0`).

2. **Run the Linux kernel eBPF verifier and `BPF_PROG_TEST_RUN` suite:**

   This compiles and loads `build/lapis.bpf.o` and `build/lapis.test.bpf.o` into the running kernel and runs `build/kern_test`:

   ```bash
   sudo make test
   ```

   Both BPF objects must report `load-only OK` and all kernel test suites must exit with status `0`.

3. **Verify in-kernel macro Q14 fixed-point parity:**

   On a clean checkout (where `experiments/results/pcap_calibration_fixtures` is absent), pass `--allow-no-pcap` to verify 0 mismatches across edge, stress, and holdout suites between pure-integer Python and compiled Host C (add `--kernel` with root privileges to include Kernel BPF `t_v4_step`, or pass `--pcap-dir <DIR>` when PCAP fixtures are present):

   ```bash
   python3 ml/pipelines/macro/verify_parity.py --allow-no-pcap
   ```

4. **Verify per-source micro LODA Gate 0 falsification:**

   Run the micro-detector falsification harness (pass `--skip-kernel` without root privileges):

   ```bash
   python3 ml/pipelines/micro/micro_loda_falsify.py
   ```

   Expected JSON output reports `"gate0_verdict": "PASS"` and `"all_benign_block_fpr_zero": true`.

5. **Run optional live network-namespace integration tests:**

   ```bash
   sudo unshare --mount --net --propagation private python3 -B tests/live_netns/acl_live.py
   sudo unshare --mount --net --propagation private python3 -B tests/live_netns/post_auth_cgnat_live.py
   sudo LAPIS_TEST_OUT=build python3 -B tests/live_netns/systemd_live.py
   ```

## A.4 Evaluation workflow

The artifact separates **single-host verification** (*Functional* and *Reusable* badges) from **multi-VM live campaigns** (*Reproduced* badge).

Active live multi-VM campaigns are defined in [experiments/protocols/eval_protocol.json](experiments/protocols/eval_protocol.json) (22 engines, 32 scenarios, 3 hardware profiles: `virtio_single_queue`, `virtio_multi_queue`, `bare_metal_multi_queue`) and orchestrated by `experiments/benchmarks/campaign/orchestrator.py`. The legacy v1 script (`experiments/benchmarks/eval_protocol.py`) is **archived**: `eval_protocol.py --execute` exits with an error directing users to `campaign.orchestrator`, and remains available only for `--validate` and `--plan` inspection.

### Validating and executing `campaign`

1. Validate `eval_protocol.json` and inspect the planned run matrix without running live traffic:

   ```bash
   python3 -m experiments.benchmarks.campaign.orchestrator --profile smoke --validate-only
   python3 -m experiments.benchmarks.campaign.orchestrator --profile smoke --dry-run
   ```

2. Run live preflight and execute a campaign profile (`smoke`, `core`, `extended`, or `soak`) against your testbed `config.env` (note: `--config` takes the **testbed `config.env`** file, defaulting to `experiments/testbed/config.env`, not a protocol JSON):

   ```bash
   python3 -m experiments.benchmarks.campaign.orchestrator \
     --profile smoke --run --live --preflight \
     --config experiments/testbed/config.env
   ```

   Add `--resume` to continue an interrupted `--run`, `--allow-supervised-engines` to include supervised benchmark baselines (`dt`, `rf`, `mlp`), or `--groups` / `--scenarios` / `--repeats` to run a targeted subset. See [experiments/benchmarks/README.md](experiments/benchmarks/README.md) for the full selector table, release gates (`A–F`), and statistical helper usage.

### Claim-to-experiment mapping

| Claim | Experiment and environment | Command | Primary evidence |
| :--- | :--- | :--- | :--- |
| `(C1)` Hardened `0.x` build, Linux BPF verifier acceptance, dataplane/control-plane correctness, and WebUI/testbed unit integrity | `(E1)` Single-host software and kernel suite | `make ae-smoke && sudo make test && make protocol-host stress-host test-testbed webui-check` | `build/lapis.bpf.o`, `build/lapis_run`, `build/lapisctl`, `tests/` |
| `(C2)` Bit-exact Q14 integer parity (`Python == Host C == Kernel BPF`) and per-source micro LODA Gate 0 falsification | `(E2)` Single-host ML parity suite | `python3 ml/pipelines/macro/verify_parity.py --allow-no-pcap && python3 ml/pipelines/micro/micro_loda_falsify.py` | `ml/results/macro_parity_report.json`, `ml/pipelines/macro/verify_parity.py`, `ml/pipelines/micro/micro_loda_falsify.py` |
| `(C3)` Dual-stack benign stability, multi-attack mitigation, breaking-point throughput, Tier 2B ablation, and host/inline security scenarios (`S1–S11`) | `(E3)` Multi-VM `campaign` profiles (`smoke`, `core`, `extended`, `soak`) | `python3 -m experiments.benchmarks.campaign.orchestrator --profile core --run --live --config experiments/testbed/config.env` | `experiments/protocols/eval_protocol.json`, `experiments/benchmarks/campaign/`, [paper/reports/evaluation_report.md](paper/reports/evaluation_report.md) |
| `(C4)` Preregistered `0.x` release-gate validation across deployment profiles `A–F` (`V1–V14`) | `(E4)` Release-gate evaluator | `python3 -m experiments.benchmarks.release_gates plan.json --evidence evidence.json` | `experiments/benchmarks/release_gates.py`, `experiments/benchmarks/shadow_profile.py` |

### Pass/fail acceptance gates and statistical protocol

- **Warmup and recovery discipline:** Warmup requires population convergence (`ml_ready == 1` via `GET ddos-status`) before attack injection; recovery windows validate `recovery_stuck_blocks == 0`.
- **Paired inferential statistics:** `experiments/benchmarks/eval_stats.py` computes two-sided Wilcoxon signed-rank tests (`alpha = 0.05`) with Holm-Bonferroni multiple-comparison correction, Cliff's delta effect size, and 95% bootstrap percentile confidence intervals (`10,000` resamples).
- **Archived reports versus active `campaign`:** The archived 261-run dataset in [paper/reports/evaluation_report.md](paper/reports/evaluation_report.md) used `n = 3` repeats under the v1 harness, whereas `eval_protocol.json` and `campaign` define the active dual-stack `S1–S11` campaign matrix.

## A.5 Notes on reusability

- **Targeted campaign customization:** Customize `campaign` runs without editing source files by passing `--profile <smoke|core|extended|soak>`, `--groups`, `--scenarios`, `--repeats`, `--repeat-indices`, `--seed`, `--hardware-profile`, and `--out-dir` to `python3 -m experiments.benchmarks.campaign.orchestrator`.
- **Portable testbed configuration:** Override SSH targets, NIC names, MACs, and lab paths by copying `experiments/testbed/config.env.example` to `experiments/testbed/config.env`, setting `LAPIS_ENV=<path>` (for Python helpers via `experiments/testbed/common/env.py`), or passing `--config <path>` to `experiments/testbed/setup_testbed_v2.sh` and `campaign.orchestrator` (see [experiments/testbed/README.md](experiments/testbed/README.md)).
- **Extending engines and workloads:** Add new inline or host competitors in `experiments/benchmarks/baselines.py`, register canonical engine selectors in `experiments/benchmarks/engine_names.py`, or invoke the seven-protocol benign probe package documented in [experiments/testbed/node1/benign/README.md](experiments/testbed/node1/benign/README.md).
- **Production deployment and control plane:** For production systemd installation, RBAC socket hardening, WebUI setup, and CLI/HTTP API references, see [docs/operations/deployment_production.md](docs/operations/deployment_production.md), [docs/architecture/control_plane.md](docs/architecture/control_plane.md), and [docs/reference/cli_and_api.md](docs/reference/cli_and_api.md).

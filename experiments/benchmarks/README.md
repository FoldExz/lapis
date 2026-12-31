# LAPIS comparative and stress evaluation suite

This guide explains how to run active `campaign` evaluations, inspect engine selectors and external baselines, evaluate `0.x` release gates (`A–F`), and run the read-only shadow profiler under `experiments/benchmarks/`.

## Suite architecture

| Module or script | Role |
| :--- | :--- |
| `campaign/orchestrator.py` | Active multi-VM campaign orchestrator driven by [experiments/protocols/eval_protocol.json](../protocols/eval_protocol.json) (`smoke`, `core`, `extended`, `soak` profiles) |
| `campaign/live_exec.py` | Live 3-VM and 2-VM executor, preflight checks, and telemetry collection |
| `campaign/scenarios.py` | Scenario definitions (`S1–S11`) and dual-stack workload parameters |
| `campaign/traffic.py` | Attack and benign traffic launch wrappers for `campaign` |
| `campaign/metrics.py` | Per-run and aggregate metric computation and acceptance gate evaluation |
| `campaign/manifest.py` | Campaign manifest, run-state tracking, and `--resume` checkpointing |
| `campaign/latency_history.py` | Latency percentile history export for WebUI benchmark charts |
| `engine_names.py` | Canonical LAPIS `0.x` engine selector registry (13 selectors) and deprecated alias normalizer |
| `eval_stats.py` | Paired statistical analyzer (two-sided Wilcoxon signed-rank, Holm-Bonferroni, Cliff's delta, 95% bootstrap percentile CI) |
| `baselines.py` | Dual-stack config/ruleset generators, lifecycle managers, and `--check-tools` detector for external baselines (`none`, `nftables`, `nftables-tuned`, `suricata`, `suricata-tuned`, `snort3`, `snort3-tuned`, `xdp-filter`, `ebpf-firewall`, `xdpfw`) |
| `micro/xdp_bench.c` | Compiled XDP microbenchmark binary (`build/xdp_bench`, built via `Makefile`) |
| `release_gates.py` | Evaluates preregistered `0.x` release evidence for deployment profiles `A–F` (`V1–V14`) |
| `shadow_profile.py` | Read-only baseline floor profiler operating on labeled benign intervals from daemon JSONL logs |
| `eval_protocol.py` | **Archived v1** protocol validator (`--validate`, `--plan`, `--print-commands`) for [experiments/protocols/eval_protocol.json](../protocols/eval_protocol.json); `--execute` aborts and redirects to `campaign.orchestrator` |
| [`deploy/provisioning/install_snort3.sh`](../../deploy/provisioning/install_snort3.sh) | Builds and installs `libdaq` (`v3.0.29`) and Snort 3 (`3.13.2.0`) into `/usr/local/snort` on Node 2 |

## Canonical engine selectors

Use the 13 canonical LAPIS selector names defined in `experiments/benchmarks/engine_names.py`. Legacy `lapis-v5-*` names remain accepted with a `FutureWarning` and normalize automatically. The six supervised selectors (`dt`, `rf`, `mlp`) are benchmark-only opt-ins requiring `--allow-supervised-engines`.

| Canonical selector | Dataplane mode | Macro engine (`lapis_run` token) | Category |
| :--- | :--- | :--- | :--- |
| `lapis-macro-only-rule` | `macro-only` | `rule` (`R`) | Production-eligible (label-free) |
| `lapis-two-tier-rule` | `two-tier` | `rule` (`R`) | Production-eligible (label-free) |
| `lapis-shadow-rule` | `shadow` | `rule` (`R`) | Production-eligible (shadow) |
| `lapis-macro-only-hst` | `macro-only` | `hst` | Production-eligible (label-free) |
| `lapis-macro-only-loda` | `macro-only` | `loda` | Production-eligible (label-free) |
| `lapis-two-tier-hst` | `two-tier` | `hst` | Production-eligible (label-free) |
| `lapis-two-tier-loda` | `two-tier` | `loda` | Production-eligible (label-free) |
| `lapis-macro-only-dt` | `macro-only` | `dt` | Benchmark opt-in (`--allow-supervised-engines`) |
| `lapis-macro-only-rf` | `macro-only` | `rf` | Benchmark opt-in (`--allow-supervised-engines`) |
| `lapis-macro-only-mlp` | `macro-only` | `mlp` | Benchmark opt-in (`--allow-supervised-engines`) |
| `lapis-two-tier-dt` | `two-tier` | `dt` | Benchmark opt-in (`--allow-supervised-engines`) |
| `lapis-two-tier-rf` | `two-tier` | `rf` | Benchmark opt-in (`--allow-supervised-engines`) |
| `lapis-two-tier-mlp` | `two-tier` | `mlp` | Benchmark opt-in (`--allow-supervised-engines`) |

External baseline selectors (10 total) are `none`, `nftables`, `nftables-tuned`, `suricata`, `suricata-tuned`, `snort3`, `snort3-tuned`, `xdp-filter`, `ebpf-firewall`, and `xdpfw`.

## Run `campaign` evaluations

1. Check external baseline tool readiness on Node 2:

   ```bash
   python3 experiments/benchmarks/baselines.py --check-tools
   ```

2. Validate `experiments/protocols/eval_protocol.json` and inspect the planned matrix without running live traffic:

   ```bash
   python3 -m experiments.benchmarks.campaign.orchestrator --profile smoke --validate-only
   python3 -m experiments.benchmarks.campaign.orchestrator --profile core --dry-run
   ```

3. Run live preflight and execute a campaign profile (`smoke`, `core`, `extended`, or `soak`) using your testbed `config.env` (`--config` specifies the testbed `config.env` file, defaulting to `experiments/testbed/config.env`):

   ```bash
   python3 -m experiments.benchmarks.campaign.orchestrator \
     --profile core --run --live --preflight \
     --config experiments/testbed/config.env
   ```

   Useful orchestrator flags (`experiments/benchmarks/campaign/orchestrator.py`):
   - `--resume`: Resume an interrupted `--run` from the manifest in `--out-dir` (default `experiments/results/campaign`).
   - `--groups`, `--scenarios`, `--engines`, `--repeats`, `--repeat-indices`, `--seed`: Filter campaign cells or adjust repeat counts.
   - `--allow-supervised-engines`: Include supervised benchmark baselines (`dt`, `rf`, `mlp`).
   - `--hardware-profile <virtio_single_queue|virtio_multi_queue|bare_metal_multi_queue>`: Select rate ladders and queue/thread topology from `eval_protocol.json`.
   - `--finalist-wire-max <ENGINES>`, `--soak-seconds <N>`: Run 600-second finalist wire-max cases for comma-separated engines or override soak duration.

4. Compute paired Wilcoxon, Holm-Bonferroni, Cliff's delta, and bootstrap CI comparisons on a campaign summary JSON:

   ```bash
   python3 experiments/benchmarks/eval_stats.py <SUMMARY_JSON> --metric l3_attack_reduction_pct
   ```

*(Legacy note: `python3 experiments/benchmarks/eval_protocol.py --validate --plan` remains available only to inspect the archived v1 protocol in `experiments/protocols/eval_protocol.json`; `--execute` is disabled.)*

## Evaluate `0.x` release gates

`experiments/benchmarks/release_gates.py` evaluates preregistered evidence for a single deployment profile (`A–F`) against [docs/architecture/architecture_spec.md](../../docs/architecture/architecture_spec.md), [docs/architecture/control_plane.md](../../docs/architecture/control_plane.md), and [RFC 9411 Section 4](https://www.rfc-editor.org/rfc/rfc9411.html#section-4).

Fix the kernel, hardware, hook, generation, configuration, and thresholds in `plan.json` before collecting data, then run:

```bash
python3 -m experiments.benchmarks.release_gates plan.json --evidence evidence.json > assessment.json
```

Omitting `--evidence` lists the gates and scenarios that still require evidence. Exit code `0` indicates all profile gates passed, `1` indicates at least one gate failed, and `2` indicates incomplete evidence or invalid input.

The minimum soak duration for every release profile is `600` seconds. Supported profiles (`GATES` in `release_gates.py`):

- **Profile A (Host IPv4 TCX):** `topology: "host"`, `hook: "tcx"`, `ipv6_guard: false`; gates `V1–V8, V12–V14`.
- **Profile B (Host IPv6):** Enables `ipv6_guard: true` and adds `V11`; gates `V1–V8, V11–V14`.
- **Profile C (`clsact` + DNAT):** Validates `hook: "clsact"` and transaction evidence through a DNAT backend (`V4–V5, V7–V8, V13–V14`). *(Implementation note: `release_gates.py` currently checks `kernel == (6, 1)` for Profile C, which diverges from the `>= 6.4` host kernel floor in `scripts/check_env.sh` until updated to `6.4–6.5`.)*
- **Profile D (Macro promotion + Q14 parity):** Includes promotion rollback evidence and Q14 parity verification (`V6, V9–V10, V13–V14`).
- **Profile E (Two-NIC inline IPv4):** `topology: "inline"`, `hook: "xdp-native"`, `ipv6_guard: false`; gates `V1–V2, V4–V6, V8, V12–V14`.
- **Profile F (Two-NIC inline IPv6):** `topology: "inline"`, `hook: "xdp-native"`, `ipv6_guard: true`; gates `V1–V2, V4–V6, V8, V11–V14`.

Run the accompanying host, kernel, and private-namespace overload tests on the same build:

```bash
make all
make protocol-host test-host webui-check test-testbed
make test 'KERN_TEST_RUNNER=sudo -n'
sudo /usr/bin/unshare --mount --net --propagation private \
  /usr/bin/python3 tests/live_netns/overload_mgmt_live.py
```

## Run the read-only shadow profiler

`experiments/benchmarks/shadow_profile.py` computes read-only `floor_pps` recommendations from one labeled benign interval in a daemon JSONL event log. Select `start_ns` and `end_ns` spanning complete windows, use `confirmed_gen_id` from bracketing `health` records, and provide `shadow-plan.json` with `gen_id`, `start_ns`, `end_ns`, `min_windows`, `benign_label_verified`, `egress_observation_complete`, and per-class bounds (`arp`, `icmp`, `tcp`, `udp`, `dns` with `floor_min_abs`, `ceil_max_abs`, and `previous_pps`):

```bash
python3 -m experiments.benchmarks.shadow_profile shadow-plan.json lapis-events.jsonl > recommendation.json
```

The profiler computes the P95 `off_ver` rate per class clamped to operator bounds and retains `previous_pps` whenever evidence is insufficient, health degrades, `window_gen_id` changes, `event_drops` increases, or sketches are sampled. The active kernel policy remains unmodified.

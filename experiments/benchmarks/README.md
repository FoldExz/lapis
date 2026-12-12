# LAPIS comparative and stress evaluation suite

This guide explains how to validate evaluation protocols, run single-engine and multi-engine benchmarks, execute 2-VM host-mode comparisons, verify ABI 15 release gates, and run the read-only shadow profiler under `experiments/benchmarks/`.

## Suite architecture

| Module or script | Role |
| :--- | :--- |
| `eval_protocol.py` | Centralized protocol validator and launcher driven by [experiments/protocols/eval_protocol.json](../protocols/eval_protocol.json) (Stage 0, Pillar 1 ML, Pillar 2 3-VM, Pillar 3 2-VM) |
| `engine_names.py` | Canonical LAPIS v5 engine selector registry and deprecated `lapis-v5-*` alias normalizer |
| `eval_stats.py` | Paired statistical analyzer (two-sided Wilcoxon signed-rank, Holm-Bonferroni, Cliff's delta, 95% bootstrap percentile CI) |
| `baselines.py` & `compare_baselines.py` | Config/ruleset generators, lifecycle managers, and `--check-tools` detector for external inline and host baselines (`nftables`, `suricata`, `snort3`, `xdp-filter`, `ebpf-firewall`, `xdpfw`) |
| `live_ablation.py` | 3-VM live ablation harness for `s1_lowrate_pulsing`, `s2_shared24_mixed`, and `s3_benign_stress` |
| `multi_attack_bench.py` | 5-vector adaptive morphing multi-attack benchmark (ARP, ICMP, TCP, UDP, DNS) with concurrent 7-protocol benign probes and fail-closed `ml_ready` warmup polling |
| `breaking_point.py` | Zero-PCAP breaking-point PPS sweep (`50k..wire-max`) recording 1 Hz kernel, host, and benign telemetry |
| `paced_eval.py` | Paired 3-VM RFC 9411 paced harness comparing macro engines across 60 s warmup, 300–600 s sustain, and 60 s recovery |
| `compare_host_2vm.py` | 2-VM host-mode (`--host ens18`) multi-run benchmark covering XDP, TCX, `sock_ops`, outbound client traffic, and management-plane isolation |
| `host_2vm_security_scenarios.py` | Targeted 2-VM host-mode adversarial scenarios (`syn_evasion_tfo`, `cgnat_post_auth_containment`, `ipv6_extension_nd_guard`) |
| `summarize_enforce.py` | Aggregates run directories into JSON and Markdown tables (mitigation ratio, TTM, RFC 9411 benign SR and P95/P99 latency, CPU%, RSS) |
| `release_gates.py` | Evaluates preregistered ABI 15 release evidence for deployment profiles A–E (V1–V14) |
| `shadow_profile.py` | Read-only baseline floor profiler operating on labeled benign intervals from ABI 15 daemon JSONL logs |
| `runners/run_multi_attack_10m.sh` | Shell wrapper for 5-vector multi-attack campaigns with `--detach` (`setsid`) and `--resume` support |
| `runners/run_breaking_point.sh` | Shell wrapper for breaking-point sweeps with `--detach` and `--resume` support |
| `runners/run_final_campaigns.sh` | Detached orchestrator for Campaigns 4A and 4B with automatic monitoring service stop/restore |
| `runners/run_lapis_campaign.sh` | End-to-end 36-job campaign wrapper for legacy `lapis_controller.py` PCAP collection |
| `deploy/provisioning/install_snort3.sh` | Builds and installs `libdaq` (`v3.0.29`) and Snort 3 (`3.13.2.0`) into `/usr/local/snort` on Node 2 |

## Canonical engine selectors

Use the canonical selector names defined in `experiments/benchmarks/engine_names.py`. Legacy `lapis-v5-*` names remain accepted with a `FutureWarning` and normalize automatically:

| Canonical selector | Dataplane mode | Macro engine | Deprecated alias |
| :--- | :--- | :--- | :--- |
| `lapis-macro-only-rule` | `macro-only` | `rule` | `lapis-v5-macro` |
| `lapis-two-tier-rule` | `two-tier` | `rule` | `lapis-v5-twotier` |
| `lapis-shadow-rule` | `shadow` | `rule` | `lapis-v5-shadow` |
| `lapis-macro-only-hst` | `macro-only` | `hst` | `lapis-v5-macro-hst` |
| `lapis-macro-only-loda` | `macro-only` | `loda` | `lapis-v5-macro-loda` |
| `lapis-two-tier-hst` | `two-tier` | `hst` | `lapis-v5-twotier-hst` |
| `lapis-two-tier-loda` | `two-tier` | `loda` | `lapis-v5-twotier-loda` |

External baseline selectors are `none`, `nftables`, `suricata`, `snort3`, `xdp-filter`, `ebpf-firewall`, and `xdpfw`.

## Run protocol-driven evaluations

1. Validate `experiments/protocols/eval_protocol.json` and print the campaign plan:

   ```bash
   python3 experiments/benchmarks/eval_protocol.py --validate --plan
   ```

2. Inspect the resolved commands for a stage (`stage0`, `p1_ml`, `p2_n1`, `p2_n2`, `p2_n3`, `p2_n3_confirm`, `p2_n4`, or `p3_2vm`):

   ```bash
   python3 experiments/benchmarks/eval_protocol.py --stage p2_n2 --print-commands
   ```

3. Run Stage 0 preflight first to generate the qualification stamp (`stage0_passed.json`), then execute live stages (add `--resume` to continue after an interruption):

   ```bash
   python3 experiments/benchmarks/eval_protocol.py --stage stage0 --execute
   python3 experiments/benchmarks/eval_protocol.py --stage p2_n2 --execute --resume
   ```

4. Compute paired Wilcoxon, Holm-Bonferroni, Cliff's delta, and bootstrap CI comparisons on any summary JSON:

   ```bash
   python3 experiments/benchmarks/eval_stats.py experiments/results/final_eval_r2/p2_n2_matched_load_50k/multi5_summary.json \
     --metric l3_attack_reduction_pct
   ```

## Run individual Node 2 benchmarks

Check baseline tool readiness (`nft`, `suricata`, `snort3`, `xdp-filter`, `ebpf-firewall`, `xdpfw`):

```bash
python3 experiments/benchmarks/compare_baselines.py --check-tools
```

Run a 10-minute matched-load multi-attack campaign (pass `--pps 0` for wire-max or `--detach` to survive SSH disconnects):

```bash
bash experiments/benchmarks/runners/run_multi_attack_10m.sh \
  --pps 50000 --seconds 600 --repeats 3 --ip-mode disjoint --disjoint-ips 4096
```

Run a breaking-point PPS sweep:

```bash
bash experiments/benchmarks/runners/run_breaking_point.sh \
  --profile mix --pps-list 50000 100000 150000 200000 0 --seconds 60 --repeats 3
```

Summarize a run directory into JSON and Markdown reports:

```bash
python3 experiments/benchmarks/summarize_enforce.py \
  --runs-dir experiments/results/compare_v2 \
  --out-json experiments/results/compare_v2/comparison_summary.json \
  --out-md experiments/results/compare_v2/comparison_summary.md
```

## Run 2-VM host-mode benchmarks

Execute the 2-VM host-mode (`--host ens18`) benchmark comparing engines on Node 2 against external traffic from Node 1:

```bash
python3 experiments/benchmarks/compare_host_2vm.py \
  --engines none lapis-macro-only-rule lapis-two-tier-rule nftables \
  --runs 3 --seconds 600 --pps 50000 --isolated-confirmed
```

Run the targeted 2-VM host-mode adversarial protocol compliance scenarios (`syn_evasion_tfo`, `cgnat_post_auth_containment`, and `ipv6_extension_nd_guard`):

```bash
python3 experiments/benchmarks/host_2vm_security_scenarios.py \
  --engines lapis-two-tier-rule --duration-s 10 --grant-ttl 15
```

Each run writes structured telemetry (`run_summary.json`, `events.jsonl`, `daemon.stderr`, and per-run probe metrics), and multi-run comparisons emit `comparison_report.json`, `comparison_report.md`, and `all_runs_summary.csv`.

## Evaluate ABI 15 release gates

`experiments/benchmarks/release_gates.py` evaluates preregistered evidence for a single deployment profile (A–E) against the contracts in [docs/architecture/architecture_spec.md](../../docs/architecture/architecture_spec.md), [docs/architecture/control_plane.md](../../docs/architecture/control_plane.md), and [RFC 9411 Section 4](https://www.rfc-editor.org/rfc/rfc9411.html#section-4).

Fix the kernel, hardware, hook, generation, configuration, and thresholds before collecting data, then run:

```bash
python3 -m experiments.benchmarks.release_gates plan.json --evidence evidence.json > assessment.json
```

Omitting `--evidence` lists the gates and scenarios that still require evidence. Exit code `0` indicates all profile gates passed, `1` indicates at least one gate failed, and `2` indicates incomplete evidence or invalid input.

The minimum soak duration for every release profile is `600` seconds. Profile requirements:

- **Profile A (Host IPv4 TCX):** `topology: "host"`, `hook: "tcx"`, `ipv6_guard: false`.
- **Profile B (Host IPv6):** Enables `ipv6_guard: true` and requires scenario V11.
- **Profile C (Linux 6.1 `clsact` + DNAT):** Uses Linux 6.1, `clsact`, and transaction evidence through a DNAT backend.
- **Profile D (Macro promotion + Q14 parity):** Includes promotion rollback evidence and Q14 parity verification.
- **Profile E (Two-NIC inline IPv4):** Uses `topology: "inline"`, `hook: "xdp-native"`, `ipv6_guard: false`, native-pair lifecycle evidence in V5, and dual-NIC endpoint transaction evidence in V12.

Example `plan.json` structure for Profile A (replace placeholder hashes and SLO values with your actual build artifacts and service targets):

```json
{
  "profile": "A",
  "gen_id": 12345,
  "deployment": {
    "abi": 15,
    "kernel": "6.8.0-151-generic",
    "hardware": "<HOST_AND_NIC_MODEL>",
    "hook": "tcx",
    "topology": "host",
    "feature_set": "<TESTED_FEATURE_SET>",
    "ipv6_guard": false,
    "dnat": false,
    "object_sha256": "<64_HEX_OBJECT_SHA256>",
    "config_sha256": "<64_HEX_CONFIG_SHA256>"
  },
  "development_sessions": ["dev-001"],
  "slo": {
    "services": {
      "http": {"min_requests": 1000, "max_p99_ms": 100},
      "dns": {"min_requests": 1000, "max_p99_ms": 30}
    },
    "pps": 20000,
    "bps": 20000000,
    "cps": 100,
    "sessions": 1000,
    "soak_seconds": 600,
    "measurement_max_seconds": 5,
    "timer_jitter_ns": 5000000,
    "min_benign_sessions": 60,
    "min_attack_sessions": 60,
    "max_fpr_upper95": 0.05,
    "max_fnr_upper95": 0.05
  }
}
```

Populate `evidence.json` with `plan_sha256`, matching `gen_id` and `deployment` objects, and SHA-256-verified relative file references:

- `gates`: Per-scenario evidence objects (for example, `gates.V6.frozen_maps` with `status`, `path`, and `sha256`) covering V1–V12.
- `flash`: Independent session entries (`session_id`, `attack`, `predicted_attack`, `path`, `sha256`, plus `shape` set to `flash_crowd` or `shared_source` for benign sessions) preserving `capture_id`, `clock_id`, `mono_start_ns`, and `mono_sustain_end_ns`. The evaluator rejects duplicate capture IDs, overlapping intervals on the same clock, and sessions listed in `development_sessions`, and computes 95% Clopper-Pearson upper bounds on FPR and FNR for V13 following [Arp et al., USENIX Security 2022](https://www.usenix.org/conference/usenixsecurity22/presentation/arp).
- `soak`: References to `quiet`, `services`, and `measurements`. `measurements` includes `clock_id`, `lru_full`, `rss_single_queue`, `conntrack_active`, optional `probe_clock_alignment`, and per-interval records (`start_ns`, `end_ns`, `offered_packets`, `offered_bits`, `new_connections`, `min_active_sessions`, `offered_valid`, `management_requests`, `management_success`, `oom`, `softlockup`, `event_drops`, `timer_jitter_ns`, `sketch_factor`, and `mgmt_reserved_passes`). V14 verifies sampling and management-quota activation, minimum offered rates across all intervals, `>= 99.5%` service success rate, and `P99 <= 2x` quiet baseline.

Run the accompanying host, kernel, and private-namespace overload tests on the same build:

```bash
make all
make protocol-host test-host webui-check test-testbed
make test 'KERN_TEST_RUNNER=sudo -n'
sudo /usr/bin/unshare --mount --net --propagation private \
  /usr/bin/python3 tests/live_netns/overload_mgmt_live.py
```

## Run the read-only shadow profiler

`experiments/benchmarks/shadow_profile.py` computes read-only `floor_pps` recommendations from one labeled benign interval in an ABI 15 daemon JSONL event log (`abi == 15`). Select `start_ns` and `end_ns` spanning complete windows, use `confirmed_gen_id` from bracketing `health` records, and provide `shadow-plan.json` with `gen_id`, `start_ns`, `end_ns`, `min_windows`, `benign_label_verified`, `egress_observation_complete`, and per-class bounds (`arp`, `icmp`, `tcp`, `udp`, `dns` with `floor_min_abs`, `ceil_max_abs`, and `previous_pps`):

```bash
python3 -m experiments.benchmarks.shadow_profile shadow-plan.json lapis-events.jsonl > recommendation.json
```

The profiler computes the P95 `off_ver` rate per class clamped to operator bounds and retains `previous_pps` whenever evidence is insufficient, health degrades, `window_gen_id` changes, `event_drops` increases, or sketches are sampled. The active kernel policy remains unmodified. For background on ring-buffer telemetry and baseline profiling practices, see the [Linux BPF ring buffer documentation](https://docs.kernel.org/6.8/bpf/ringbuf.html), [PAN-OS CPS baseline guidance](https://docs.paloaltonetworks.com/ngfw/administration/zone-protection-and-dos-protection/zone-defense/take-baseline-cps-measurements-for-setting-flood-thresholds/how-to-measure-cps), and [Cloudflare Adaptive DDoS Protection](https://developers.cloudflare.com/ddos-protection/managed-rulesets/adaptive-protection/).

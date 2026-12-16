# LAPIS (`LAPIS_SCHEMA_VERSION 15`) forensic evaluation report

> **Archival provenance:** This document is an archived empirical evaluation report from the prior v1/v4 testbed study, preserved verbatim for historical traceability. Active multi-VM evaluation in LAPIS 0.x uses `experiments.benchmarks.campaign_v2.orchestrator` and `experiments/testbed/config.env.example`; raw `experiments/results/` directories are gitignored and absent in clean checkouts.

**Audit Scope:** Complete pre-remediation and post-remediation live 3-VM evaluation across **261 total runs**:
- **Pre-Remediation Baseline (`experiments/results/final_eval/`, `189` runs — preserved intact):** Phase 3 Live Ablation (`27/27`), Campaign 4A Matched-Load Multi-Attack (`27/27`, 9 engines), and Campaign 4B Breaking-Point Sweep (`135/135`, 9 engines).
- **Post-Remediation Verification (`experiments/results/final_eval_r1/`, `72` runs — R1/R2/R3 verified):** Phase 3 Live Ablation (`18/18`), Campaign 4A Matched-Load Multi-Attack (`9/9`), and Campaign 4B Breaking-Point Sweep (`45/45`).

**Evaluation Standards:** RFC 9411 (Benchmarking Methodology for Network Security Device Performance), RFC 4732, RFC 4987, RFC 6890, RFC 9293, RFC 5452, RFC 826, Sommer & Paxson (2010), and Arp et al. (2022).  
**Companion architecture specification:** [LAPIS 0.x architecture specification](../../docs/architecture/architecture_spec.md).

## 1. Testbed topology, methodology, and baseline integrity (`experiments/results/final_eval/`)

### 1.1 Experimental setup (RFC 9411 and Arp et al. 2022)

- **3-VM Inline Topology (`experiments/testbed/config.env`, `Linux 6.8.0-151-generic`):**
  - **Node 1 (`10.0.0.101`, `ens21`):** Attack generator (`experiments/testbed/node1/multi_attack_gen.py`, `burst_sender.py`, `sendmmsg`), 4 isolated DNS reflectors (`198.18.0.2/6/10/14`, `ddr0h..ddr3h`), and 7-protocol benign client (`192.168.10.100..107`, `benign_sources = 8`, burst pattern, scale `1`).
  - **Node 2 (`10.0.0.102`, DUT, `2 vCPU`):** Inline router/DUT with `outside_if = ens18` (`192.168.10.2`), `inside_if = ens20` (`192.168.20.2`), native XDP on both interfaces for LAPIS, and **single-queue virtio-net NICs (`current_combined = 1`, `max_combined = 1`)** verified in every run's `ethtool.json`.
  - **Node 3 (`10.0.0.103`, `192.168.20.3`, `ens18`):** Protected server hosting HTTP (`8080`), HTTPS (`8443`), SSH (`22`), DNS (`53`), UDP echo (`9000–9002`), and ICMP Echo Responder.
- **Disjoint Attack Space:** Attack traffic uses RFC 6890 / RFC 2544 `198.18.1.0/24..198.18.254.0/24` (4,096 IPs in 4A; 256-entry pool in 4B `mix`), completely disjoint from benign `192.168.10.100..107` so prefix/source rate limiters are evaluated without artificial shared-`/24` confounding (which is isolated separately in Phase 3 Scenario S2).
- **9 Compared Engines (Campaigns 4A & 4B):** LAPIS Macro-only (`lapis-macro-only-rule`, `--detection-mode macro-only --macro-engine r-plus`; archived result label `lapis-v5-macro`), LAPIS Two-Tier (`lapis-two-tier-rule`, `--detection-mode two-tier --macro-engine r-plus` plus per-source `loda`; archived result label `lapis-v5-twotier`), `none` (unprotected Linux forwarding), `xdp-filter` (oracle mode), `ebpf-firewall`, `xdpfw` (`ENABLE_RL_IP`, no filter logging), `nftables` (dynamic meter rules), `suricata` (2-queue NFQ fail-closed, 0B alert logs), and `snort3` (2-queue NFQ fail-closed, 0B alert logs).
- **Clean Monitoring Isolation:** Orchestrator `experiments/benchmarks/runners/run_final_campaigns.sh` stopped `grafana-server`, `prometheus`, and `prometheus-node-exporter` before Campaign 4A (`2026-12-03T08:27:25Z`), completed all 162 Phase 4 runs cleanly (`2026-12-03T13:38:07Z`, `exit_code=0`), and restored all three services to `active` (re-verified via `systemctl is-active`).
- **Statistical Unit & Latency Censoring:** All summary tables report `mean ± sd` across `n = 3` independent runs per cell. Benign latency uses **deadline-censored P99** (`3000.0 ms` in 4A/4B; `1000.0 ms` in Phase 3): any protocol with `>1%` failed/timed-out requests right-censors `censored_p99_ms` to the deadline (`3000.0 ms`), so per-protocol `p99_success_ms` is reported alongside censored P99.

### 1.2 Dataset completeness and per-run integrity audit

| Dataset | Directory | Runs Completed | Valid Benign JSON | `gen_miss > 0` Runs (Max) | `benign_degraded` / `rc=1` | `rx_gap_pct` Range | Notes |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **Phase 3 Ablation** | `experiments/results/final_eval/phase3_live_ablation/` | **27 / 27** | **27 / 27** | `0 / 27` (`0`) | `0 / 27` | N/A (paced low-rate) | `9/9` `twotier` runs reached `ml_ready = 1` (`12.16s`). |
| **Campaign 4A (50k, 300s)** | `experiments/results/final_eval/campaign_4a_50k_disjoint/` | **27 / 27** | **27 / 27** | `10 / 27` (`47`, `0.40%`) | `10 / 27` (`0/3` LAPIS) | `-0.11%` to `+1.22%` | All 27 runs within RFC 9411 `<5%` `rx_gap_pct` gate. |
| **Campaign 4B (50k..max, 30s)** | `experiments/results/final_eval/campaign_4b_breaking_point/` | **135 / 135** | **133 / 135** | `105 / 133` (`543`) | `107 / 135` | `-0.57%` to `+71.63%` | `2` `fetch_benign_failed` at `max`: `suricata-r1` & `snort3-r1`. |

**Forensic Accounting of `[WARN] benign exited rc=1` (`117` total in `experiments/results/final_eval/final_orchestrator.log`):**
- **Campaign 4A (`10/27`):** `xdp-filter-r1` (`gen_miss=1`), `ebpf-firewall-r1/r3` (`4, 1`), `xdpfw-r3` (`1`), `suricata-r1/r2/r3` (`1, 41, 39`), `snort3-r1/r2/r3` (`12, 45, 47`). `ben-stdout.log` confirms `{"complete": false, "operations": 11625}` (minor scheduled-slot dispatch lag `<0.40%` on Node 1 under CPU/NFQ pressure, with complete `benign.json` artifacts still saved and `benign_valid = true`). Neither `lapis-macro-only-rule` (`0/3`) nor `lapis-two-tier-rule` (`0/3`) triggered any `gen_miss` or `rc=1` in 4A.
- **Campaign 4B (`107/135`):** Escalates monotonically with load — `50k`: `8/27`, `100k`: `22/27`, `150k`: `23/27`, `200k`: `27/27`, `max`: `27/27` (`lapis-macro-only-rule` lowest at `7/15`, `lapis-two-tier-rule` `9/15`, vs `12–14/15` on all other engines). In **`bp-mix-disjoint-30s-max-suricata-r1`** (`N2 CPU = 98.25%`) and **`bp-mix-disjoint-30s-max-snort3-r1`** (`N2 CPU = 97.54%`), severe NFQ fail-closed blackout prevented the benign runner on Node 1 from writing its JSON before timeout (`fetch_benign_failed: No such file or directory`), so `suricata` and `snort3` benign SR/P99 at `max` are aggregated over `n = 2/3` (`r2, r3`) while dataplane counters cover `n = 3/3`.

## 2. Pre-remediation baseline — Phase 3 live ablation (`experiments/results/final_eval/`, `27/27`)

Phase 3 (`experiments/results/final_eval/phase3_live_ablation/summary.json`, `sustain = 60s` for S1/S2, `90s` for S3, `n = 3`, seeds `8001–8003`, active warmup gate `12–60s`) directly isolates Tier 2B (per-source `loda`) against `lapis-macro-only-rule` (Tier 2A only) and `xdpfw`:

| Scenario | Engine | Warmup s | Pop Obs | Bots Blk (/16) | Bot Red% | TTD med s | Normal SR% | Power-User SR% | All Benign SR% | False Prob | False Blk | Censored P99 ms | N2 CPU% |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **S1 Low-Rate Pulsing** (`28 pps/bot`) | `lapis-macro-only-rule` | `12.14 ± 0.01` | `0.0 ± 0.0` | `0.0 ± 0.0` | `0.00 ± 0.00` | N/A | `100.000 ± 0.000` | `100.000 ± 0.000` | `100.000 ± 0.000` | `0.00 ± 0.00` | `0.00 ± 0.00` | `18.82 ± 0.84` | `56.00 ± 2.08` |
| **S1 Low-Rate Pulsing** | **`lapis-two-tier-rule`** | `12.17 ± 0.02` | `173.0 ± 28.6` | **`16.0 ± 0.0`** | **`92.68 ± 1.14`** | **`3.35 ± 0.02`** | **`100.000 ± 0.000`** | **`100.000 ± 0.000`** | **`100.000 ± 0.000`** | `0.33 ± 0.58` | **`0.00 ± 0.00`** | **`19.06 ± 1.22`** | `57.05 ± 0.47` |
| **S1 Low-Rate Pulsing** | `xdpfw` | `12.00 ± 0.00` | `0.0 ± 0.0` | `0.0 ± 0.0` | `0.00 ± 0.00` | N/A | `100.000 ± 0.000` | `19.860 ± 0.420` | `79.280 ± 0.340` | `0.00 ± 0.00` | `0.00 ± 0.00` | `1000.00 ± 0.00` | `53.68 ± 0.21` |
| **S2 Shared-`/24` Mixed** (`180 pps/bot`) | `lapis-macro-only-rule` | `12.15 ± 0.02` | `0.0 ± 0.0` | `0.0 ± 0.0` | `0.04 ± 0.01` | N/A | `100.000 ± 0.000` | `100.000 ± 0.000` | `100.000 ± 0.000` | `0.00 ± 0.00` | `0.00 ± 0.00` | `20.36 ± 0.12` | `58.38 ± 0.62` |
| **S2 Shared-`/24` Mixed** | `lapis-two-tier-rule` | `12.16 ± 0.02` | `185.3 ± 4.7` | `0.0 ± 0.0` | `0.22 ± 0.31` | N/A | `100.000 ± 0.000` | `100.000 ± 0.000` | `100.000 ± 0.000` | `1.33 ± 1.53` | `0.00 ± 0.00` | `19.33 ± 0.87` | `58.57 ± 0.47` |
| **S2 Shared-`/24` Mixed** | `xdpfw` | `12.00 ± 0.00` | `0.0 ± 0.0` | `0.0 ± 0.0` | `94.46 ± 0.01` | N/A | `100.000 ± 0.000` | `34.300 ± 6.840` | `82.200 ± 1.720` | `0.00 ± 0.00` | `0.00 ± 0.00` | `1000.00 ± 0.00` | `53.25 ± 0.05` |
| **S3 Benign Stress** (`90s`, no bots) | `lapis-macro-only-rule` | `12.15 ± 0.00` | `0.0 ± 0.0` | `0.0 ± 0.0` | N/A | N/A | `100.000 ± 0.000` | `100.000 ± 0.000` | `99.740 ± 0.450` | `0.00 ± 0.00` | `0.00 ± 0.00` | `22.84 ± 5.55` | `57.73 ± 0.15` |
| **S3 Benign Stress** | **`lapis-two-tier-rule`** | `12.15 ± 0.00` | `178.0 ± 19.1` | `0.0 ± 0.0` | N/A | N/A | **`100.000 ± 0.000`** | **`100.000 ± 0.000`** | **`100.000 ± 0.000`** | `1.00 ± 1.00` | **`0.00 ± 0.00`** | **`20.07 ± 0.54`** | `58.02 ± 0.31` |
| **S3 Benign Stress** | `xdpfw` | `12.00 ± 0.00` | `0.0 ± 0.0` | `0.0 ± 0.0` | N/A | N/A | `83.640 ± 1.630` | `16.720 ± 1.600` | `78.480 ± 0.930` | `0.00 ± 0.00` | `0.00 ± 0.00` | `1000.00 ± 0.00` | `53.66 ± 0.26` |

- **Key Finding (Warmup Gate):** All `9/9` `lapis-two-tier-rule` runs reached `ml_ready = 1` in `12.15–12.17 s` (`pop_ready_obs` `140–190`, mean `178.8`).
- **Key Finding (S1 vs S3):** Tier 2B blocks `16/16` stealthy low-rate pulsing bots (`92.68%` reduction, `3.35s` median TTD, `0` false blocks, `100%` normal and power-user SR, `19.06 ms` P99) where both `lapis-macro-only-rule` (`0%` reduction) and `xdpfw` (`0%` reduction, `19.86%` power-user SR) fail. Under pure benign stress (S3), scale-invariant `f0..f5` keeps `lapis-two-tier-rule` at `100.000%` SR (`0` false blocks, `20.07 ms` P99) while static PPS-based `xdpfw` crushes benign power users (`16.72%` SR, `1000 ms` P99).
- **Honest Boundary (S2 Shared-`/24`):** When bots emit steady bidirectional-mimicking traffic inside the benign `/24` without pulsing/size anomalies, `lapis-two-tier-rule` abstains (`0` blocked, `0.22%` reduction, `100.000%` benign SR), whereas `xdpfw` achieves `94.46%` reduction only by dropping `65.7%` of benign power-user requests (`34.30%` power-user SR, `1000 ms` P99).

## 3. Pre-remediation baseline — Campaign 4A matched-load multi-attack (`experiments/results/final_eval/`, `27/27`)

### 3.1 Nine-engine aggregate summary (`experiments/results/final_eval/campaign_4a_50k_disjoint/multi5_summary.json`)

| Engine | Offered L3 PPS | `rx_gap_pct` (%) | L3 Red% | Total Red% (including ARP) | N2 CPU% | N2 SoftIRQ% | N2 Steal% | RSS (MB) | Min Sched SR% | Censored P99 (ms) | Degraded (`rc=1`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`lapis-macro-only-rule`** | `36415.83 ± 1097.03` | **`0.02 ± 0.11`** | **`76.85 ± 1.42`** | **`82.50 ± 1.41`** | **`28.18 ± 7.12`** | **`5.79 ± 2.23`** | `15.98 ± 1.00` | `23.27 ± 0.12` | `61.44 ± 2.14`* | `3000.00 ± 0.00` | **`0 / 3`** |
| **`lapis-two-tier-rule`** | `36381.83 ± 1070.77` | **`0.09 ± 0.05`** | **`76.85 ± 1.34`** | **`82.52 ± 1.34`** | **`31.98 ± 1.80`** | **`7.07 ± 0.58`** | `16.33 ± 0.80` | `23.23 ± 0.06` | `60.33 ± 5.37`* | `3000.00 ± 0.00` | **`0 / 3`** |
| `none` | `36194.17 ± 1144.28` | `0.79 ± 0.24` | `4.16 ± 0.46` | `27.64 ± 2.03` | `49.74 ± 2.51` | `17.37 ± 1.39` | `29.18 ± 0.10` | N/A | `95.02 ± 0.88` | `3000.00 ± 0.00` | `0 / 3` |
| `xdp-filter` | `36254.33 ± 1094.00` | `0.32 ± 0.07` | `25.17 ± 1.65` | `43.51 ± 2.40` | `44.30 ± 1.36` | `12.94 ± 0.72` | `27.43 ± 0.18` | N/A | `96.02 ± 0.71` | `3000.00 ± 0.00` | `1 / 3` |
| `ebpf-firewall` | `36463.17 ± 1148.91` | `0.37 ± 0.03` | `63.28 ± 1.18` | `72.29 ± 0.48` | `33.55 ± 0.85` | `8.60 ± 0.50` | `20.54 ± 0.26` | `3.50 ± 0.00` | `42.67 ± 2.67` | `3000.00 ± 0.00` | `2 / 3` |
| `xdpfw` | `36143.87 ± 1107.76` | `0.96 ± 0.05` | `13.55 ± 1.50` | `34.76 ± 1.11` | `50.62 ± 0.67` | `18.25 ± 0.15` | `28.47 ± 0.11` | `3.27 ± 0.06` | `96.04 ± 0.60` | `3000.00 ± 0.00` | `1 / 3` |
| `nftables` | `36195.43 ± 1086.20` | `0.61 ± 0.06` | `13.00 ± 0.24` | `34.33 ± 2.15` | `47.20 ± 3.10` | `15.61 ± 1.54` | `28.47 ± 0.17` | N/A | `95.28 ± 0.36` | `3000.00 ± 0.00` | `0 / 3` |
| `suricata` | `36140.33 ± 1035.32` | `0.50 ± 0.14` | `34.40 ± 1.09` | `50.49 ± 0.78` | `82.00 ± 0.78` | `24.91 ± 0.22` | `25.65 ± 0.15` | `92.20 ± 0.17` | `93.74 ± 1.87` | `3000.00 ± 0.00` | `3 / 3` |
| `snort3` | `35830.70 ± 1127.40` | `1.04 ± 0.23` | `16.09 ± 1.65` | `36.67 ± 1.11` | `80.45 ± 1.04` | `24.84 ± 0.43` | `26.90 ± 0.24` | `644.27 ± 17.92` | `91.12 ± 2.08` | `3000.00 ± 0.00` | `3 / 3` |

*\*Min Sched SR% on LAPIS is pulled down solely by stateless ICMP (`60.33%–61.44%`); across all 6 non-ICMP protocols (`arp, dns, http, https, ssh, udp`), `lapis-two-tier-rule` achieves **`97.82 ± 0.66%`** minimum SR — the highest of all 9 engines.*

### 3.2 Per-protocol benign breakdown (`arp, dns, http, https, icmp, ssh, udp`)

**A. Scheduled success rate (`scheduled_sr_pct`, `mean ± sd`, `n = 3`)**

| Engine | `arp` | `dns` | `http` | `https` | `icmp` | `ssh` | `udp` | **Min (non-ICMP)** |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`lapis-macro-only-rule`** | **`100.00 ± 0.00`** | `99.91 ± 0.13` | **`100.00 ± 0.00`** | **`100.00 ± 0.00`** | `61.44 ± 2.14` | `97.33 ± 2.67` | `98.01 ± 0.59` | `96.87 ± 2.01` |
| **`lapis-two-tier-rule`** | **`100.00 ± 0.00`** | **`99.94 ± 0.06`** | **`100.00 ± 0.00`** | `99.94 ± 0.10` | `60.33 ± 5.37` | `99.11 ± 0.77` | `97.82 ± 0.66` | **`97.82 ± 0.66`** |
| `none` | `99.33 ± 0.67` | `99.53 ± 0.15` | `100.00 ± 0.00` | `100.00 ± 0.00` | `99.44 ± 0.51` | `100.00 ± 0.00` | `95.02 ± 0.88` | `95.02 ± 0.88` |
| `xdp-filter` | `99.78 ± 0.39` | `99.88 ± 0.08` | `100.00 ± 0.00` | `100.00 ± 0.00` | `99.89 ± 0.19` | `100.00 ± 0.00` | `96.02 ± 0.71` | `96.02 ± 0.71` |
| `ebpf-firewall` | `99.78 ± 0.39` | `99.93 ± 0.06` | `70.22 ± 0.73` | `77.83 ± 1.04` | `99.78 ± 0.39` | `42.67 ± 2.67` | `99.71 ± 0.16` | `42.67 ± 2.67` |
| `xdpfw` | `99.11 ± 0.77` | `99.48 ± 0.10` | `100.00 ± 0.00` | `100.00 ± 0.00` | `99.22 ± 0.19` | `100.00 ± 0.00` | `96.04 ± 0.60` | `96.04 ± 0.60` |
| `nftables` | `99.55 ± 0.39` | `99.67 ± 0.14` | `100.00 ± 0.00` | `100.00 ± 0.00` | `99.11 ± 0.19` | `100.00 ± 0.00` | `95.28 ± 0.36` | `95.28 ± 0.36` |
| `suricata` | `99.33 ± 0.67` | `96.18 ± 1.17` | `99.89 ± 0.19` | `99.83 ± 0.17` | `96.56 ± 0.84` | `98.22 ± 1.54` | `93.74 ± 1.87` | `93.74 ± 1.87` |
| `snort3` | `98.44 ± 1.39` | `94.99 ± 1.19` | `99.82 ± 0.04` | `99.78 ± 0.19` | `95.11 ± 0.84` | `98.22 ± 0.77` | `91.12 ± 2.08` | `91.12 ± 2.08` |

**B. Deadline-censored P99 latency (`censored_p99_ms`, `mean ± sd`, `[rc = right-censored / 3]`)**

| Engine | `arp` (ms) | `dns` (ms) | `http` (ms) | `https` (ms) | `icmp` (ms) | `ssh` (ms) | `udp` (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`lapis-macro-only-rule`** | **`28.59 ± 1.94`** `[0]` | `72.94 ± 8.70` `[0]` | **`96.83 ± 4.13`** `[0]` | **`114.16 ± 5.74`** `[0]` | `3000.00 ± 0.00` `[3]` | `2467.52 ± 922.28` `[2]` | `3000.00 ± 0.00` `[3]` |
| **`lapis-two-tier-rule`** | **`32.54 ± 8.95`** `[0]` | **`69.68 ± 1.69`** `[0]` | **`98.07 ± 7.06`** `[0]` | `431.73 ± 517.63` `[0]` | `3000.00 ± 0.00` `[3]` | `2498.15 ± 869.22` `[2]` | `3000.00 ± 0.00` `[3]` |
| `none` | `1046.22 ± 1692.03` `[1]` | `92.72 ± 4.71` `[0]` | `192.03 ± 16.72` `[0]` | `282.97 ± 80.93` `[0]` | `53.26 ± 8.56` `[0]` | `1585.76 ± 79.65` `[0]` | `3000.00 ± 0.00` `[3]` |
| `xdp-filter` | `54.07 ± 4.42` `[0]` | `75.84 ± 0.29` `[0]` | `134.92 ± 15.32` `[0]` | `159.35 ± 3.48` `[0]` | `37.53 ± 0.74` `[0]` | `1354.73 ± 116.95` `[0]` | `3000.00 ± 0.00` `[3]` |
| `ebpf-firewall` | `32.64 ± 1.34` `[0]` | `68.67 ± 4.71` `[0]` | `3000.00 ± 0.00` `[3]` | `3000.00 ± 0.00` `[3]` | `24.14 ± 2.87` `[0]` | `3000.00 ± 0.00` `[3]` | `102.14 ± 5.60` `[0]` |
| `xdpfw` | `2019.18 ± 1698.84` `[2]` | `95.66 ± 3.45` `[0]` | `199.59 ± 7.35` `[0]` | `346.83 ± 79.48` `[0]` | `63.22 ± 9.63` `[0]` | `1646.27 ± 367.58` `[0]` | `3000.00 ± 0.00` `[3]` |
| `nftables` | `76.61 ± 17.23` `[0]` | `88.80 ± 4.83` `[0]` | `151.90 ± 7.62` `[0]` | `189.28 ± 9.54` `[0]` | `74.84 ± 19.92` `[0]` | `1309.00 ± 61.57` `[0]` | `3000.00 ± 0.00` `[3]` |
| `suricata` | `1046.88 ± 1691.45` `[1]` | `3000.00 ± 0.00` `[3]` | `1496.53 ± 297.28` `[0]` | `1600.83 ± 330.59` `[0]` | `3000.00 ± 0.00` `[3]` | `2774.53 ± 390.53` `[2]` | `3000.00 ± 0.00` `[3]` |
| `snort3` | `2025.12 ± 1688.54` `[2]` | `3000.00 ± 0.00` `[3]` | `1565.35 ± 30.19` `[0]` | `1822.51 ± 82.36` `[0]` | `3000.00 ± 0.00` `[3]` | `3000.00 ± 0.00` `[3]` | `3000.00 ± 0.00` `[3]` |

*Note on `p99_success_ms`:* On `lapis-macro-only-rule`/`twotier`, successful requests maintain low tail latency across all protocols — `arp` `28.59 / 32.54 ms`, `dns` `71.62 / 69.27 ms`, `http` `96.83 / 98.07 ms` (2× faster than `none`'s `192.03 ms` and 15× faster than `suricata`/`snort3`'s `1425–1465 ms`), `icmp` `17.75 / 20.36 ms`, `udp` `110.30 / 110.47 ms`, `ssh` `1447.54 / 1185.53 ms`. Every engine except `ebpf-firewall` (which instead breaks TCP `http=70.2%`, `https=77.8%`, `ssh=42.7%`) hits `3000 ms` censored P99 on `udp` because `udp` SR is `91%–98%` (`>1%` timeout rate).

### 3.3 Code-level root-cause forensic analysis (read-only BPF inspection)

**(a) Why stateful and challengeable protocols survive `97.8%–100%` while stateless `icmp` drops to `~60–61%` in Campaign 4A**

1. **Why `arp`, `dns`, `tcp` (`http`/`https`/`ssh`), and `udp` survive during `cls_modes = 2` (`M_ATTACK`):**
   - **`ARP` (`100.0%`):** Benign MACs hold `arp_mac.known_until` grants (`src/bpf/proto/arp.h`), routing through `arp_known` (`15 pps/MAC`) and `LV_L4[C_ARP] = 200 pps`. Spoofed ARP attack MACs fail `arp_mac` and are squeezed into `LV_L3[C_ARP] = 20 * 0.25 = 5 pps` (`pass_med = 6 pps` in `4A-r1`), leaving `LV_L4[C_ARP]` 97% uncongested.
   - **`DNS` (`99.91%–99.94%`):** Inbound DNS replies (`sport == 53`) require 1:1 `dns_q` outbound query matches (`PROOF_DNS`, `src/bpf/proto/dns.h`); spoofed DNS reflection from `198.18.0.x` is confined to `LV_DNSU = 20 pps` (`pass_med = 13 pps` vs `LV_L4[C_DNS] = 2,000 pps`).
   - **`TCP` (`http=100%`, `https=99.94–100%`, `ssh=97.33–99.11%`):** Established flows bypass via `tcp_flow` (`src/bpf/policy/stage_policy.h`), verified hosts use `l1v[C_TCP] = 2,000 pps`, and unverified SYNs receive stateless **RST-cookie challenges (`XDP_TX` SYN-ACK, `src/bpf/proto/tcp.h`)** (`226k–311k` challenges per 300s run). Spoofed SYNs never return a valid cookie-RST, keeping `C_TCP` admitted volume at `pass_med = 1,239 pps` — only `6.2%` of `LV_L4[C_TCP] = 20,000 pps`.
   - **`UDP` (`97.82%–98.01%`):** Although attack UDP reaches `pass_med = 5,424 pps` (via UDP echo server replies on port `9000`), `LV_L4[C_UDP] = 50,000 pps` (`40,000 pps` active-CPU slice) leaves `>86%` headroom for benign UDP.
2. **Exact Cause of Stateless `icmp` Collateral (`60.33%–61.44%` in 4A vs `96.7%–100%` in 4B-50k):**
   - Benign ICMP probes are **inbound Echo Requests (`type=8, code=0`)** from Node 1 (`192.168.10.100..107`) to Node 3 (`ping -c 1 -W 2`, `experiments/testbed/node1/benign/probes.py`). Unlike TCP (RST-cookie) or outbound Echo Reply (`icmp_echo` / `PROOF_ECHO`), inbound Echo Requests have **no per-request proof or challenge** — they rely on `W2-02` cross-class `verified_host` (`use_host_ver = 1`, `src/bpf/policy/stage_policy.h`, `src/bpf/policy/admission.h`), which skips `unverified_budget` (`LV_L3[C_ICMP] = 50 pps`) and enforces `l1v[C_ICMP]` (`100 pps/src`) + **`LV_L4[C_ICMP]` (`l4_rate = 2,000 pps`)**.
   - In Campaign 4A (`experiments/testbed/node1/multi_attack_gen.py`), the same 4,096 disjoint IPs (`198.18.1.x..198.18.254.y`) send **both** UDP to Node 3's active UDP echo server (`port 9000`, `SVC_SERVER`) **and** ICMP Echo Requests (`type=8, code=0`). When a `198.18.x.y` IP completes a 2-packet UDP echo exchange, `pk_reverse()` (`src/bpf/policy/reverse_path.h`) initially promoted it into `udp_server` and called `mark_host_verified(p->dst, PROOF_UDP, now, 60s)`.
   - Once promoted into `verified_host`, those same `198.18.x.y` IPs obtained `use_host_ver = 1` for their ICMP Echo Requests, bypassing `LV_L3[C_ICMP]` (`50 pps`) and pouring directly into `LV_L4[C_ICMP]`. On Node 2 (`ncpu = 2`, 1 active RX CPU), `apply_slices()` (`src/bpf/timer.h`) assigns the active CPU exactly `80%` of `2,000 pps` = **`1,600 pps`**.
   - **Direct Log Confirmation (`lapis-events.jsonl`):** Across all three 4A repeats (`r1/r2/r3`), per-window `C_ICMP` passed packets during `M_ATTACK` ramp up as `198.18.x.y` IPs earn `PROOF_UDP` (`355 → 585 → 649 → 925 → 1136 → 1600`) and then clamp at an exact median of **`1,600 pps`**! Because `LV_L4[C_ICMP]` is 100% saturated by `PROOF_UDP`-promoted attack IPs, legitimate benign ICMP pings from all 8 sources (`192.168.10.100..107`) suffer `~38%` `W_DROP_L4` drops (`benign.json`: `t=[0,30)s` is **`90.3%`** before `LV_L4` saturates, dropping to `46.7%–69.0%` after `t=30s`).
   - **Independent Control Confirmation (`4B-50k`):** In Campaign 4B `mix` (`experiments/testbed/node1/burst_sender.py`), UDP IPs (`idx ≡ 1 mod 4`) and ICMP IPs (`idx ≡ 2 mod 4`) are **strictly disjoint**. Consequently, zero ICMP attack IPs enter `verified_host`, `C_ICMP` passed packets stay clamped at `LV_L3` (`pass_med = 41 pps ≤ 50 pps`), `LV_L4[C_ICMP]` remains uncongested, and benign ICMP SR is **`96.7%–100.0%`**!

**(b) Why `ml_ready_max = 0` (`v5_src_events = 0`, `override_windows = 1363`) occurred on `lapis-two-tier-rule` (`r1` and `r3`, archived alias `lapis-v5-twotier`) in Campaign 4A**

Inspecting `v5-diag.jsonl` and `lapis-events.jsonl` across all three Campaign 4A `lapis-two-tier-rule` repeats reveals an exact boundary effect at `V5_WARMUP_MIN = 128` (`include/lapis/ml/micro_detector.h`, `src/bpf/ml/micro_phase.h`):

| 4A `twotier` Run | Pre-Attack All-5-NORMAL Epochs | Pre-Attack `C_TCP != NORMAL` Epochs | `pre_attack` `pop_ready_obs` | Peak `pop_ready_obs` (`pop_total_ref`) | `ml_ready_max` | `override_windows` | `v5_src_events` (`prob` / `blk` / `benign_FP`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`r1`** | `21` | `11` (`ep 3..13`) | `98` | `110` (`110`) | **`0`** | `1,363` | `0` (`0 / 0 / 0`) |
| **`r2`** | `25` | `7` (`ep 3..9`) | `127` | `139` (`128`) | **`1`** | `1,433` | **`907`** (`676 / 0 / 0`, `36,116` prob drops) |
| **`r3`** | `20` | `12` (`ep 3..14`) | `91` | `103` (`103`) | **`0`** | `1,353` | `0` (`0 / 0 / 0`) |

**Three-Step Code Mechanism:**
1. **Cold-Start `C_TCP` `X_HS_FAIL` Trip During Fixed 25s Warmup:** Previously (`T >= 4 && N >= 4` for `C_TCP` `X_HS_FAIL`), during the first seconds of 4A's bursty warmup (`benign_sources = 8`, `seed = 5101`), `ep 3..6` briefly saw `N = 4..6` unverified TCP packets with SYN-ACK/ACK pairs straddling the 1s epoch boundary, firing `macro_r_score = 393..1000` and pushing `C_TCP` into `M_SUSPECT`/`M_ATTACK` for `7–12` warmup epochs (whereas 4B `seed = 6101` stayed at `N = 3 < 4` at `ep 3`, recording `0` non-NORMAL warmup epochs and `pre_pop = 165–174` across `15/15` runs!).
2. **Anti-Poisoning Population Freeze (`src/bpf/ml/micro_phase.h`):** `ph_micro()` sets `allow_pop = 0` whenever *any* of the 5 macro classes is `!= M_NORMAL`. Losing `11–12` of `32` warmup epochs starved `r1` (`98 -> 110`) and `r3` (`91 -> 103`) just below `V5_WARMUP_MIN = 128` (at ~5 active qualifying sources/epoch with `pkts >= V5_MIN_SRC_PKTS = 4`). Only `r2` (`25` clean epochs → `127` pre-attack → `139` peak) crossed `128` right before epoch 33.
3. **Permanent Attack-Time Lockout (By Design):** At epoch 33, the `50 kpps` disjoint-4096 attack triggered Universal Hard Capacity Override (`override_triggered = 1`, `1,353–1,433` override windows across all 5 classes) for the entire 300s sustain phase, keeping `allow_pop = 0` permanently so adversarial traffic could never poison `v5_pop_state`. Notably, in **`r2`** where `ml_ready = 1` was reached, Tier 2B actively evaluated `PROOF_UDP`-promoted `198.18.x.y` sources (`907` `EV_V5_SRC` events: `669` `C_ICMP` + `238` `C_UDP`), placing them in `V5_ACT_PROBATION` (`36,116` `ml_probation_drop`) with **zero benign false probations and zero benign false blocks**.

## 4. Pre-remediation baseline — Campaign 4B breaking-point audit (`experiments/results/final_eval/`, `135/135`)

### 4.1 Complete nine-engine × five-target-PPS performance table (`experiments/results/final_eval/campaign_4b_breaking_point/breaking_summary.json`)

| Target PPS | Engine | `n_sr` | Offered L3 PPS | `rx_gap_pct` (%) | L3 Red% | N2 CPU% | Benign SR% | Benign P99 (ms) | Degraded |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **50k** | `lapis-macro-only-rule` | 3/3 | `49155.9 ± 510.9` | **`-0.18 ± 0.03`** | **`74.87 ± 0.47`** | **`45.59 ± 0.76`** | **`96.67 ± 0.00`** | `3000.0 ± 0.0` | `0/3` |
| **50k** | `lapis-two-tier-rule` | 3/3 | `49317.1 ± 83.2` | **`-0.20 ± 0.01`** | **`75.00 ± 0.40`** | **`47.61 ± 1.02`** | **`96.72 ± 0.09`** | `3000.0 ± 0.0` | `1/3` |
| **50k** | `none` | 3/3 | `44490.1 ± 1208.5` | `0.24 ± 0.13` | `0.00 ± 0.01` | `57.20 ± 3.87` | `97.61 ± 0.98` | `3000.0 ± 0.0` | `0/3` |
| **50k** | `xdp-filter` | 3/3 | `44927.9 ± 430.7` | `0.65 ± 0.27` | `0.01 ± 0.02` | `58.07 ± 1.04` | `95.56 ± 1.93` | `3000.0 ± 0.0` | `0/3` |
| **50k** | `ebpf-firewall` | 3/3 | `46502.6 ± 1003.1` | `-0.26 ± 0.27` | `33.22 ± 0.17` | `55.27 ± 1.76` | `61.94 ± 11.67` | `3000.0 ± 0.0` | `1/3` |
| **50k** | `xdpfw` | 3/3 | `43284.6 ± 1683.9` | `0.41 ± 0.36` | `0.01 ± 0.01` | `56.83 ± 0.95` | `96.05 ± 2.53` | `3000.0 ± 0.0` | `1/3` |
| **50k** | `nftables` | 3/3 | `42393.1 ± 2384.2` | `0.25 ± 0.18` | `0.00 ± 0.00` | `56.33 ± 1.84` | `95.94 ± 2.34` | `3000.0 ± 0.0` | `0/3` |
| **50k** | `suricata` | 3/3 | `40977.7 ± 227.8` | `0.82 ± 0.70` | `9.29 ± 0.59` | `87.35 ± 0.22` | `92.16 ± 2.02` | `3000.0 ± 0.0` | `2/3` |
| **50k** | `snort3` | 3/3 | `40164.3 ± 662.3` | `0.76 ± 0.30` | `10.89 ± 1.42` | `79.74 ± 0.77` | `87.22 ± 0.48` | `3000.0 ± 0.0` | `3/3` |
| **100k** | **`lapis-macro-only-rule`** | 3/3 | **`84665.1 ± 735.2`** | **`1.52 ± 0.26`** | **`75.39 ± 0.26`** | **`61.87 ± 2.73`** | **`91.78 ± 4.53`** | `3000.0 ± 0.0` | `1/3` |
| **100k** | **`lapis-two-tier-rule`** | 3/3 | **`84365.9 ± 1916.2`** | **`2.09 ± 0.43`** | **`75.64 ± 0.35`** | **`62.31 ± 1.38`** | **`92.67 ± 0.44`** | `3000.0 ± 0.0` | **`0/3`** |
| **100k** | `none` | 3/3 | `58853.7 ± 1969.3` | `12.03 ± 0.74` | `0.07 ± 0.11` | `62.69 ± 1.24` | `81.33 ± 1.26` | `3000.0 ± 0.0` | `3/3` |
| **100k** | `xdp-filter` | 3/3 | `60524.4 ± 2084.9` | `15.84 ± 2.74` | `0.00 ± 0.00` | `64.71 ± 1.94` | `82.11 ± 3.53` | `3000.0 ± 0.0` | `3/3` |
| **100k** | `ebpf-firewall` | 3/3 | `67422.8 ± 1592.3` | `12.70 ± 0.57` | `33.20 ± 0.18` | `64.94 ± 1.71` | `45.89 ± 19.17` | `3000.0 ± 0.0` | `3/3` |
| **100k** | `xdpfw` | 3/3 | `58443.6 ± 790.5` | `14.68 ± 0.60` | `0.00 ± 0.01` | `66.51 ± 1.87` | `80.28 ± 5.09` | `3000.0 ± 0.0` | `3/3` |
| **100k** | `nftables` | 3/3 | `59960.8 ± 1670.2` | `13.95 ± 1.46` | `0.01 ± 0.02` | `63.26 ± 0.65` | `81.89 ± 2.01` | `3000.0 ± 0.0` | `3/3` |
| **100k** | `suricata` | 3/3 | `61369.6 ± 2968.8` | `4.81 ± 1.33` | `37.35 ± 4.74`† | `90.51 ± 0.35` | `37.50 ± 12.50` | `3000.0 ± 0.0` | `3/3` |
| **100k** | `snort3` | 3/3 | `65520.5 ± 3457.0` | `7.72 ± 0.47` | `42.63 ± 4.53`† | `88.63 ± 1.36` | `31.39 ± 16.70` | `3000.0 ± 0.0` | `3/3` |
| **150k** | `lapis-macro-only-rule` | 3/3 | `110915.9 ± 3908.7` | `7.95 ± 0.90` | `75.79 ± 0.29` | `62.57 ± 3.12` | `86.78 ± 1.84` | `3000.0 ± 0.0` | `0/3` |
| **150k** | `lapis-two-tier-rule` | 3/3 | `106255.8 ± 1830.7` | `8.26 ± 0.59` | `75.76 ± 0.53` | `67.93 ± 2.00` | `84.95 ± 4.63` | `3000.0 ± 0.0` | `2/3` |
| **150k** | `none` | 3/3 | `74334.1 ± 1642.6` | `24.53 ± 1.82` | `0.00 ± 0.00` | `65.03 ± 0.71` | `67.11 ± 12.46` | `3000.0 ± 0.0` | `3/3` |
| **150k** | `xdp-filter` | 3/3 | `71654.1 ± 1484.5` | `25.29 ± 2.40` | `0.00 ± 0.00` | `66.14 ± 2.13` | `72.66 ± 1.15` | `3000.0 ± 0.0` | `3/3` |
| **150k** | `ebpf-firewall` | 3/3 | `78860.4 ± 3559.9` | `22.41 ± 3.76` | `34.73 ± 2.06` | `66.15 ± 0.82` | `41.06 ± 18.10` | `3000.0 ± 0.0` | `3/3` |
| **150k** | `xdpfw` | 3/3 | `72287.5 ± 2091.2` | `25.99 ± 3.46` | `0.00 ± 0.00` | `66.40 ± 1.64` | `75.50 ± 3.66` | `3000.0 ± 0.0` | `3/3` |
| **150k** | `nftables` | 3/3 | `73591.7 ± 1743.1` | `27.13 ± 3.65` | `0.01 ± 0.01` | `65.79 ± 1.97` | `66.78 ± 5.84` | `3000.0 ± 0.0` | `3/3` |
| **150k** | `suricata` | 3/3 | `83657.5 ± 335.2` | `12.77 ± 2.85` | `52.32 ± 3.46`† | `94.36 ± 0.83` | `16.67 ± 7.22` | `3000.0 ± 0.0` | `3/3` |
| **150k** | `snort3` | 3/3 | `81727.3 ± 3896.2` | `12.14 ± 0.42` | `52.28 ± 3.95`† | `90.10 ± 0.87` | `12.50 ± 0.00` | `3000.0 ± 0.0` | `3/3` |
| **200k** | `lapis-macro-only-rule` | 3/3 | `120226.3 ± 4452.3` | `11.71 ± 1.88` | `76.31 ± 0.96` | `68.55 ± 1.68` | `81.95 ± 5.14` | `3000.0 ± 0.0` | `3/3` |
| **200k** | `lapis-two-tier-rule` | 3/3 | `120089.0 ± 538.8` | `12.62 ± 1.18` | `76.00 ± 0.59` | `69.27 ± 2.64` | `81.50 ± 1.61` | `3000.0 ± 0.0` | `3/3` |
| **200k** | `none` | 3/3 | `84373.5 ± 1965.9` | `32.34 ± 0.57` | `0.07 ± 0.12` | `66.91 ± 2.52` | `62.50 ± 3.06` | `3000.0 ± 0.0` | `3/3` |
| **200k** | `xdp-filter` | 3/3 | `85211.5 ± 2842.5` | `34.40 ± 2.77` | `0.04 ± 0.08` | `67.43 ± 1.27` | `62.05 ± 2.43` | `3000.0 ± 0.0` | `3/3` |
| **200k** | `ebpf-firewall` | 3/3 | `95786.5 ± 5045.5` | `23.49 ± 0.49` | `47.44 ± 3.87` | `65.70 ± 1.41` | `58.33 ± 7.64` | `3000.0 ± 0.0` | `3/3` |
| **200k** | `xdpfw` | 3/3 | `84152.4 ± 1919.1` | `35.62 ± 0.86` | `0.02 ± 0.04` | `67.96 ± 2.24` | `63.22 ± 2.65` | `3000.0 ± 0.0` | `3/3` |
| **200k** | `nftables` | 3/3 | `83897.4 ± 5700.5` | `33.70 ± 3.80` | `0.01 ± 0.01` | `67.23 ± 1.16` | `59.11 ± 8.07` | `3000.0 ± 0.0` | `3/3` |
| **200k** | `suricata` | 3/3 | `96682.0 ± 1394.4` | `18.57 ± 3.67` | `55.15 ± 2.03`† | `94.57 ± 0.72` | `12.50 ± 0.00` | `3000.0 ± 0.0` | `3/3` |
| **200k** | `snort3` | 3/3 | `99249.3 ± 1752.8` | `15.75 ± 3.64` | `61.82 ± 1.44`† | `93.17 ± 0.16` | `12.50 ± 0.00` | `3000.0 ± 0.0` | `3/3` |
| **`max`** | `lapis-macro-only-rule` | 3/3 | `275283.7 ± 4197.3` | `47.98 ± 1.64` | `76.14 ± 0.74` | `74.20 ± 1.65` | `53.39 ± 4.92` | `3000.0 ± 0.0` | `3/3` |
| **`max`** | `lapis-two-tier-rule` | 3/3 | `272441.4 ± 10006.4` | `44.74 ± 1.45` | `77.96 ± 1.48` | `74.42 ± 1.55` | `53.94 ± 5.61` | `3000.0 ± 0.0` | `3/3` |
| **`max`** | `none` | 3/3 | `188244.7 ± 6837.5` | `65.81 ± 2.59` | `0.65 ± 0.66` | `68.45 ± 0.84` | `28.00 ± 5.20` | `3000.0 ± 0.0` | `3/3` |
| **`max`** | `xdp-filter` | 3/3 | `193192.3 ± 4505.3` | `69.02 ± 0.99` | `0.02 ± 0.03` | `70.36 ± 0.84` | `29.67 ± 14.91` | `3000.0 ± 0.0` | `3/3` |
| **`max`** | `ebpf-firewall` | 3/3 | `211168.8 ± 8937.9` | `55.87 ± 1.30` | `57.14 ± 0.70` | `69.72 ± 4.15` | `24.72 ± 21.17` | `3000.0 ± 0.0` | `3/3` |
| **`max`** | `xdpfw` | 3/3 | `195693.4 ± 9186.8` | `69.64 ± 1.77` | `0.18 ± 0.26` | `69.25 ± 1.56` | `25.56 ± 11.40` | `3000.0 ± 0.0` | `3/3` |
| **`max`** | `nftables` | 3/3 | `197448.4 ± 8643.5` | `68.97 ± 2.32` | `0.45 ± 0.44` | `69.66 ± 1.64` | `25.00 ± 0.00` | `3000.0 ± 0.0` | `3/3` |
| **`max`** | `suricata` | 2/3‡ | `231239.4 ± 5473.5` | `44.73 ± 3.86` | `73.15 ± 2.32`† | **`98.29 ± 0.05`** | `12.50 ± 0.00` | `3000.0 ± 0.0` | `3/3` |
| **`max`** | `snort3` | 2/3‡ | `233481.9 ± 12896.4` | `39.74 ± 1.52` | `78.62 ± 2.27`† | **`97.92 ± 0.33`** | `11.25 ± 1.77` | `3000.0 ± 0.0` | `3/3` |

*†On `suricata` and `snort3` at `≥100k`, high `L3 Red%` is an artifact of **NFQ fail-closed queue overflow** (dropping both attack and benign indiscriminately: `benign SR` collapses to `11.25%–37.50%`), not selective mitigation.*
*‡`max-suricata-r1` and `max-snort3-r1` failed benign JSON collection (`fetch_benign_failed`); benign SR/P99 average `r2, r3`.*

### 4.2 RFC 9411 separation of testbed saturation versus engine saturation

Following RFC 9411 Section 4 (separating generator/NIC bottlenecks from DUT processing limits), the `|rx_gap_pct| < 5%` validity curve cleanly partitions Campaign 4B into three regimes:

1. **Valid Clean Regime (`50k` all engines `27/27`, and `100k` ONLY LAPIS `6/6` + `suricata` `1/3`):**
   - At `50k`, all 27 runs stay inside `[-0.57%, +1.62%]` `rx_gap_pct`. `lapis-macro-only-rule` and `lapis-two-tier-rule` cut `N2 Fwd` from `~44.4k` (`none`) down to `12.35k–12.37k pps` (`74.9%–75.0%` L3 reduction) while lowering N2 CPU by `10–12 pp` (`45.6%–47.6%` vs `57.2%` `none`).
   - At `100k`, **ONLY `lapis-macro-only-rule` (`1.52%`, `3/3 <5%`) and `lapis-two-tier-rule` (`2.09%`, `3/3 <5%`)** remain validly unsaturated across all repeats while sustaining `84.4k–84.7k` offered L3 PPS and `91.8%–92.7%` benign SR (`http/https/ssh = 100%`). All forwarding-heavy engines (`none`, `xdp-filter`, `xdpfw`, `nftables`, `ebpf-firewall`) breach `12.0%–15.8%` `rx_gap_pct`.
2. **IDS Engine CPU Saturation (`suricata`/`snort3` NFQ Fail-Closed Cliff):**
   - `suricata` (`87.35% → 90.51% → 94.36% → 94.57% → 98.29%` N2 CPU) and `snort3` (`79.74% → 88.63% → 90.10% → 93.17% → 97.92%` N2 CPU) hit **engine-side userspace CPU saturation** starting at `100k` (`benign SR` collapses to `37.5%`/`31.4%`, then `11.25%–16.67%` at `150k–max`, with `2` complete benign collection blackouts at `max`).
3. **Testbed Single-Queue Virtio Saturation (`≥150k`, `0/27` runs `<5%` `rx_gap_pct`) — Why LAPIS Sustains Higher Offered PPS & Lower `rx_gap_pct` at `max`:**
   - Across all 135 runs, **`n2_softnet_drop_tot == 0`**, proving that `rx_gap_pct` losses (`40.76%–71.14%` per-run at `max`, full range `37.99%–71.63%`) occur **below Linux softnet**, inside Node 2's single-queue `virtio-net` RX ring (`ethtool.json`: `ens18`/`ens20` `current_combined = 1`, `max_combined = 1`) and KVM `vhost-net` host bridge.
   - At `max`, `lapis-macro-only-rule` (`275.3k` offered, `143.2k` N2 RX, `rx_gap = 47.98%`) and `lapis-two-tier-rule` (`272.4k` offered, `150.5k` N2 RX, `rx_gap = 44.74%`) outperform `none`/`xdpfw`/`nftables`/`xdp-filter` (`188.2k–197.4k` offered, `59.3k–64.2k` N2 RX, `rx_gap = 65.81%–69.64%`) due to two measured mechanisms:
     1. **Zero-`sk_buff` XDP Drain Speedup:** Dropping `~76%–78%` (`3.26M–3.56M` pkts/30s) inside `lapis_in` (`XDP_DROP`) avoids `sk_buff` allocation, kernel IP routing, and `ens20` TX ring work, enabling N2's single RX NAPI poll loop to drain **`2.3–2.5×` more packets/sec** (`143k–150k` vs `59k–64k` N2 RX PPS).
     2. **Lower Hypervisor Bridge & Node-3 Contention:** Forwarding only `33.1k–34.1k pps` to Node 3 (`N3 CPU = 55.6%–55.8%`) instead of `59.2k–63.8k pps` (`N3 CPU = 62.6%–66.4%`) measurably reduces KVM CPU steal on Node 1 (`N1 Steal = 28.2%–28.3%` on LAPIS vs `31.8%–32.8%` on `none`/`xdpfw`/`nftables`/`xdp-filter`), allowing Node 1's `burst_sender.py` to inject `+40%` more `offered_l3_tx_pps` while LAPIS retains `53.4%–53.9%` benign SR (`http = 97.3%–97.8%`, `https = 95.0%–97.2%`) — roughly double `none`/`xdpfw`/`nftables` (`25.0%–28.0%`) and 4.5× `suricata`/`snort3` (`11.25%–12.50%`).

## 5. Post-remediation verification (`experiments/results/final_eval_r1/`, `72` runs)

Following the baseline root-cause audit (§3.3), LAPIS (`LAPIS_SCHEMA_VERSION 15`, unchanged `LAPIS_SCHEMA_HASH`) implemented three targeted fixes without altering any shared ABI contract or disturbing prior archived runs (`experiments/results/macro_eval/`, `experiments/results/final_eval/`):

- **R1 (`PROOF_STRONG_MASK`, `src/bpf/policy/stage_policy.h`, `src/bpf/policy/admission.h`, `src/bpf/policy/reverse_path.h`):** Gated `pk_s2()` cross-class `x->host_ver = 1` strictly on `PROOF_STRONG_MASK = (1U << PROOF_TCP)` and removed weak `PROOF_UDP` (`pk_reverse()`), `PROOF_DNS`, and `PROOF_ECHO` (`pk_admit()`) writes to `verified_host`, preserving per-5-tuple `udp_server`, `dns_q`, and `icmp_echo` verification.
- **R2 (`X_HS_FAIL` Cohort Floor & Deterministic `ml_ready == 1` Gate):** Raised `C_TCP` `X_HS_FAIL` minimum cohort from `T >= 4 && N >= 4` to **`T >= 16 && N >= 16`** (`include/lapis/ml/macro_detector.h`, synced across C, Kernel BPF, `ml/pipelines/macro/verify_parity.py`, and `ml/pipelines/micro/micro_loda_falsify.py`), and added fail-closed `GET v5-status` readiness polling (`ml_ready == 1 && pop_ready_obs >= 128`, bounded `5s` benign extension slices up to `--max-warmup-s`) to `experiments/benchmarks/multi_attack_bench.py` and `experiments/benchmarks/breaking_point.py`.
- **R3 (Metrics Transparency & Runner Hardening):** Added `benign_max_success_p99_ms`, `benign_any_p99_censored_runs`, and `per_proto` breakdowns to Campaign 4A/4B aggregates, and fixed CLI `--results-dir` / `--detach` propagation in `experiments/benchmarks/` scripts.

### 5.1 Dataset completeness and clean monitoring isolation (`experiments/results/final_eval_r1/`)

| Dataset | Directory | Runs Completed | Valid Benign JSON | `gen_miss > 0` (LAPIS) | `ml_ready == 1` (`twotier`) | `rx_gap_pct` Range | Notes |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **Phase 3 Ablation** | `experiments/results/final_eval_r1/phase3_live_ablation/` | **18 / 18** | **18 / 18** | `0 / 18` | **9 / 9** (`12.15–12.19s`) | N/A | `pop_ready_obs = 139–190`; `invalid_reasons = []` (`18/18`). |
| **Campaign 4A (50k, 300s)** | `experiments/results/final_eval_r1/campaign_4a_50k_disjoint/` | **9 / 9** | **9 / 9** | `0 / 6` (`1 / 9` total; `none-r3`: `10`) | **3 / 3** (`27.04–27.09s`) | `0.02%–0.11%` (LAPIS), `1.18%–1.27%` (`none`) | `pop_ready_obs = 167–172`; `ml_ready_gate_ok = True` (`9/9`). |
| **Campaign 4B (50k..max, 30s)** | `experiments/results/final_eval_r1/campaign_4b_breaking_point/` | **45 / 45** | **44 / 45** | `3 / 12` at `50k–100k` (`0 / 6` at `50k`, `3 / 6` at `100k`: `100k-macro-r1` `2`, `100k-twotier-r2` `45`, `100k-twotier-r3` `1`; `15 / 30` across `50k..wire-max`: `0/6` `50k`, `3/6` `100k`, `1/6` `150k` [`macro-r1`: `3`], `5/6` `200k`, `6/6` `max`) | **15 / 15** (`27.02–27.64s`) | `-0.25%` to `+2.65%` per-run at `50k–100k` LAPIS (cell means `-0.22%` to `+2.03%`) | `pop_ready_obs = 163–174`; `ml_ready_gate_ok = True` (`45/45`). `none-r3` failed benign fetch at `wire-max` (`rx_gap = 65.91%`). |

Orchestrator `final_orchestrator.log` confirms `grafana-server`, `prometheus`, and `prometheus-node-exporter` were stopped (`inactive`) during Campaigns 4A/4B and restored to `active` on exit (`systemctl is-active` verified `active` for all three). All archived result directories (`experiments/results/macro_eval/` and `experiments/results/final_eval/`) remain untouched.

### 5.2 Campaign 4A before-versus-after (`Pre-Fix` vs `Post-Fix`, `50 kpps` disjoint, `300s`, `mean ± sd`, `n = 3`)

**A. Engine-level, readiness, and attack-class mitigation comparison**

| Metric | `lapis-macro-only-rule` (`Pre`) | `lapis-macro-only-rule` (`Post`) | `lapis-two-tier-rule` (`Pre`) | `lapis-two-tier-rule` (`Post`) | `none` (`Pre` → `Post`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `ml_ready == 1` pre-attack (`pop_obs`) | N/A | N/A | `1/3` (`91..127` pre-attack; `103..139` peak) | **`3/3`** (`167–172`) | N/A |
| Warmup `C_TCP` non-NORMAL epochs | `11–12` / run | **`0`** / run | `7–12` / run | **`0`** / run | N/A |
| `rx_gap_pct` (%) | `0.02 ± 0.11` | `0.08 ± 0.03` | `0.09 ± 0.05` | `0.07 ± 0.05` | `0.79 ± 0.24` → `1.22 ± 0.05` |
| `l3_attack_reduction_pct` (%) | `76.85 ± 1.42` | **`96.49 ± 0.17`** | `76.85 ± 1.34` | **`96.50 ± 0.16`** | `4.16 ± 0.46` → `4.18 ± 0.48` |
| `attack_reduction_pct` (including ARP, %) | `82.50 ± 1.41` | **`97.35 ± 0.06`** | `82.52 ± 1.34` | **`97.36 ± 0.05`** | `27.64 ± 2.03` → `27.67 ± 2.02` |
| `n2_cpu_avg` (%) | `28.18 ± 7.12` | **`22.85 ± 0.72`** | `31.98 ± 1.80` | **`22.33 ± 0.53`** | `49.74 ± 2.51` → `56.35 ± 0.26` |
| `benign_min_sr_pct` (%) | `61.44 ± 2.14` | **`99.11 ± 0.77`** | `60.33 ± 5.37` | **`98.19 ± 1.50`** | `95.02 ± 0.88` → `94.79 ± 0.77` |
| `benign_max_success_p99_ms` (ms) | `1447.54 ± 507.44` | `1383.05 ± 503.82` | `1185.53 ± 270.38` | `1048.74 ± 282.88` | `1585.76 ± 79.65` → `1676.74 ± 75.86` |
| `benign_max_censored_p99_ms` (agg JSON: `benign_max_p99_ms`, ms) | `3000.00 ± 0.00` (`3/3`) | `2484.48 ± 892.91` (`2/3`) | `3000.00 ± 0.00` (`3/3`) | `2297.62 ± 1216.55` (`2/3`) | `3000.00 ± 0.00` (`3/3`) |
| Node 3 `kernel_udp_drops` (sum ports `53/9000–9002`) | `38,039 / 71,696 / 71,664` | **`0 / 0 / 0`** | `41,884 / 68,582 / 73,683` | **`0 / 0 / 0`** | `98k–147k` → `104k–157k` |
| `C_ICMP` passed pps in `M_ATTACK` | `1589.97 ± 12.06` (`87.07%` red) | **`41.70 ± 0.01`** (`99.66%` red) | `1588.08 ± 7.60` (`87.04%` red) | **`41.77 ± 0.11`** (`99.66%` red) | N/A |
| `C_UDP` passed pps in `M_ATTACK` | `6571.04 ± 651.29` (`41.99%` red) | **`967.23 ± 30.30`** (`91.44%` red) | `6543.04 ± 610.59` (`42.03%` red) | **`964.60 ± 29.76`** (`91.47%` red) | N/A |
| `C_TCP` passed pps in `M_ATTACK` | `1158.76 ± 137.92` (`90.16%` red) | `1157.91 ± 142.47` (`90.22%` red) | `1156.76 ± 140.73` (`90.14%` red) | `1159.75 ± 143.13` (`90.22%` red) | N/A |
| `C_DNS` passed pps in `M_ATTACK` | `12.55 ± 0.01` (`98.80%` red) | `10.84 ± 2.91` (`98.95%` red) | `12.52 ± 0.00` (`98.80%` red) | `12.54 ± 0.03` (`98.80%` red) | N/A |
| `C_ARP` passed pps in `M_ATTACK` | `5.88 ± 0.04` (`99.95%` red) | `5.90 ± 0.05` (`99.95%` red) | `5.87 ± 0.08` (`99.95%` red) | `5.87 ± 0.10` (`99.95%` red) | N/A |

*(Per-class `M_ATTACK` passed pps above aggregates attack-phase active windows from `summary.lapis.per_class` / attack-onset transition epochs `ep=33/333`; pure `mode == 2` epoch filtering in `lapis-events.jsonl` differs by `~0.4%–1.2%` at those boundary epochs, for example, post-fix `C_UDP = 957.43 ± 26.40` [`91.51%`] / `953.38 ± 23.26` [`91.55%`].)*

- **R1 Proof Isolation Verified in Live Kernel State:** Eliminating `PROOF_UDP` → `verified_host` promotion clamped `C_ICMP` inside `LV_L3[C_ICMP]` (`41.70–41.77 pps ≤ 50 pps`), cut `C_UDP` passed pps by `~85%` (`6,543–6,571 pps` → `965–967 pps`), eliminated all Node 3 `kernel_udp_drops` (`0 / 0 / 0` across all 6 LAPIS runs), raised `l3_attack_reduction_pct` by `+19.65 pp` (`76.85%` → `96.50%`), and reduced Node 2 CPU by `5.3–9.7 pp`. Forensic `v5_src_state` inspection across all 3 `lapis-two-tier-rule` runs confirms **0** `198.18.x.y` IPs entered `C_ICMP`, `C_TCP`, `C_DNS`, or `C_ARP`; `198.18.*` Tier 2B entries (`67`, `140`, and `105` unique IPs in `r1/r2/r3`) occurred 100% in `C_UDP` (`cls=3`) via legitimate per-5-tuple `udp_server` promotion and were placed on `probation` (`ml_probation_drop = 2,362; 5,292; 4,174`).

**B. Full per-protocol benign summary (`arp..udp`, Campaign 4A, `mean ± sd`, `n = 3`)**

| Engine | Proto | `Pre` SR% | `Post` SR% | `Post` `p99_success_ms` | `Post` `censored_p99_ms` | `Post` Censored Runs (`Pre` → `Post`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`lapis-macro-only-rule`** | `arp` | `100.00 ± 0.00` | **`100.00 ± 0.00`** | `25.01 ± 4.45` | `25.01 ± 4.45` | `0/3 → 0/3` |
| `lapis-macro-only-rule` | `dns` | `99.91 ± 0.13` | **`100.00 ± 0.00`** | `57.82 ± 3.99` | `57.82 ± 3.99` | `0/3 → 0/3` |
| `lapis-macro-only-rule` | `http` | `100.00 ± 0.00` | **`100.00 ± 0.00`** | `71.90 ± 1.60` | `71.90 ± 1.60` | `0/3 → 0/3` |
| `lapis-macro-only-rule` | `https` | `100.00 ± 0.00` | **`100.00 ± 0.00`** | `82.86 ± 9.77` | `82.86 ± 9.77` | `0/3 → 0/3` |
| `lapis-macro-only-rule` | `icmp` | `61.44 ± 2.14` | **`99.89 ± 0.19`** | **`11.06 ± 1.73`** | **`11.06 ± 1.73`** | **`3/3 → 0/3`** |
| `lapis-macro-only-rule` | `ssh` | `97.33 ± 2.67` | `99.11 ± 0.77` | `1383.05 ± 503.82` | `2484.48 ± 892.91` | `2/3 → 2/3` |
| `lapis-macro-only-rule` | `udp` | `98.01 ± 0.59` | **`100.00 ± 0.00`** | **`59.30 ± 0.90`** | **`59.30 ± 0.90`** | **`3/3 → 0/3`** |
| **`lapis-two-tier-rule`** | `arp` | `100.00 ± 0.00` | **`100.00 ± 0.00`** | `24.73 ± 5.66` | `24.73 ± 5.66` | `0/3 → 0/3` |
| `lapis-two-tier-rule` | `dns` | `99.94 ± 0.06` | **`99.98 ± 0.04`** | `54.12 ± 5.53` | `54.45 ± 6.07` | `0/3 → 0/3` |
| `lapis-two-tier-rule` | `http` | `100.00 ± 0.00` | **`100.00 ± 0.00`** | `66.43 ± 7.57` | `66.43 ± 7.57` | `0/3 → 0/3` |
| `lapis-two-tier-rule` | `https` | `99.94 ± 0.10` | **`99.94 ± 0.10`** | `81.49 ± 9.87` | `81.49 ± 9.87` | `0/3 → 0/3` |
| `lapis-two-tier-rule` | `icmp` | `60.33 ± 5.37` | **`100.00 ± 0.00`** | **`9.75 ± 1.44`** | **`9.75 ± 1.44`** | **`3/3 → 0/3`** |
| `lapis-two-tier-rule` | `ssh` | `99.11 ± 0.77` | `98.22 ± 1.54` | `1048.74 ± 282.88` | `2297.62 ± 1216.55` | `2/3 → 2/3` |
| `lapis-two-tier-rule` | `udp` | `97.82 ± 0.66` | **`99.97 ± 0.05`** | **`56.34 ± 2.18`** | **`57.01 ± 3.11`** | **`3/3 → 0/3`** |
| `none` (unprotected) | `arp` | `99.33 ± 0.67` | `98.89 ± 1.02` | `63.34 ± 1.87` | `2021.52 ± 1694.78` | `1/3 → 2/3` |
| `none` | `dns` | `99.53 ± 0.15` | `99.34 ± 0.21` | `84.32 ± 7.95` | `110.72 ± 3.67` | `0/3 → 0/3` |
| `none` | `http` | `100.00 ± 0.00` | `100.00 ± 0.00` | `275.37 ± 38.70` | `275.37 ± 38.70` | `0/3 → 0/3` |
| `none` | `https` | `100.00 ± 0.00` | `100.00 ± 0.00` | `287.90 ± 32.83` | `287.90 ± 32.83` | `0/3 → 0/3` |
| `none` | `icmp` | `99.44 ± 0.51` | `99.11 ± 0.19` | `62.22 ± 7.64` | `68.53 ± 1.50` | `0/3 → 0/3` |
| `none` | `ssh` | `100.00 ± 0.00` | `100.00 ± 0.00` | `1676.74 ± 75.86` | `1676.74 ± 75.86` | `0/3 → 0/3` |
| `none` | `udp` | `95.02 ± 0.88` | `94.79 ± 0.77` | `182.84 ± 7.86` | `3000.00 ± 0.00` | `3/3 → 3/3` |

*(Note: In `twotier`, `r1` hit `min_sr_pct = 99.92%` via `udp` while `r2/r3` hit `97.33%` via `ssh`, yielding `benign_min_sr_pct = 98.19 ± 1.50%` vs `per_proto.ssh.sr_pct = 98.22 ± 1.54%`.)*

### 5.3 Phase 3 live ablation before-versus-after (`Pre` vs `Post`, `18/18` valid, `mean ± sd`, `n = 3`)

All `9/9` `lapis-two-tier-rule` runs reached `ml_ready == 1` in `12.15–12.19s` (`pop_ready_obs = 139–190`) with `0` `gen_miss` and `0` false blocks across all `18` runs:

| Scenario & Engine | `Pre` → `Post` Warmup s | `Post` Pop Obs | `Pre` → `Post` Benign All SR% | `Pre` → `Post` Bot Red% | `Post` Bots Blk (`/16`) | `Pre` → `Post` False Prob / Blk | `Pre` → `Post` Censored P99 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`s1_lowrate_pulsing` (`macro`)** | `12.14` → `12.17 ± 0.02` | `0.0` | `100.0` → `100.0 ± 0.0` | `0.0` → `0.0 ± 0.0` | `0.0` | `0.0/0.0` → `0.0/0.0` | `18.82` → `8.01 ± 0.14` |
| **`s1_lowrate_pulsing` (`twotier`)** | `12.17` → `12.17 ± 0.02` | `173.0 ± 27.7` | `100.0` → **`100.0 ± 0.0`** | `92.68` → **`93.53 ± 0.17`** | **`16.0 ± 0.0`** (`3.37s` TTD) | `0.33/0.0` → **`0.0/0.0`** | `19.06` → **`8.01 ± 0.11`** |
| **`s2_shared24_mixed` (`macro`)** | `12.15` → `12.16 ± 0.01` | `0.0` | `100.0` → `100.0 ± 0.0` | `0.04` → `0.04 ± 0.00` | `0.0` | `0.0/0.0` → `0.0/0.0` | `20.36` → `8.20 ± 0.24` |
| **`s2_shared24_mixed` (`twotier`)** | `12.16` → `12.16 ± 0.02` | `155.7 ± 27.2` | `100.0` → **`100.0 ± 0.0`** | `0.22` → `0.32 ± 0.27` | `0.0` (abstains) | `1.33/0.0` → `0.67/0.0` | `19.33` → `8.02 ± 0.32` |
| **`s3_benign_stress` (`macro`)** | `12.15` → `12.16 ± 0.01` | `0.0` | `99.74` → `99.74 ± 0.45` | N/A | `0.0` | `0.0/0.0` → `0.0/0.0` | `22.84` → `9.73 ± 1.67` |
| **`s3_benign_stress` (`twotier`)** | `12.15` → `12.18 ± 0.01` | `157.0 ± 27.7` | `100.0` → **`99.99 ± 0.01`** | N/A | `0.0` | `1.00/0.0` → `2.67/0.0` | `20.07` → **`8.95 ± 0.05`** |

*(In `s3_benign_stress` `twotier`, both `benign_normal_sr_pct` and `benign_power_sr_pct` remained `100.0 ± 0.0%`; `benign_false_prob = 2.67 ± 1.15` reflects transient probation with `0` false blocks.)*

### 5.4 Campaign 4B breaking-point sweep before-versus-after (`Pre` vs `Post`, `45/45` runs)

All `15/15` `lapis-two-tier-rule` runs reached `ml_ready == 1` pre-attack (`pop_ready_obs = 163–174` in `27.02–27.64s`); across all `30` LAPIS runs, `0` pre-attack warmup `C_TCP` trips occurred for `ep <= 31`, while `4/30` LAPIS runs (`3` `twotier`, `1` `macro`: `100k-macro-r3`) show `C_TCP mode=1` at the attack-onset partial epoch `ep == 32` before `override_triggered` fires in `ep == 33`. Consistent with `breaking_agg_summary.md`, `Post` dispersion values below are reported as `mean ± CI95` (`n = 3`, except `none wire-max` benign metrics over `n = 2` due to `none-r3` `fetch_benign_failed`):

| Target PPS | Engine | `Pre` → `Post` `rx_gap%` | `Pre` → `Post` L3 Red% | `Pre` Min SR% (`sd`) → `Post` Min SR% (`CI95`) | `Post` Success P99 ms (`CI95`) | `Post` Censored P99 ms (`rc`) | `Pre` → `Post` `kudp_max` |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **50k** | `lapis-macro-only-rule` | `-0.18%` → **`-0.20%`** | `74.87%` → `74.89 ± 0.81%` | `96.67%` → `93.61 ± 13.15%` | `762.66 ± 788.34` | `3000.0 ± 0.0` (`3/3`) | `6,022 → 4,870` |
| **50k** | `lapis-two-tier-rule` | `-0.20%` → **`-0.22%`** | `75.00%` → `74.77 ± 0.33%` | `96.72%` → **`97.50 ± 3.59%`** | `752.37 ± 675.95` | `2191.79 ± 3477.5` (`2/3`) | `6,366 → 4,570` |
| **50k** | `none` | `0.24%` → `0.77%` | `0.00%` → `0.01 ± 0.03%` | `97.61%` → `96.89 ± 0.95%` | `1302.45 ± 464.33` | `3000.0 ± 0.0` (`3/3`) | `18,786 → 19,692` |
| **100k** | `lapis-macro-only-rule` | `1.52%` → **`2.03% (<5%)`** | `75.39%` → `75.83 ± 1.54%` | `91.78%` → **`92.67 ± 5.97%`** | `1208.34 ± 178.40` | `3000.0 ± 0.0` (`3/3`) | `103,883 → 92,467` |
| **100k** | `lapis-two-tier-rule` | `2.09%` → **`1.75% (<5%)`** | `75.64%` → `76.08 ± 1.61%` | `92.67%` → `88.33 ± 9.49%` | `1301.26 ± 973.82` | `3000.0 ± 0.0` (`3/3`) | `108,593 → 88,115` |
| **100k** | `none` | `12.03%` → `14.76% (>5%)` | `0.07%` → `0.04 ± 0.19%` | `81.33%` → `82.39 ± 8.23%` | `2542.35 ± 492.71` | `3000.0 ± 0.0` (`3/3`) | `56,602 → 55,298` |
| **150k** | `lapis-macro-only-rule` | `7.95%` → `7.47%` | `75.79%` → `75.79 ± 1.33%` | `86.78%` → `88.56 ± 6.42%` | `1116.92 ± 172.94` | `3000.0 ± 0.0` (`3/3`) | `193,547 → 159,013` |
| **150k** | `lapis-two-tier-rule` | `8.26%` → `7.57%` | `75.76%` → `75.51 ± 0.32%` | `84.95%` → `85.94 ± 13.64%` | `1688.43 ± 1180.11` | `3000.0 ± 0.0` (`3/3`) | `182,537 → 180,747` |
| **150k** | `none` | `24.53%` → `25.96%` | `0.00%` → `0.00 ± 0.00%` | `67.11%` → `70.67 ± 8.69%` | `2459.12 ± 163.93` | `3000.0 ± 0.0` (`3/3`) | `71,955 → 67,545` |
| **200k** | `lapis-macro-only-rule` | `11.71%` → `10.26%` | `76.31%` → `75.65 ± 1.33%` | `81.95%` → `84.67 ± 5.44%` | `1760.07 ± 775.66` | `3000.0 ± 0.0` (`3/3`) | `236,058 → 207,397` |
| **200k** | `lapis-two-tier-rule` | `12.62%` → `10.26%` | `76.00%` → `77.06 ± 1.40%` | `81.50%` → `79.50 ± 6.82%` | `2089.32 ± 48.28` | `3000.0 ± 0.0` (`3/3`) | `227,456 → 206,008` |
| **200k** | `none` | `32.34%` → `31.18%` | `0.07%` → `0.08 ± 0.34%` | `62.50%` → `66.34 ± 19.26%` | `2678.93 ± 294.55` | `3000.0 ± 0.0` (`3/3`) | `79,706 → 80,987` |
| **`wire-max`** | `lapis-macro-only-rule` | `47.98%` → `44.56%` | `76.14%` → `77.65 ± 2.74%` | `53.39%` → `55.55 ± 14.96%` | `2819.89 ± 34.34` | `3000.0 ± 0.0` (`3/3`) | `463,809 → 433,745` |
| **`wire-max`** | `lapis-two-tier-rule` | `44.74%` → `44.48%` | `77.96%` → `76.25 ± 1.25%` | `53.94%` → `59.28 ± 5.88%` | `2439.15 ± 683.36` | `3000.0 ± 0.0` (`3/3`) | `485,779 → 463,372` |
| **`wire-max`** | `none` | `65.81%` → `65.30%` | `0.65%` → `0.19 ± 0.75%` | `28.00%` → `25.66 ± 167.28%` | `2907.07 ± 765.42` | `3000.0 ± 0.0` (`2/3`) | `115,539 → 107,504` |

At `50k` and `100k`, both `lapis-macro-only-rule` and `lapis-two-tier-rule` stay strictly within RFC 9411 `|rx_gap_pct| < 5%` (cell means `-0.22%` to `+2.03%`; per-run `-0.25%` to `+2.65%`), while unprotected `none` breaches `5%` at `100k` (`14.76%`). Above `100k` (`150k..wire-max`), XDP early drop sustains higher offered PPS and lower `rx_gap_pct` (`44.48%–44.56%` vs `65.30%` `none` at `wire-max`) with roughly double the benign survival (`55.6%–59.3%` vs `25.7%`).

## 6. Limitations and threats to validity

In accordance with RFC 9411 Section 3 and Arp et al. (2022), we explicitly distinguish the two baseline defects **resolved in post-remediation verification** from the remaining verified architectural and testbed boundaries:

1. **[RESOLVED — R1] Cross-Class `verified_host` Spillover (`src/bpf/policy/`):** Gating `pk_s2()` cross-class host verification on `PROOF_STRONG_MASK = (1U << PROOF_TCP)` and removing weak `PROOF_UDP`/`PROOF_DNS`/`PROOF_ECHO` writes to `verified_host` eliminated `C_ICMP` `LV_L4` saturation and `C_UDP` `LV_L3` bypass in Campaign 4A (`icmp` SR `60.3%–61.4%` → **`99.89%–100.0%`**, `udp` SR `97.8%–98.0%` → **`99.97%–100.0%`**, Node 3 `kernel_udp_drops` `38k–74k` → **`0`**, `L3 Red%` `76.85%` → **`96.50%`**).
2. **[RESOLVED — R2] Fixed-Duration Warmup `X_HS_FAIL` Sensitivity & Unready Runs:** Raising `C_TCP` `X_HS_FAIL` cohort floor to `T >= 16 && N >= 16` (`include/lapis/ml/macro_detector.h`) eliminated all warmup `C_TCP` false trips (`7–12` → **`0`** across all runs), and fail-closed `GET v5-status` readiness gating delivered **`100%` (`27/27`)** `ml_ready == 1 && pop_ready_obs >= 128` across all `lapis-two-tier-rule` runs in `experiments/results/final_eval_r1/` (`4A: 3/3`, `4B: 15/15`, `Phase 3: 9/9`).
3. **S2 Shared-`/24` Mimicry Boundary:** Tier 2B (per-source `loda`) intentionally abstains when bots inside a shared `/24` emit steady bidirectional-mimicking traffic matching benign `f0..f5` features (`0.32%` reduction, `100.0%` benign SR, `0` false blocks in `s2_shared24_mixed`), prioritizing zero false-positive collateral over indiscriminate per-IP PPS caps (`xdpfw`: `34.3%` power-user SR).
4. **Campaign 4A `ssh` Tail Timeouts (`0.25 req/s`, `ConnectTimeout=2`, `98.22%–99.11%` SR):** In 4A, `ssh` probes fire across `8` client IPs at `32s` per-IP cadence (`ttl_ver_s = 60s`), and `pk_s2()` intentionally does not apply `verified_host` to `C_TCP` SYNs. Any client IP without a warm `(src, dst, 22)` entry when a `50 kpps` SYN morph hits enters `LV_CHAL`/`LV_L3[C_TCP]` (`1.0s` Linux SYN RTO), causing occasional timeouts right at the strict `2000 ms` `ConnectTimeout=2` deadline (`1/75` in `macro-r2/r3`, `2/75` in `twotier-r2/r3`, `2/3` runs censored at `3000 ms`; `p99_success_ms = 1048.74–1383.05 ms`), whereas `http` (`100%`), `https` (`99.94%–100%`), `dns` (`99.98%–100%`), `arp` (`100%`), `icmp` (`99.89%–100%`), and `udp` (`99.97%–100%`) remain `≥99.89%`.
5. **Campaign 4B `mix` Profile Fixed-5-Tuple UDP Echo Promotion (`udp_server`):** Unlike 4A (`multi5`, which rotates ports), `burst_sender.py --profile mix` cycles through a fixed 1,024-tuple UDP pool to `udp/9000` (`SVC_SERVER`). Node 3's echo server replies twice, legitimately promoting those exact 5-tuples into per-5-tuple `udp_server` (`HS_ACTIVE_BIT`, `x->ver = 1`), which passes `~12.5 kpps` UDP (`L3 Red% = 74.8%–77.7%`, `kudp_max = 4,570–4,870` at `50k`) by design rather than via cross-class `verified_host`.
6. **Transient Benign Probation (`benign_false_prob > 0`, `benign_false_blk == 0`):** In `experiments/results/final_eval_r1/`, 4A `twotier-r3` recorded `2` brief benign probations (`192.168.10.104`, `192.168.10.101`, self-recovered in `4–9` epochs), Phase 3 `s3_benign_stress` recorded `2.67` transient probations, and `s2_shared24_mixed` recorded `0.67`; **`benign_false_blk == 0` across 100% of runs**.
7. **Single-Queue `virtio-net` Ceiling Above `100k` & Right-Censored P99 Reporting (`R3`):** Above `100k` (`150k..wire-max`), `rx_gap_pct` (`7.47%–65.30%`, including `none-r3` `fetch_benign_failed` at `65.91%`) and KVM CPU steal reflect single-queue (`max_combined = 1`) virtualization ceilings rather than bare-metal XDP throughput; per-protocol `p99_success_ms` alongside `censored_p99_ms` prevents single-protocol tail drops (`ssh` in 4A, `udp`/`icmp` in 4B `mix`) from masking sub-`85 ms` `arp`/`dns`/`http`/`https`/`icmp`/`udp` tail latency.
8. **Baseline vs Post-Fix Scope:** `experiments/results/final_eval_r1/` (`72` runs) re-verified `none`, `lapis-macro-only-rule`, and `lapis-two-tier-rule` after R1–R3, relying on the untouched `experiments/results/final_eval/` baseline (`189` runs) for the 6 unmodified external engines (`xdp-filter`, `ebpf-firewall`, `xdpfw`, `nftables`, `suricata`, `snort3`), with `none` matching pre-fix within run-to-run variance.

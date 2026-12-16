# LAPIS Macro: 6-engine apples-to-apples in-kernel benchmark and RFC 9411 evaluation

> **Archival provenance:** This document is an archived LAPIS v4 empirical report preserved with verbatim numeric results from Phases 1–5. In LAPIS 0.x, the production `--macro-engine` CLI in `src/daemon/main.c` advertises only engine R (`rule`/`r-plus`), `hst`, and `loda`; the supervised reference engines (`dt`, `rf`, `mlp`) require the explicit benchmark opt-in flag `--allow-supervised-engines`.

**Status:** Complete and verified (Phases 1–5 plus independent forensic audit PASS)
**Contract:** 100% apples-to-apples evaluation on 10 pre-action Q14 features (`z10[0..9]`), with identical `OnlineRobustNormalizer`, `Page's CUSUM`, `Asymmetric Hysteresis`, `floor_pps` Guard, `Universal Hard Saturation Override`, and `Poison-Safe Gated Update` — running 100% integer inside Linux 6.8 eBPF with an intact shared header contract ([LAPIS core ABI header](../../include/lapis/types.h)).

## 1. Summary of 6 engines and kernel profile (Phase 1)

| # | Engine | Paradigm | Input subspace | BPF `ns/step` (`t_v4_step`) | Max function stack | Python–C–eBPF parity |
| :---: | :--- | :--- | :--- | ---: | ---: | :---: |
| 0 | **`rule`** | Rule-based (fair baseline, `--macro-engine rule`) | `z10[0..9]` + `pool_tot` | `506 ns` | `72 B` (`v4_mode_step`) | `0 / 64,032` mismatch |
| 1 | **`dt`** | Supervised Decision Tree (`depth <= 6`) | `z10[0..9]` (per-class) | `515 ns` | `0 B` (`v4_score_dt`) | `0 / 64,032` mismatch |
| 2 | **`rf`** | Supervised Random Forest (`7 × depth <= 6`) | `z10[0..9]` (per-class) | `601 ns` | `8 B` (`v4_score_rf_tree`) | `0 / 64,032` mismatch |
| 3 | **`mlp`** | Supervised Q14 MLP (`10 → 16 ReLU → 1`) | `z10[0..9]` (per-class) | `690 ns` | `8 B` (`v4_score_mlp`) | `0 / 64,032` mismatch |
| 4 | **`hst`** | Unsupervised online 4-D shape HS-Trees (`8 × 16`) | `z10[6..9]` (4-D shape) | `703 ns` | `8 B` (`v4_hst_score`) | `0 / 64,032` mismatch |
| 5 | **`loda`** | Unsupervised online 4-D shape LODA (`16 × 8`) | `z10[6..9]` (4-D shape) | `982 ns` | `48 B` (`v4_score_loda`) | `0 / 64,032` mismatch |

- **Total Track A bit-exact parity:** **`384,192 / 384,192` steps (`0` mismatch)** across edge (`342`), stress (`4,500`), 13 real PCAPs (`8,310`), and holdout (`371,040`).
- **Linux 6.8 verifier:** `4/4` BPF objects (`demo` and `production`, main and test) **PASS**, `0` floating-point instructions, `kern_test` demo **`5,915/5,915`** and production **`5,894/5,894`**, `test-testbed` **`128/128` OK**.
- **Supervised anti-leakage ([supervised training pipeline](../../ml/pipelines/macro/train_supervised.py)):** `dt`, `rf`, and `mlp` train exclusively on the `train` (`seed_base=1001`) plus `calibration` (`seed_base=2002`) splits, with **0 access** to `holdout` (`3003`), held-out attack strata (`subtle_multi_feat_10g`, `pulsing_rt3`, `multi_dport_rt1`), Stress Audit, or real testbed PCAPs. Artifact SHA256: `95f6dd15cb22cc8a` ([serialized macro models](../../src/models/macro_models.json)).

## 2. Layer 1 evaluation: full ML metrics and generalization (Phase 2)

Source: [Layer 1 evaluation script](../../ml/pipelines/macro/eval_layer1.py) generating `experiments/results/macro_eval/layer1_6engines/metrics.json`.

### 2.1 Suite 1A (in-distribution holdout) and Suite 1B (unseen attack strata)

| Engine | 1A Prec% | 1A Rec% | 1A F1% | 1A FPR (ATK)% | 1A ROC-AUC | 1A PR-AUC | 1A TTD_ATK | 1B Unseen F1% | 1B Unseen ROC-AUC | 1B Unseen TTD_ATK |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`rule`** | `99.94` | `84.72` | `91.70` | `0.0204` | `0.99902` | `0.99808` | `1.50s` | `91.26` | `0.84523` | `1.79s` |
| **`dt`** | `100.00` | `93.13` | `96.44` | `0.0000` | `0.99994` | `0.99991` | `0.81s` | `90.41` | `0.83773` | `1.61s` |
| **`rf`** | `100.00` | `93.13` | `96.44` | `0.0000` | `1.00000` | `1.00000` | `0.81s` | `92.52` | `0.85490` | `1.61s` |
| **`mlp`** | `100.00` | `93.13` | `96.44` | `0.0000` | `1.00000` | `1.00000` | `0.81s` | `92.24` | `0.84340` | `1.66s` |
| **`hst`** | `99.90` | `90.50` | `94.97` | `0.0357` | `0.99991` | `0.99979` | `1.11s` | `92.50` | `0.84284` | `1.66s` |
| **`loda`** | `99.81` | `92.51` | `96.02` | `0.0714` | `0.99996` | `0.99990` | `0.88s` | **`92.83`** | `0.84263` | **`1.57s`** |

### 2.2 Suite 1B (stress audit), 1C (cross-scale 100 pps – 10 Mpps), and 1D (13 real PCAPs zero-retrain)

| Engine | `1_strict_bf_syn` ATK% (`1stATK`) | `2_strict_bf_udp` `>=SUS%` (`1stSUS`) | `4_cron_size_shift` `>=SUS%` | `1C` Cross-Scale FPR (`100–10M pps`) | `1D` Real PCAP Benign ATK FPR% | `1D` Real PCAP Benign `>=SUS` FPR% | `1D` Attack PCAPs Det (ATK) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| **`rule`** | **`87.50%`** (`15s`) | `41.67%` (`70s`) | **`0.00%`** | `0.00%` (F1 `93.5–96.6%`) | `0.000%` | **`0.000%`** | `8/10` |
| **`dt`** | `33.33%` (`80s`) | `41.67%` (`70s`) | `100.00%` | `0.00%` (F1 `93.9–95.5%`) | `0.000%` | **`5.537%`** *(17/307)* | `8/10` |
| **`rf`** | `44.17%` (`67s`) | `94.17%` (`7s`*) | `100.00%` | `0.00%` (F1 `95.7–97.2%`) | `0.000%` | **`24.756%`** *(76/307)* | `8/10` |
| **`mlp`** | `40.00%` (`72s`) | `70.83%` (`35s`) | **`0.00%`** | `0.00%` (F1 `95.7–97.2%`) | `0.000%` | **`6.189%`** *(19/307)* | `8/10` |
| **`hst`** | **`87.50%`** (`15s`) | **`65.00%`** (**`42s`, -28s**) | `100.00%` | `0.00%` (F1 `94.7–96.8%`) | `0.000%` | **`0.000%`** | `8/10` |
| **`loda`** | **`87.50%`** (`15s`) | `41.67%` (`70s`) | **`0.00%`** | `0.00%` (F1 `95.7–97.2%`) | `0.000%` | **`0.000%`** | `8/10` |

### 2.3 Suite 1E: long-term stability (1–10 years) and ablation

1. **Permanent benign shift (`3,600s` post-migration to a backup profile):** `rule`, `mlp`, and **`loda`** stay clean at **`0.00%` ATK / `0.00%` `>=SUS`** (`locked_at_1h = False`), whereas `dt`, `rf`, and `hst` experience **`100.0%` `SUSPECT`-lock** (`0.00%` ATK) until an operator triggers `rebaseline_seq`.
2. **Ultra-slow boiling-frog (`+0.12%/s` verified UDP, `1,800s`):** **All 6 engines miss detection** (`first_sus = None`, `first_atk = None`, `mu0_drift_x = 7.91×`) because increases of `<= 16` units per second remain within the `OnlineRobustNormalizer` drift allowance required to adapt to legitimate diurnal traffic (`2.97×`).
3. **Auto-rebaseline (`W_shift = 300s`) versus strict poison-safe gate ablation:** On `hst`, auto-rebaseline reduces `SUSPECT` duration during pre-attack shape staging from `89.29%` to `81.79%`, demonstrating empirically that allowing baseline updates while `mode == M_SUSPECT` opens a poisoning vector. The default kernel therefore retains the strict poison-safe gate and exposes explicit `rebaseline_seq` for planned migrations.
4. **Partition versus projection blind spots:** On the `strong_single_axis_sz_4000` (`[200,200,4000,200]`) and `anti_corr_oblique_2400_0` (`[2400,0,0,2400]`) probes, `hst` outputs `a_score = 0` (blocked by depth-4 axis-aligned random partitions), whereas `loda` records `a_score = 319` and `35`.

## 3. Layer 2 evaluation: live 3-VM RFC 9411 (`repeats = 3`, mean ± 95% CI)

Sources: `experiments/results/macro_eval/rfc9411_6eng_shadow/comparison_report.md` (`18/18` runs = `108/108` valid rows) and `experiments/results/macro_eval/rfc9411_6eng_active/comparison_report.md` (`108/108` valid independent runs).
Parameters: `60s warmup → 300s sustain → 60s recovery`, `--pps 500 --peak-pps 1500 --l3-rate 1000`, `node3_service.py` plus 7 concurrent benign protocols. **All 216 result rows across both campaigns record `rx_gap=0`, `softnet_drop=0`, `xdp_aborted=0`, `loss=0`, `gen_miss=0.0%`, and `Max Class FPR = 0.00±0.00%`.**

### 3.1 Campaign A: 6-way paired-shadow (`repeats = 3`, `108/108` valid)

| Regime | `rule` | `dt` | `rf` | `mlp` | `hst` | `loda` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`low_and_slow_ramp`** *(ATK% / 1stSUS)* | `96.33±0.00` (`68.0s`) | `73.00±2.87` (`136.3s`) | `95.22±0.47` (`70.0s`) | `71.00±3.30` (`138.7s`) | `96.44±0.49` (`67.7s`) | **`96.78±0.47`** (`67.7s`) |
| **`verified_udp_slow_ramp`** *(ATK% / 1stSUS)* | `88.11±0.47` (`94.7±1.4s`) | `88.22±0.96` (`60.0s`*) | `88.44±0.49` (`60.0s`*) | `88.44±0.49` (`76.3±3.8s`) | **`88.44±0.49`** (**`81.7±2.9s`, -13s**) | `88.11±0.47` (`94.7±1.4s`) |
| **`pulsing_on_off_evasion`** *(ATK% / >=SUS%)* | **`86.33±0.83`** (`99.7%`) | `86.00±0.82` (`99.3%`) | `85.56±0.49` (`99.3%`) | `64.67±6.47` (`98.9%`) | **`86.33±0.83`** (`99.7%`) | **`86.33±0.83`** (`99.7%`) |
| **`flash_crowd`** *(ATK / >=SUS)* | `0.00 / 0.00` | `0.00 / 0.00` | `0.00 / 0.00` | `0.00 / 0.00` | `0.00 / 0.00` | `0.00 / 0.00` |
| **`legitimate_diurnal_drift`** *(ATK / >=SUS)* | `0.00 / 0.00` | `0.00 / 0.00` | `0.00 / 0.00` | `0.00 / 0.00` | `0.00 / 0.00` | `0.00 / 0.00` |
| **`legitimate_cron_size_shift`** *(ATK / >=SUS)* | **`0.00 / 0.00`** | `0.00 / 99.67` | `0.00 / 99.67` | **`0.00 / 0.00`** | `0.00 / 99.33` | **`0.00 / 0.00`** |

### 3.2 Campaign B: independent active enforcement (`repeats = 3`, `108/108` valid)

| Regime | Metric | `rule` | `dt` | `rf` | `mlp` | `hst` | `loda` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`low_and_slow_ramp`** | Benign SR% | `91.73±8.98` | **`93.93±2.73`** | `90.13±10.90` | `91.13±7.21` | `91.43±11.80` | `91.43±13.21` |
| | Sustain ATK% | `95.89±0.47` | `74.33±9.77` | `94.78±0.47` | `73.11±2.09` | `96.00±0.00` | **`96.33±0.00`** |
| | `1stSUS` (s) | `68.00±2.48` | `132.33±22.27` | `69.67±1.43` | `135.33±7.59` | `68.33±1.43` | **`67.00±6.57`** |
| **`verified_udp_slow_ramp`** | Benign SR% | `100.00±0.00` | `100.00±0.00` | `100.00±0.00` | `100.00±0.00` | `100.00±0.00` | `100.00±0.00` |
| | Sustain ATK% | `88.11±0.47` | `88.11±0.47` | `88.33±0.00` | `88.33±0.00` | **`88.33±0.00`** | `88.00±0.00` |
| | `1stSUS` (s) | `94.67±1.43` | `60.00±0.00`* | `60.00±0.00`* | `77.00±4.97` | **`82.00±2.48`** *(-12.7s)* | `95.00±0.00` |
| **`pulsing_on_off_evasion`** | Benign SR% | `96.50±3.66` | `95.87±3.55` | `96.17±6.20` | **`96.83±7.21`** | `95.83±5.45` | `95.87±1.43` |
| | Sustain ATK% | **`96.00±14.34`** | `95.78±15.29` | `95.55±16.25` | `82.44±71.24` | `95.78±15.29` | `95.66±15.78` |
| **`flash_crowd`** | Benign SR% / FPR% | `100.0` / `0.00` | `100.0` / `0.00` | `100.0` / `0.00` | `100.0` / `0.00` | `100.0` / `0.00` | `100.0` / `0.00` |
| **`legitimate_diurnal_drift`** | Benign SR% / FPR% | `100.0` / `0.00` | `100.0` / `0.00` | `100.0` / `0.00` | `100.0` / `0.00` | `100.0` / `0.00` | `100.0` / `0.00` |
| **`legitimate_cron_size_shift`** | Benign SR% / `>=SUS%` | `100.0` / **`0.00`** | `100.0` / `99.67` | `100.0` / `99.67` | `100.0` / **`0.00`** | `100.0` / `99.33` | `100.0` / **`0.00`** |

*\*`dt` and `rf` trigger `SUS` at second 60 in `verified_udp_slow_ramp` because they react to packet-size shifts, consistent with their `99.67%` false `SUS` rate in `cron_size_shift`.*

## 4. Independent audit and final decision against 3 goals

An independent forensic audit verified **PASS** across all 4 pillars:

1. **Pre-action invariance:** `0` post-action map reads, `0` floating-point instructions, and `0/384,192` parity mismatches.
2. **Zero data leakage:** `train` (`1001`) plus `calibration` (`2002`) remain strictly isolated from `holdout` (`3003`), held-out attack strata, and real PCAPs.
3. **RFC 9411 validity:** `108/108` shadow rows and `108/108` active runs pass all hard validity guards (`0` invalid).
4. **Claim integrity and 1–10 year limits:** All 4 limitations (real-PCAP closed-world gap, supervised collapse on `strict_bf_syn` and `low_and_slow_ramp`, `SUSPECT`-lock on `cron_size_shift`, and ultra-slow `+0.12%/s` bypass) are documented transparently.

### Final ML selection decision

| Goal | Status | Assessment by engine |
| :--- | :---: | :--- |
| **1. Fully in-kernel eBPF** | **PASS (All 6)** | 100% integer Q14/Q10/Q15, `506–982 ns/step`, stack `< 512 B`, verifier `demo` and `production` PASS. |
| **2. Better than rule-based (`rule`)** | **PARTIAL / HOLD** | `hst` leads in Layer 1 (`+3.27%` F1, `-28s` on `strict_bf_udp`) and Paired-Shadow (`-13s` on `verified_udp_slow_ramp`, `PROMOTE`), but stays **`HOLD`** in Active Enforcement because of benign SR variance (`low_and_slow` and `pulsing`, overlapping CIs), a `1s` delta, and `99.33%` `SUS`-lock on `cron_size_shift`. `loda` leads in Unseen F1 (`92.83%`), avoids `cron_size_shift` lock (`0.0%`), and reaches `96.33%` ATK on active `low_and_slow_ramp`, but provides no early warning on `verified_udp_slow_ramp` (`95s`). |
| **3. Cross-client scalable (zero-dataset)** | **PASS (Unsupervised and Rule)** | `rule`, `hst`, and `loda` achieve **`0.00%` FPR (`ATK` and `>=SUS`)** across all 307 real PCAP windows and `100 pps–10 Mpps`. Supervised engines (`dt`, `rf`, `mlp`) **FAIL** Goal 3 (`5.5%–24.8%` `>=SUS` FPR on real PCAPs and collapse on `strict_bf_syn` and `low_and_slow_ramp`). |

**Final operational recommendation:** Keep **`rule`** (rule-based) as the default enforcement engine (`0.0%` FPR, `0.0%` `SUS`-lock on `cron_size_shift`), and expose **`hst`** (for early verified capacity-flood detection) and **`loda`** (for unseen-attack resilience without size-shift `SUS`-lock) as shadow or opt-in modes via `--macro-engine`.

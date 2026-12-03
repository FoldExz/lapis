# LAPIS v4: 6-Engine Apples-to-Apples In-Kernel Benchmark & RFC 9411 Evaluation

**Status:** Lengkap & Terverifikasi (Phase 1–5 + Independent Forensic Audit PASS)  
**Kontrak:** 100% *apples-to-apples* pada 10 fitur Q14 *pre-action* (`z10[0..9]`), `OnlineRobustNormalizer`, `Page's CUSUM`, `Asymmetric Hysteresis`, `floor_pps` Guard, `Universal Hard Saturation Override`, dan `Poison-Safe Gated Update` yang **identik** — berjalan 100% integer di dalam kernel Linux 6.8 eBPF dengan **ABI 10 utuh** ([include/lapis.h](../include/lapis.h) tidak berubah).

---

## 1. Ringkasan 6 Mesin & Profil Kernel (Phase 1)

| # | Mesin | Paradigma | Subruang Input | BPF `ns/step` (`t_v4_step`) | Stack Max Fungsi | Paritas Python–C–eBPF |
| :---: | :--- | :--- | :--- | ---: | ---: | :---: |
| 0 | **`LAPIS-R+`** | Rule-Based v4 (Baseline Adil) | `z10[0..9]` + `pool_tot` | `506 ns` | `72 B` (`v4_mode_step`) | `0 / 64.032` mismatch |
| 1 | **`v4-DT`** | Supervised Decision Tree (`depth <= 6`) | `z10[0..9]` (per-kelas) | `515 ns` | `0 B` (`v4_score_dt`) | `0 / 64.032` mismatch |
| 2 | **`v4-RF`** | Supervised Random Forest (`7 × depth <= 6`) | `z10[0..9]` (per-kelas) | `601 ns` | `8 B` (`v4_score_rf_tree`) | `0 / 64.032` mismatch |
| 3 | **`v4-MLP`** | Supervised Q14 MLP (`10 → 16 ReLU → 1`) | `z10[0..9]` (per-kelas) | `690 ns` | `8 B` (`v4_score_mlp`) | `0 / 64.032` mismatch |
| 4 | **`v4A-HST`** | Unsupervised Online 4-D Shape HS-Trees (`8 × 16`) | `z10[6..9]` (*4-D shape*) | `703 ns` | `8 B` (`v4_hst_score`) | `0 / 64.032` mismatch |
| 5 | **`v4A-LODA`** | Unsupervised Online 4-D Shape LODA (`16 × 8`) | `z10[6..9]` (*4-D shape*) | `982 ns` | `48 B` (`v4_score_loda`) | `0 / 64.032` mismatch |

- **Total Paritas Bit-Eksak Track A:** **`384.192 / 384.192` step (`0` mismatch)** across edge (`342`), stress (`4.500`), 13 real PCAP (`8.310`), dan holdout (`371.040`).
- **Verifier Linux 6.8:** `4/4` objek BPF (`demo` & `production`, main & test) **PASS**, `0` instruksi *floating-point*, `kern_test` demo **`5.915/5.915`** & production **`5.894/5.894`**, `test-testbed` **`128/128` OK**.
- **Anti-Leakage Supervised ([train_v4_supervised.py](../ml_lapis/train_v4_supervised.py)):** `v4-DT`, `v4-RF`, `v4-MLP` dilatih **eksklusif** pada split `train` (`seed_base=1001`) + `calibration` (`seed_base=2002`) — **0 akses** ke `holdout` (`3003`), stratum held-out (`subtle_multi_feat_10g`, `pulsing_rt3`, `multi_dport_rt1`), Stress Audit, maupun PCAP testbed nyata. SHA256 artefak: `95f6dd15cb22cc8a` ([v4_models.json](../models/v4_models.json)).

---

## 2. Evaluasi Lapis 1: Metrik ML Lengkap & Generalisasi (Phase 2)

Sumber: [eval_v4_layer1.py](../ml_lapis/eval_v4_layer1.py) → [metrics.json](../eval_results_v4/layer1_6engines/metrics.json).

### 2.1 Suite 1A (In-Distribution Holdout) & Suite 1B (Unseen Attack Strata)

| Mesin | 1A Prec% | 1A Rec% | 1A F1% | 1A FPR (ATK)% | 1A ROC-AUC | 1A PR-AUC | 1A TTD_ATK | 1B Unseen F1% | 1B Unseen ROC-AUC | 1B Unseen TTD_ATK |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`LAPIS-R+`** | `99.94` | `84.72` | `91.70` | `0.0204` | `0.99902` | `0.99808` | `1.50s` | `91.26` | `0.84523` | `1.79s` |
| **`v4-DT`** | `100.00` | `93.13` | `96.44` | `0.0000` | `0.99994` | `0.99991` | `0.81s` | `90.41` | `0.83773` | `1.61s` |
| **`v4-RF`** | `100.00` | `93.13` | `96.44` | `0.0000` | `1.00000` | `1.00000` | `0.81s` | `92.52` | `0.85490` | `1.61s` |
| **`v4-MLP`** | `100.00` | `93.13` | `96.44` | `0.0000` | `1.00000` | `1.00000` | `0.81s` | `92.24` | `0.84340` | `1.66s` |
| **`v4A-HST`** | `99.90` | `90.50` | `94.97` | `0.0357` | `0.99991` | `0.99979` | `1.11s` | `92.50` | `0.84284` | `1.66s` |
| **`v4A-LODA`** | `99.81` | `92.51` | `96.02` | `0.0714` | `0.99996` | `0.99990` | `0.88s` | **`92.83`** | `0.84263` | **`1.57s`** |

### 2.2 Suite 1B (Stress Audit), 1C (Cross-Scale 100 pps – 10 Mpps), & 1D (13 PCAP Nyata Zero-Retrain)

| Mesin | `1_strict_bf_syn` ATK% (`1stATK`) | `2_strict_bf_udp` `>=SUS%` (`1stSUS`) | `4_cron_size_shift` `>=SUS%` | `1C` Cross-Scale FPR (`100–10M pps`) | `1D` Real PCAP Benign ATK FPR% | `1D` Real PCAP Benign `>=SUS` FPR% | `1D` Attack PCAPs Det (ATK) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| **`LAPIS-R+`** | **`87.50%`** (`15s`) | `41.67%` (`70s`) | **`0.00%`** | `0.00%` (F1 `93.5–96.6%`) | `0.000%` | **`0.000%`** | `8/10` |
| **`v4-DT`** | `33.33%` (`80s`) | `41.67%` (`70s`) | `100.00%` | `0.00%` (F1 `93.9–95.5%`) | `0.000%` | **`5.537%`** *(17/307)* | `8/10` |
| **`v4-RF`** | `44.17%` (`67s`) | `94.17%` (`7s`*) | `100.00%` | `0.00%` (F1 `95.7–97.2%`) | `0.000%` | **`24.756%`** *(76/307)* | `8/10` |
| **`v4-MLP`** | `40.00%` (`72s`) | `70.83%` (`35s`) | **`0.00%`** | `0.00%` (F1 `95.7–97.2%`) | `0.000%` | **`6.189%`** *(19/307)* | `8/10` |
| **`v4A-HST`** | **`87.50%`** (`15s`) | **`65.00%`** (**`42s`, -28s**) | `100.00%` | `0.00%` (F1 `94.7–96.8%`) | `0.000%` | **`0.000%`** | `8/10` |
| **`v4A-LODA`** | **`87.50%`** (`15s`) | `41.67%` (`70s`) | **`0.00%`** | `0.00%` (F1 `95.7–97.2%`) | `0.000%` | **`0.000%`** | `8/10` |

### 2.3 Suite 1E: Stabilitas Jangka Panjang (1–10 Tahun) & Ablasi

1. **Permanent Benign Shift (`3.600s` pasca-migrasi ke profil backup):** `LAPIS-R+`, `v4-MLP`, dan **`v4A-LODA`** bersih **`0.00%` ATK / `0.00%` `>=SUS`** (`locked_at_1h = False`), sedangkan `v4-DT`, `v4-RF`, dan `v4A-HST` mengalami **`100.0%` `SUSPECT`-lock** (`0.00%` ATK) hingga operator memicu `v4_ctrl.rebaseline_seq`.
2. **Ultra-Slow Boiling-Frog (`+0.12%/s` verified UDP, `1.800s`):** **Seluruh 6 mesin terlewati** (`first_sus = None`, `first_atk = None`, `mu0_drift_x = 7.91×`) karena kenaikan `<= 16` unit/detik masih diizinkan oleh `OnlineRobustNormalizer` agar trafik diurnal sah (`2.97×`) dapat beradaptasi.
3. **Ablasi Auto-Rebaseline (`W_shift = 300s`) vs Poison-Safe Gate Ketat:** Di `v4A-HST`, *auto-rebaseline* mengurangi durasi `SUSPECT` selama *pre-attack shape staging* dari `89.29%` menjadi `81.79%`, membuktikan secara empiris bahwa mengizinkan pembaruan baseline saat `mode == M_SUSPECT` membuka celah peracunan. Oleh karena itu, kernel default **mempertahankan gerbang poison-safe ketat** dan menyediakan `v4_ctrl.rebaseline_seq` eksplisit untuk migrasi terencana.
4. **Blind Spot Partisi vs Proyeksi:** Pada probe `strong_single_axis_sz_4000` (`[200,200,4000,200]`) dan `anti_corr_oblique_2400_0` (`[2400,0,0,2400]`), `v4A-HST` memberi `a_score = 0` (terhalang partisi acak sumbu-sejajar kedalaman 4), sedangkan `v4A-LODA` mencatat `a_score = 319` dan `35`.

---

## 3. Evaluasi Lapis 2: Live 3-VM RFC 9411 (`repeats = 3`, Mean ± 95% CI)

Sumber: [rfc9411_6eng_shadow/comparison_report.md](../eval_results_v4/rfc9411_6eng_shadow/comparison_report.md) (`18/18` run = `108/108` baris valid) & [rfc9411_6eng_active/comparison_report.md](../eval_results_v4/rfc9411_6eng_active/comparison_report.md) (`108/108` run independen valid).  
Parameter: `60s warmup → 300s sustain → 60s recovery`, `--pps 500 --peak-pps 1500 --l3-rate 1000`, `node3_service.py` + 7 protokol benign konkuren. **Semua 216 baris hasil di kedua kampanye memiliki `rx_gap=0`, `softnet_drop=0`, `xdp_aborted=0`, `v4_loss=0`, `gen_miss=0.0%`, dan `Max Class FPR = 0.00±0.00%`.**

### 3.1 Kampanye A: 6-Way Paired-Shadow (`repeats = 3`, `108/108` Valid)

| Rezim | `LAPIS-R+` | `v4-DT` | `v4-RF` | `v4-MLP` | `v4A-HST` | `v4A-LODA` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`low_and_slow_ramp`** *(ATK% / 1stSUS)* | `96.33±0.00` (`68.0s`) | `73.00±2.87` (`136.3s`) | `95.22±0.47` (`70.0s`) | `71.00±3.30` (`138.7s`) | `96.44±0.49` (`67.7s`) | **`96.78±0.47`** (`67.7s`) |
| **`verified_udp_slow_ramp`** *(ATK% / 1stSUS)* | `88.11±0.47` (`94.7±1.4s`) | `88.22±0.96` (`60.0s`*) | `88.44±0.49` (`60.0s`*) | `88.44±0.49` (`76.3±3.8s`) | **`88.44±0.49`** (**`81.7±2.9s`, -13s**) | `88.11±0.47` (`94.7±1.4s`) |
| **`pulsing_on_off_evasion`** *(ATK% / >=SUS%)* | **`86.33±0.83`** (`99.7%`) | `86.00±0.82` (`99.3%`) | `85.56±0.49` (`99.3%`) | `64.67±6.47` (`98.9%`) | **`86.33±0.83`** (`99.7%`) | **`86.33±0.83`** (`99.7%`) |
| **`flash_crowd`** *(ATK / >=SUS)* | `0.00 / 0.00` | `0.00 / 0.00` | `0.00 / 0.00` | `0.00 / 0.00` | `0.00 / 0.00` | `0.00 / 0.00` |
| **`legitimate_diurnal_drift`** *(ATK / >=SUS)* | `0.00 / 0.00` | `0.00 / 0.00` | `0.00 / 0.00` | `0.00 / 0.00` | `0.00 / 0.00` | `0.00 / 0.00` |
| **`legitimate_cron_size_shift`** *(ATK / >=SUS)* | **`0.00 / 0.00`** | `0.00 / 99.67` | `0.00 / 99.67` | **`0.00 / 0.00`** | `0.00 / 99.33` | **`0.00 / 0.00`** |

### 3.2 Kampanye B: Active Enforcement Independen (`repeats = 3`, `108/108` Valid)

| Rezim | Metrik | `LAPIS-R+` | `v4-DT` | `v4-RF` | `v4-MLP` | `v4A-HST` | `v4A-LODA` |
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

*\*`v4-DT/RF` memicu `SUS` pada detik 60 di `verified_udp_slow_ramp` karena sensitif terhadap pergeseran ukuran, konsisten dengan `99.67%` `SUS` palsu di `cron_size_shift`.*

---

## 4. Audit Independen & Keputusan Akhir terhadap 3 Goal

Audit forensik independen memverifikasi **PASS** pada seluruh 4 pilar:
1. **Pre-Action Invariance & ABI 10:** `git diff include/lapis.h` kosong; 0 pembacaan map pasca-aksi; 0 float; paritas `0/384.192` mismatch.
2. **Zero Data Leakage:** `train` (`1001`) + `calibration` (`2002`) terisolasi penuh dari `holdout` (`3003`), held-out attack strata, dan PCAP nyata.
3. **Validitas RFC 9411:** `108/108` baris shadow + `108/108` run active memenuhi seluruh guard keras (`0` invalid).
4. **Kejujuran Klaim & Batas 1–10 Tahun:** Seluruh 4 keterbatasan (closed-world gap PCAP nyata, kolaps `strict_bf_syn` & `low_and_slow_ramp` supervised, `SUSPECT`-lock pada `cron_size_shift`, serta bypass ultra-pelan `+0.12%/s`) terdokumentasi jujur.

### Keputusan Akhir ML Terbaik

| Goal | Status | Penilaian Jujur per Mesin |
| :--- | :---: | :--- |
| **1. Fully In-Kernel eBPF** | **PASS (Semua 6)** | 100% integer Q14/Q10/Q15, `506–982 ns/step`, stack `< 512 B`, verifier `demo` & `production` PASS. |
| **2. Better than Rule-Based (`LAPIS-R+`)** | **PARTIAL / HOLD** | `v4A-HST` unggul di Lapis 1 (`+3.27%` F1, `-28s` `strict_bf_udp`) & Paired-Shadow (`-13s` `verified_udp_slow_ramp`, `PROMOTE`), namun di Active Enforcement `v4A-HST` tertahan **`HOLD`** karena 4 varians SR benign (`low_and_slow` / `pulsing`, CI tumpang tindih), 1 selisih `1s` di `r2`, dan `99.33%` `SUS`-lock di `cron_size_shift`. `v4A-LODA` unggul di Unseen F1 (`92.83%`), bebas `cron_size_shift` lock (`0.0%`), dan mencatat `96.33%` ATK di `low_and_slow_ramp` active, tetapi belum memberi peringatan dini di `verified_udp_slow_ramp` (`95s`). |
| **3. Scalable Lintas Klien (Zero-Dataset)** | **PASS (Unsupervised & Rule)** | `LAPIS-R+`, `v4A-HST`, dan `v4A-LODA` mencapai **`0.00%` FPR (`ATK` & `>=SUS`)** di seluruh 307 jendela PCAP nyata dan `100 pps–10 Mpps`. Sebaliknya, supervised (`v4-DT`, `v4-RF`, `v4-MLP`) **GAGAL** Goal 3 (`5.5%–24.8%` `>=SUS` FPR di PCAP nyata & kolaps pada `strict_bf_syn` / `low_and_slow_ramp`). |

**Rekomendasi Operasional Final:** Pertahankan **`LAPIS-R+`** sebagai mesin penegakan default yang bersih (`0.0%` FPR, `0.0%` `SUS`-lock pada `cron_size_shift`), dan sediakan **`v4A-HST`** (untuk deteksi dini *verified capacity flood*) serta **`v4A-LODA`** (untuk ketahanan *unseen attacks* bebas `SUS`-lock pada pergeseran ukuran) sebagai mode *shadow* / *opt-in* melalui `--v4-engine`.

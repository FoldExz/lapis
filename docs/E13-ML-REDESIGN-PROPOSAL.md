# Proposal Desain Ulang ML E13 (`E13-v2`) & Arsitektur Peran ML L3/L4 di Produksi

**Status Dokumen:** Proposal Teknis (Menunggu Persetujuan Desain — **Belum Ada Perubahan ABI 10/11 maupun Kode Produksi**)  
**Baseline Kode:** HEAD `ac69f155` (*Apply P2 ML, controller, and RFC 9411 benchmark hardening*) + tindak lanjut Prod-B ([PROD-READINESS-AUDIT.md](file:///home/fxz/lapis/docs/PROD-READINESS-AUDIT.md))  
**Lingkup Audit:** [lapis.h](file:///home/fxz/lapis/include/lapis.h), [timer.h](file:///home/fxz/lapis/bpf/timer.h), [pktpath.h](file:///home/fxz/lapis/bpf/pktpath.h), [lapis_ml.h](file:///home/fxz/lapis/include/lapis_ml.h), [lapis_cfg.h](file:///home/fxz/lapis/include/lapis_cfg.h), [lapis_prim.h](file:///home/fxz/lapis/include/lapis_prim.h), [cfg_store.c](file:///home/fxz/lapis/user/cfg_store.c), [train_and_export.py](file:///home/fxz/lapis/ml_lapis/train_and_export.py), [verify_parity_and_kernel.py](file:///home/fxz/lapis/ml_lapis/verify_parity_and_kernel.py), dan [models.json](file:///home/fxz/lapis/models/models.json).

---

## Ringkasan Eksekutif

Audit jalur fitur dan inferensi E13 membuktikan bahwa **100% False Positive Rate (FPR)** model E13 pada trafik benign skala produksi (`10 Gbps TCP`, `QUIC/UDP`, `DNS resolver sibuk`) bukan sekadar masalah kekurangan data latih, melainkan **kegagalan struktural pada definisi fitur, strategi ablasi, serta asumsi *closed-world* skala lab**.

Keputusan desain yang diajukan dalam proposal ini bersifat tegas:
1. **Batasi otoritas ML di L3/L4:** **Tolak** penggunaan model ML supervised biner (`DT`/`RF`/`MLP`) sebagai penentu otonom `M_ATTACK` maupun `ph_block()` di jalur paket produksi. Pertahankan **`LAPIS-R` + Stateful Protocol Guards (S1–S4)** sebagai otoritas deterministik utama (*primary deterministic enforcer*), dan posisikan ML dalam **Arsitektur Hybrid 2-Tier**:
   - **Tier 1 (Default Produksi):** *Shadow / Advisory Anomaly Scorer* (memancarkan skor `0..1000` di `EV_WINDOW` tanpa hak mengubah mode/blokir).
   - **Tier 2 (Opt-In Pasca-Gate):** *Bounded `SUSPECT`-Only Corroborator* (maksimal mengusulkan `M_NORMAL -> M_SUSPECT` untuk pengetatan `L3` dan persiapan *challenge*; dilarang melompat ke `M_ATTACK` tanpa koroborasi deterministik `LAPIS-R`).
2. **Rancang ulang total fitur E13 menjadi `E13-v2` (10 fitur aktif, `DEPLOY_ABLATIONS = ∅`):** Ganti seluruh fitur absolut (`F_PPS`, `F_PPSU`), fitur yang bergantung pada workload (`F_AVG`), jumlah klien (`F_TOP1`, `F_TOP8`), dan jebakan *two-regime* (`F_BASE`) dengan **10 fitur rasio/kelebihan (*excess*) yang sepenuhnya *scale-invariant*, *monotone* (`+1`), *pre-action invariant* (bebas `F_DROP`), dan *eBPF verifier-safe***.
3. **Pipeline Training Tahan *Label Poisoning* Tanpa Labeling Manual:** Gunakan kombinasi **Winsorized Asymmetric EWMA + 7-Day Anchor**, **Deterministic Quarantine + Unsupervised Contamination Trimming ($\epsilon = 5\%$)**, **Monotonic Conformal Calibration + Counterfactual Attack Overlay**, dan **Temporal Block Split**.

---

## 1. Audit Mendalam Jalur Fitur & Inferensi E13 Saat Ini

### 1.1 Peta End-to-End Jalur E13

Alur data E13 dari *wire* hingga keputusan mode dan *parity check* melintasi enam lapisan kode:

1. **Pencatatan *Hot-Path* Per-CPU (`bpf/pktpath.h`):**
   - `pk_offered()` ([pktpath.h#L288-L325](file:///home/fxz/lapis/bpf/pktpath.h#L288-L325)) menghitung `off_total`, `off_pkts[k]`, `off_bytes[k]`, `tcp_syn`, histogram ukuran `szh[k][8]`, sub-interval `sub[k][16]`, dan melakukan sampling HLL (`pk_hll`) saat `sketch_factor > 1`.
   - S3 guard mencatat `try_[k]` dan kecocokan pra-S4 (`g_tcp()` di [pktpath.h#L754-L777](file:///home/fxz/lapis/bpf/pktpath.h#L754-L777), `g_dns()` di [pktpath.h#L1012-L1023](file:///home/fxz/lapis/bpf/pktpath.h#L1012-L1023), `g_udp()` di [pktpath.h#L1100-L1150](file:///home/fxz/lapis/bpf/pktpath.h#L1100-L1150), `g_icmp()` & `g_arp()` di [pktpath.h#L1184-L1226](file:///home/fxz/lapis/bpf/pktpath.h#L1184-L1226)).
   - `pk_offered_proof()` ([pktpath.h#L1673-L1700](file:///home/fxz/lapis/bpf/pktpath.h#L1673-L1700)) memisahkan `off_ver[k]` vs `off_unver[k]` dan memanggil `ss_update()` hanya untuk `off_unver`.
   - `pk_admit()` ([pktpath.h#L1403-L1410](file:///home/fxz/lapis/bpf/pktpath.h#L1403-L1410)) menginkremen `ok_[k]` dan `pass_ver[k]` **setelah** S4 `pk_budget()`.
2. **Agregasi Periodik `bpf_timer` ([timer.h](file:///home/fxz/lapis/bpf/timer.h)):**
   - `sum_cpu_cb()` ([timer.h#L123-L166](file:///home/fxz/lapis/bpf/timer.h#L123-L166)) menjumlahkan `pc_bank` lintas CPU ke `tstate->c[k]`, termasuk menyimpan sementara `pb->tcp_syn` ke `a->raw[F_VS]`.
   - `ph_hll()` ([timer.h#L267-L292](file:///home/fxz/lapis/bpf/timer.h#L267-L292)) menghitung `uniq` (`ec`) dan `new_src = (eu > ep) ? eu - ep : 0` (dibekukan ke `0` saat `prev_hll_invalid || prev_sampled || sketch_factor > 1`).
   - `ph_hh()` ([timer.h#L337-L394](file:///home/fxz/lapis/bpf/timer.h#L337-L394)) menggabungkan *Space-Saving* per-CPU (`32 × 4`) ke `cand` (`512` entri) untuk memperoleh `top1` dan `top8`.
3. **Ekstraksi & Encoding Fitur (`feat_calc`, [timer.h#L470-L511](file:///home/fxz/lapis/bpf/timer.h#L470-L511), [lapis.h#L538-L541](file:///home/fxz/lapis/include/lapis.h#L538-L541)):**
   - Menghitung `raw[0..13]` (`__u64`) dan `enc.f[0..15]` (`__u16`), dengan `q_log2()` ([lapis_prim.h#L57-L63](file:///home/fxz/lapis/include/lapis_prim.h#L57-L63)) yang menghasilkan 8 langkah per oktaf (`q_log2(1000) = 63`, `q_log2(1024) = 64`, `q_log2(0x7FFFFFFF) = 231`).
4. **Inferensi & Pengendali Mode ([lapis_ml.h#L48-L131](file:///home/fxz/lapis/include/lapis_ml.h#L48-L131), [timer.h#L538-L656](file:///home/fxz/lapis/bpf/timer.h#L538-L656)):**
   - `decide_class()` memanggil `feat_calc()` lalu `decide_class_mode()`.
   - `predict_class()` ([timer.h#L577-L593](file:///home/fxz/lapis/bpf/timer.h#L577-L593)) memanggil `lapis_ml_predict()` pada bobot bank aktif. Untuk `PROFILE=production` saat ini, [timer.h#L605-L606](file:///home/fxz/lapis/bpf/timer.h#L605-L606) dan [lapis_cfg.h#L199-L224](file:///home/fxz/lapis/include/lapis_cfg.h#L199-L224) memaksa `sel = 0` (`LAPIS-R`) jika `F_ENFORCE` aktif.
5. **Validasi Bobot & Muatan Bank ([lapis_cfg.h#L259-L315](file:///home/fxz/lapis/include/lapis_cfg.h#L259-L315), [cfg_store.c#L1737-L1801](file:///home/fxz/lapis/user/cfg_store.c#L1737-L1801)):**
   - `cfg_check_ml_bank()` memverifikasi DAG pohon (`MAX_NODES = 63`, `ML_TREE_DEPTH = 8`) dan rentang Q12 (`cfg_ml_weight_valid()`, `[-32768, 32767]` bila flag `ML_E13_P2 = 1U` aktif).
6. **Training, Ekspor & Parity ([train_and_export.py](file:///home/fxz/lapis/ml_lapis/train_and_export.py), [run_cv_sweep.py](file:///home/fxz/lapis/run_cv_sweep.py), [verify_parity_and_kernel.py](file:///home/fxz/lapis/ml_lapis/verify_parity_and_kernel.py)):**
   - `DEPLOY_ABLATIONS = {4, 5, 9, 10}` ([train_and_export.py#L59](file:///home/fxz/lapis/ml_lapis/train_and_export.py#L59)) men-zero fitur sebelum pelatihan DT/RF/MLP.

### 1.2 Perbaikan P2/Prod-B yang Sudah Ada vs Cacat Fundamental yang Tersisa

Pada baseline HEAD + tindak lanjut Prod-B, beberapa bug mekanis telah ditutup:
- `F_ENFORCE` di `PROFILE=production` sudah dikunci ke `LAPIS-R` (`model_sel = 0`).
- `train_and_export.py#L188-L189` dan `cfg_check_ml_bank()` sudah menerapkan clamp dan validasi rentang `[-32768, 32767]` untuk Q12.
- `pk_offered_proof()` ([pktpath.h#L1698-L1700](file:///home/fxz/lapis/bpf/pktpath.h#L1698-L1700)) telah dipindah ke **setelah** `lapis_forward_guard()` sehingga `SVC_SERVER` UDP, `g_dns`, `g_udp`, `g_icmp`, `g_arp`, dan `host_tcp_tier1` tidak lagi salah terhitung sebagai `off_unver`.
- `l4_pressure()` ([timer.h#L406-L410](file:///home/fxz/lapis/bpf/timer.h#L406-L410)) mensyaratkan `l4hit >= 2 && l4hit * 100 >= off_pkts`, dan `sampled_calm()` ([timer.h#L412-L416](file:///home/fxz/lapis/bpf/timer.h#L412-L416)) mencegah kebuntuan *baseline-freeze* saat `sketch_factor > 1`.

Namun, **set fitur E13 dan bobot [models.json](file:///home/fxz/lapis/models/models.json) tetap gagal total di produksi** akibat empat cacat struktural berikut:

#### A. Audit Fitur Per-Indeks (`F_PPS`..`F_DROP`)

| Idx | Fitur | Rumus Aktual ([timer.h#L479-L510](file:///home/fxz/lapis/bpf/timer.h#L479-L510)) | Scale-Inv? | Pre-Action? | Non-Ablated? | Akar Kegagalan di Produksi (`models.json` & `dataset_e13_full.csv`) |
| :-: | :--- | :--- | :---: | :---: | :---: | :--- |
| **0** | `F_PPS` | `q_log2(off_pkts * 1e9 / dt)` | **TIDAK** | Ya | Ya | Volume absolut. Benign lab p95 = `1..138 pps` (`enc 1..40`); produksi 10G TCP = `1 Mpps` (`enc 143`). `TCP RF[0]` memicu di `F_PPS > 55` (`>= 512 pps`); `ARP RF[0]` di `> 19` (`>= 24 pps`). |
| **1** | `F_PPSU` | `q_log2(off_unver * 1e9 / dt)` | **TIDAK** | Ya | Ya | Volume unverified absolut. `DNS DT` adalah *stump* tunggal `F_PPSU <= 25` (`>= 40 pps = ATTACK`!). `TCP RF[0..1]` memicu di `> 19` (`>= 24 SYN/s`); `ICMP DT/RF[0]` di `> 19` (`>= 24 pps`). |
| **2** | `F_UNVR` | `off_unver * 1000 / off_pkts` | **Ya** | Ya | Ya | Secara teori baik, namun data latih historis ([dataset_e13_full.csv](file:///home/fxz/lapis/ml_lapis/data/dataset_e13_full.csv)) direkam sebelum fix stage-order Prod-B (`F_UNVR = 1000` untuk benign DNS & UDP!). Juga tidak membedakan kelas yang memang stateless (`ARP`/`ICMP`). |
| **3** | `F_VS` | Non-TCP: `ok_*1000/try_` (`try_>=8?1000`); TCP `enc`: `tcp_syn*1000/off_pkts` | Parsial | **TIDAK** *(non-TCP)* | Ya | 1) Untuk non-TCP, `ok_` dicatat di `pk_admit()` **setelah S4 `pk_budget()`** ([pktpath.h#L1407](file:///home/fxz/lapis/bpf/pktpath.h#L1407)) sehingga *drop* S4 mengotori `F_VS`; 2) `g_icmp()` hanya mengisi `try_` untuk `type=0`, bukan `type=8` (ICMP Echo flood punya `F_VS=1000`); 3) Untuk `C_TCP`, `tcp_syn/off_pkts` buta terhadap **ACK/RST flood** (`0`), tenggelam di 10G TCP (`20`‰), dan FP di koneksi TCP pendek (`333..500`‰ > ambang DT `338`). |
| **4** | `F_NEWSRC` | `q_log2(new_src * 1e9 / dt)` | **TIDAK** | Ya | **TIDAK** | Diablasi (`0` di `DEPLOY_ABLATIONS`), namun tetap dihitung di `feat_calc()` ([timer.h#L489-L490](file:///home/fxz/lapis/bpf/timer.h#L489-L490)). Meski tidak diablasi, laju absolut `new_src/s` tidak *scale-invariant* (5k user baru di CDN 10G vs 50 bot di lab). |
| **5** | `F_UNIQ` | `q_log2(uniq * 1e9 / dt)` | **TIDAK** | Ya | **TIDAK** | Diablasi di `DEPLOY_ABLATIONS`, tetap dihitung di `feat_calc()` ([timer.h#L491-L492](file:///home/fxz/lapis/bpf/timer.h#L491-L492)). Laju absolut `uniq` gagal di jaringan berpopulasi ribuan–puluhan ribu IP. |
| **6** | `F_TOP1` | `top1 * 1000 / off_pkts` | **TIDAK** *(klien)* | Ya | Ya | 1) *Denominator mismatch*: `ss_update()` hanya melacak `off_unver`, tapi pembaginya `off_pkts`; 2) *Client-count bias*: jumlah klien lab kecil (1–8 klien) tidak mewakili 10k–100k klien produksi. |
| **7** | `F_TOP8` | `top8 * 1000 / off_pkts` | **TIDAK** *(klien)* | Ya | Ya | Di lab, 8 klien benign membuat `UDP` selalu memiliki `F_TOP8 = 1000`. Pohon `UDP DT` dan `UDP RF[1..2]` menyalahgunakannya sebagai *shortcut* (`F_TOP8 <= 998/999 -> ATTACK`), menghasilkan **100% FPR** saat klien > 8 (QUIC/CGNAT). |
| **8** | `F_AVG` | `off_bytes / off_pkts` | **TIDAK** *(workload)* | Ya | Ya | Sangat bergantung profil aplikasi. Lab UDP benign rata-rata `344 B` (`p95=491 B`); `UDP DT/RF` memicu `ATTACK` di `F_AVG > 413..510 B` — langsung memblokir 100% HTTP/3 QUIC (`1200–1350 B`), WireGuard, dan DNSSEC. |
| **9** | `F_SZMODE` | `max(szh[0..7]) * 1000 / off_pkts` | Ya *(jika normal)* | Ya | **TIDAK** | Diablasi karena sensitif terhadap ukuran payload tetap generator trafik lab. |
| **10** | `F_BURST` | CV sub-interval `sub[16]` | Ya | Ya | **TIDAK** | Diablasi, namun fungsi `f_burst()` ([timer.h#L454-L467](file:///home/fxz/lapis/bpf/timer.h#L454-L467)) tetap terkompilasi sebagai *call frame* tambahan yang menyumbang **88 B stack** pada rantai `tick_decide_cb` (`408 B` total). |
| **11** | `F_BASE` | `q_log2(pps * 1000 / max(floor, base))` | **TIDAK** *(two-regime)* | Ya | Ya | **Confounder Kritis `floor_pps`:** Di lab, benign berada *di bawah* `floor_pps` (`raw p95: TCP 276, UDP 196, DNS 110`; `enc <= 48`), sedangkan attack berada *di atas* `floor_pps` (`enc 79..105`). Pohon belajar batas `F_BASE <= 40..63`! Di produksi, trafik benign steady-state **selalu berada di sekitar `1.0× baseline` (`raw ≈ 1000`, `enc = 63`)** — fluktuasi normal `+2.4%` (`enc = 64`) langsung memicu `TCP DT/RF[1..2]`, `UDP RF[1..2]` (`>= 0.24×`), `DNS RF[1..2]` (`>= 0.51×`), dan `ICMP RF[1..2]` (`>= 0.14×`). |
| **12** | `F_POOL` | `q_log2(ppsu * 1000 / l3_rate)` | Parsial | Ya | Ya | Relatif terhadap kapasitas `l3_rate`, **tetapi** di dataset lab benign selalu `< 6%` pool (`enc <= 37`). `UDP DT` memecah di `F_POOL > 24..30` (`3.6%..6%` kapasitas pool!). |
| **13** | `F_DROP` | `drops * 1000 / off_pkts` (`enc=0`) | — | **Ya** (`0` di `enc`) | Ya | Aman (`enc[F_DROP] = 0` di [timer.h#L509](file:///home/fxz/lapis/bpf/timer.h#L509)). |

#### B. Cacat Jalur Inferensi, Kalibrasi, & Uji Paritas

1. **Ketidakcocokan Kalibrasi MLP vs `decide_class_mode()`:**
   - `QuantizedMLP.from_sklearn()` ([train_and_export.py#L207-L218](file:///home/fxz/lapis/ml_lapis/train_and_export.py#L207-L218)) mengkalibrasi `b2_q14` dengan asumsi batas keputusan tunggal `score > 0` (yang oleh `lapis_ml_q14()` di [lapis_ml.h#L107](file:///home/fxz/lapis/include/lapis_ml.h#L107) dipetakan ke `500`).
   - Padahal, `decide_class_mode()` ([timer.h#L615-L616](file:///home/fxz/lapis/bpf/timer.h#L615-L616)) memakai **empat ambang**: `raw = (pred >= 650 ? ATTACK : pred >= 450 ? SUSPECT : NORMAL)` dan `stay = (pred >= 500 ? ATTACK : pred >= 350 ? SUSPECT : NORMAL)`. Akibatnya `score = 0` (`pred = 500`) sudah memicu `raw = M_SUSPECT` & `stay = M_ATTACK`, dan `score = -3200` (`pred = 450`) sudah cukup untuk mendorong `M_NORMAL -> M_SUSPECT`.
2. **Blindspot `verify_parity_and_kernel.py`:**
   - [verify_parity_and_kernel.py](file:///home/fxz/lapis/ml_lapis/verify_parity_and_kernel.py) hanya mengompilasi dan menguji `models/models.h` (`lapis_predict` biner `{0, 1}`), **tidak** memverifikasi jalur produksi aktual `lapis_ml_predict()` ([lapis_ml.h#L110-L131](file:///home/fxz/lapis/include/lapis_ml.h#L110-L131)) yang membaca `models/models.json` dan menghasilkan skor margin `0..1000`, serta tidak memeriksa paritas `feat_calc()` maupun invariansi skala.
   - Uji ablasi di [verify_parity_and_kernel.py#L69-L72](file:///home/fxz/lapis/ml_lapis/verify_parity_and_kernel.py#L69-L72) memang memutasi indeks `4, 5, 9, 10`, namun `train_and_export.py#L491-L493` pada fungsi `evaluate_multiclass_window_derivation` hanya men-zero indeks `9` dan `10` (melewatkan `4` dan `5`).
3. **Drift Skrip Pelatihan & Dokumentasi:**
   - `models/models.json` aktual memiliki `rf_count = 3` dan 10–11 neuron MLP aktif yang dihasilkan oleh [run_cv_sweep.py](file:///home/fxz/lapis/run_cv_sweep.py), berbeda dari default [train_and_export.py](file:///home/fxz/lapis/ml_lapis/train_and_export.py) (`rf = 5`, `hidden = 8`).
   - [ARSITEKTUR-DUAL-MODE-DAN-ADAPTIVE-ML.md](file:///home/fxz/lapis/docs/ARSITEKTUR-DUAL-MODE-DAN-ADAPTIVE-ML.md#L370-L393) §10 masih mendokumentasikan `F_BASE`/`F_POOL` sebagai raw linear (bukan `q_log2` pasca-P2) dan `C_TCP enc[F_VS] = 0` (padahal P2 mengubahnya ke `tcp_syn * 1000 / off_pkts`).

---

## 2. Keputusan Arsitektur Tegas (Verdict NGFW & Justifikasi Teknis)

### 2.1 Keputusan Desain

| Pertanyaan Desain | Keputusan Tegas |
| :--- | :--- |
| **1. Apakah fitur E13 perlu dirancang ulang?** | **YA — Wajib dirancang ulang total (`E13-v2`).** Retraining pada 13 fitur E13 lama tidak dapat menyelamatkan model karena 9/13 fitur cacat secara struktural (absolut, *two-regime `floor_pps` confounder*, *client-count shortcut*, *workload-dependent*, atau *ablated*). |
| **2. Apa peran ML di dataplane L3/L4 produksi?** | **Hybrid 2-Tier (Bukan Autonomous Enforcer):**<br>- **Otoritas Penuh `M_ATTACK` & `ph_block()`:** Tetap dipegang **`LAPIS-R` + Stateful Protocol Guards (S1–S4)**.<br>- **Tier 1 (Default Produksi):** **Shadow / Advisory Anomaly Scorer** (`0..1000` di `EV_WINDOW`, zero blocking authority).<br>- **Tier 2 (Opt-In Pasca-Gate):** **Bounded `SUSPECT`-Only Corroborator** — hanya berhak menaikkan `M_NORMAL -> M_SUSPECT` (memicu `l3_scale_pm[M_SUSPECT] = 500` dan kesiapan *challenge*, **tanpa `ph_block()`**), dan tidak pernah boleh mengeskalasi ke `M_ATTACK` tanpa bukti deterministik `LAPIS-R`. |
| **3. Bagaimana nasib `LAPIS+A` (`amod.h`)?** | **Dihentikan dari jalur produksi.** Desain multikelas berbasis volume absolut (`pkt_rate`, `byte_rate`, `syn`, `dns`, `uniq_ip`) gagal 93.55% FPR pada `proposal_busy_fpr` dan tidak mungkin *scale-invariant* lintas kapasitas link. Pertahankan hanya sebagai artefak pembanding di `PROFILE=demo` bila diperlukan untuk studi historis. |

### 2.2 Justifikasi Teknis NGFW yang Jujur

Keputusan membatasi ML di L3/L4 sebagai *Shadow / Bounded `SUSPECT` Corroborator* yang dikawinkan dengan `LAPIS-R` didasarkan pada empat realitas sistem proteksi DDoS/NGFW berkecepatan tinggi (`10–40 Gbps`):

1. **Fisika Deterministik Sudah Menjawab Masalah Utama di L3/L4:**
   Berbeda dengan deteksi *malware* atau anomali L7 (*SQLi*, *credential stuffing*, *bot behavior*) di mana aturan statis sulit membedakan niat pengguna, di L3/L4 serangan DDoS harus melanggar **invariansi protokol** atau **kapasitas link**:
   - *TCP SYN flood*: melanggar penyelesaian *3-way handshake* (`tcp_hs` / *RST-cookie*) dan kapasitas `l3_rate`.
   - *DNS amplification*: melanggar kecocokan transaksi RFC 5452 (`dns_q`).
   - *UDP reflection / flood*: melanggar asosiasi keluar RFC 4787 (`udp_assoc`), port refleksi, atau `l3_rate` unverified.
   `LAPIS-R` dan S1–S4 sudah mengukur langsung pelanggaran fisika protokol ini tanpa bergantung pada distribusi data latih historis.
2. **Keruntuhan *Closed-World Assumption* ([Sommer & Paxson, IEEE S&P 2010](https://ieeexplore.ieee.org/document/5504793)):**
   Trafik "normal" berbeda orde besaran antar-deployment: DNS resolver kampus (200 pps) vs ISP (50 kpps), web server 100 Mbps vs CDN QUIC 40 Gbps. Model klasifikasi biner yang memisahkan "normal vs attack" pada fitur non-relatif hampir pasti mengalami *covariate shift* katastrofik begitu pindah jaringan.
3. **Asimetri Biaya FP vs FN yang Ekstrem di Gateway Inline:**
   Di gateway inline 10–40 Gbps, satu False Positive yang masuk ke `M_ATTACK` + `ph_block()` akan memutus koneksi baru ribuan pelanggan sah (terutama di balik CGNAT `/32` atau server QUIC), langsung melanggar SLA ketersediaan. Sebaliknya, False Negative sementara pada serangan bervolume rendah (*low-rate*) tetap diredam oleh *per-source/per-prefix/pool GCRA rate-limiter* di S4 (`l1u`, `l2`, `l3`, `l4`) sambil menunggu `LAPIS-R` atau *heavy-hitter* terakumulasi.
4. **Nilai Tambah Nyata ML (`E13-v2`) di Tier 1 & Tier 2:**
   Ketika fitur didesain menjadi **deviasi relatif yang *scale-invariant***, `E13-v2` unggul dalam menangkap sinyal *multi-variate* lebih dini daripada aturan ambang tunggal `LAPIS-R` — misalnya kombinasi lonjakan ringan `V2_UBASE_EXC` + pergeseran distribusi ukuran `V2_SZ_TVD` + kenaikan `V2_PROTO_ANOM` (seperti *distributed low-rate SYN/ACK carpet-bombing* sebelum pool `L3` mencapai `900` permille). Mengizinkan ML memicu **`M_SUSPECT` saja** memberi peringatan dini dan mengaktifkan mitigasi lunak (`L3` 50%) tanpa risiko *collateral damage* dari `ph_block()`.

---

## 3. Spesifikasi Set Fitur Baru: **E13-v2** (`ML_E13_V2`)

### 3.1 Prinsip Desain

Seluruh vektor masukan `E13-v2` terdiri atas **10 fitur aktif (`f[0..9]`)** yang memenuhi empat syarat keras:
1. **100% Scale-Invariant:** Tidak ada fitur PPS mentah, byte mentah, atau jumlah IP unik mentah. Semua kuantitas dinormalisasi terhadap **baseline lokal adaptif yang stabil**, **kapasitas pool terkonfigurasi (`l3_rate`)**, atau **total paket kelas (`off_pkts`)**.
2. **100% Non-Ablated (`DEPLOY_ABLATIONS = ∅`):** Tidak ada fitur mati di vektor model; setiap fitur yang diekstrak bermakna secara kausal di produksi dan diuji paritasnya.
3. **100% Pre-Action Invariant:** Bebas `F_DROP` dan bebas counter pasca-S4 (`ok_` dipisahkan dari bukti S3 pra-S4).
4. **100% Monotone Searah (`+1`):** Setiap fitur dirancang sebagai **ukuran anomali / kelebihan (*non-negative excess*)** di mana nilai `0` = kondisi normal/tenang, dan nilai yang makin besar selalu berarti makin mencurigakan. Ini memungkinkan penggunaan model *monotonic* (`monotonic_cst = [+1]*10`) yang secara matematis jauh lebih tahan terhadap *shortcut learning* dan *label poisoning*.

### 3.2 Definisi Matematis Eksak (Integer / `q_log2` / Permille)

Konstanta & helper yang digunakan (semuanya integer `__u64`/`__s64`, nol *floating point*):
- `base_p = max(c->floor_pps[k], ms->ncold >= 10 ? ms->baseline_pps : 0)` (minimal `1`).
- `base_u = max(floor_unv[k], ms->ncold >= 10 ? ms->baseline_unver_pps : 0)` dengan `floor_unv[k] = max(1U, c->floor_pps[k] / 4)`.
- `quiet_guard`: bila `off_pkts < 16` atau `pps < c->floor_pps[k] / 4`, seluruh fitur berbasis rasio paket (`V2_UNVR_DELTA`, `V2_VFAIL`, `V2_SZ_TVD`, `V2_PROTO_ANOM`) di-clamp aman agar fluktuasi 1–2 paket latar tidak menghasilkan rasio 1000 permille.

| Idx | Konstanta | Nama & Makna | Rumus Integer Eksak (`u16` in `0..32767`) | Rentang & Sifat |
| :-: | :--- | :--- | :--- | :--- |
| **0** | `V2_BASE_EXC` | **Kelebihan Laju Total vs Baseline/Floor** | `ex = (pps > base_p) ? tclamp((pps - base_p) * 1000 / base_p, 0x7FFFFFFFU) : 0;`<br>`f[0] = q_log2(ex)` | `0..231`. Benign di bawah `floor` (lab) **maupun** steady-state di atas `floor` (10G) sama-sama `0`! `2× baseline` → `q_log2(1000)=63`. |
| **1** | `V2_UBASE_EXC` | **Kelebihan Laju Unverified vs Baseline Unverified** | `ex_u = (ppsu > base_u) ? tclamp((ppsu - base_u) * 1000 / base_u, 0x7FFFFFFFU) : 0;`<br>`f[1] = q_log2(ex_u)` | `0..231`. Menangkap *low-rate* SYN/ACK/UDP flood di atas trafik 10G TCP verified (saat `V2_BASE_EXC` hanya +5%, `V2_UBASE_EXC` melonjak +250%). |
| **2** | `V2_POOL_PRESS` | **Tekanan Pool L3 Unverified di Atas Headroom 25%** | `pool_pm = c->l3_rate[k] ? tclamp(ppsu * 1000 / c->l3_rate[k], 0x7FFFFFFFU) : 0;`<br>`press = (pool_pm > 250) ? (pool_pm - 250) : 0;`<br>`f[2] = q_log2(press)` | `0..231`. Trafik benign di kisaran `0%..25%` kapasitas `l3_rate` selalu menghasilkan `0`, menghapus *shortcut* lab `F_POOL > 3%`. |
| **3** | `V2_UNVR` | **Fraksi Paket Unverified** | `unvr = off_pkts ? tclamp(a->off_unver * 1000 / off_pkts, 1000) : 0;`<br>`f[3] = (off_pkts >= 16) ? unvr : 0` | `0..1000` permille. Dihitung pasca-S3 (stage-order Prod-B), sehingga QUIC terverifikasi (`udp_server`) & DNS match bernilai rendah (`0..100`). |
| **4** | `V2_UNVR_DELTA` | **Lonjakan Fraksi Unverified di Atas Baseline Site** | `f[4] = (ms->ncold >= 10 && unvr > ms->baseline_unvr_pm) ? (unvr - ms->baseline_unvr_pm) : 0` | `0..1000` permille. Menetralkan kelas yang memang secara alami ber-`F_UNVR` tinggi (mis. `ARP`, layanan UDP stateless berizin). |
| **5** | `V2_VFAIL` | **Rasio Kegagalan Bukti S3 Pra-S4** | `f[5] = (a->s3_try >= 8) ? (1000 - tclamp(a->s3_ok * 1000 / a->s3_try, 1000)) : 0` | `0..1000` permille. Memakai `s3_ok` yang dicatat di **S3** (`peek_proof`/`g_arp`/`hs_ack_matched`), **bukan** `ok_` di `pk_admit()` pasca-S4. *(Lihat catatan khusus `C_TCP` & `C_ICMP` di §3.3)*. |
| **6** | `V2_NEW_DELTA` | **Kelebihan Rasio Sumber Baru (*Churn*)** | `ns_pm = (a->uniq >= 16 && ts->sketch_factor <= 1 && !ts->prev_sampled && !ts->prev_hll_invalid) ? tclamp((__u64)a->new_src * 1000 / a->uniq, 1000) : 0;`<br>`f[6] = (ms->ncold >= 10 && ns_pm > ms->baseline_new_pm) ? (ns_pm - ms->baseline_new_pm) : 0` | `0..1000` permille. Menggantikan `F_NEWSRC`/`F_UNIQ` secara scale-invariant; otomatis *fail-calm* (`0`) saat sampling CPU atau populasi kecil (`uniq < 16`). |
| **7** | `V2_SZ_TVD` | **Pergeseran Distribusi Ukuran Paket (TVD)** | `tvd = sum_{b=0..7} abs((szh[b]*1000/off_pkts) - ms->base_szh_pm[b]) / 2;`<br>`f[7] = (ms->ncold >= 10 && off_pkts >= 16) ? tclamp(tvd, 1000) : 0` | `0..1000` permille. Menggantikan `F_AVG` & `F_SZMODE`. QUIC 1200 B steady-state bernilai `~0..40`, bukan `1200`! Hanya melonjak saat serangan mengubah profil ukuran paket situs tersebut. |
| **8** | `V2_PROTO_ANOM` | **Anomali Sub-Tipe Protokol Pra-Aksi Spesifik Kelas** | - `C_TCP`: `max(syn_exc_pm, non_syn_unv_pm)` dengan `syn_exc_pm = max(0, syn_pm - base_syn_pm)` dan `non_syn_unv_pm = (off_unver > unver_syn ? off_unver - unver_syn : 0) * 1000 / off_pkts`<br>- `C_UDP`: `frag_pkts * 1000 / off_pkts` *(+ porsi port refleksi)*<br>- `C_DNS`: `(s3_try > s3_ok ? s3_try - s3_ok : 0) * 1000 / off_pkts` *(incl. `qcomplete==0`)*<br>- `C_ICMP`: `unpaired_err_or_reply_unver * 1000 / off_pkts`<br>- `C_ARP`: `max(0, unv_arp_pm - base_arp_unv_pm)` | `0..1000` permille. Menutup titik buta `C_TCP` terhadap **TCP ACK/RST/FIN flood** sekaligus tidak men-penalize koneksi TCP pendek yang memang ber-SYN tinggi di baseline site. |
| **9** | `V2_STEP_ACCEL` | **Akselerasi Lonjakan Unverified Antar-Window** | `acc = (ppsu > ms->prev_ppsu) ? tclamp((ppsu - ms->prev_ppsu) * 1000 / base_u, 0x7FFFFFFFU) : 0;`<br>`f[9] = q_log2(acc)` | `0..231`. Membedakan lonjakan serangan mendadak (1–5 detik) dari pertumbuhan trafik organik bertahap (menit–jam). |
| **10..12** | *(Reserved 0)* | Slot Cadangan ABI (`enc[10..12] = 0`) | `0` | Nol konstan agar tetap pas di `ML_INPUTS = 13` tanpa membongkar ukuran `struct lapis_q14_mlp`. |
| **13** | `F_DROP` | *Post-action drop telemetry* | `raw[13] = drops * 1000 / off_pkts`, `enc[13] = 0` | **Selalu `0` di `enc`** (Pre-Action Invariance mutlak). |

### 3.3 Catatan Kritis Pre-Action Invariance pada `V2_VFAIL` (`C_TCP` & `C_ICMP`)

1. **`C_TCP` & `F_CHALLENGE`:** Saat `mode == M_ATTACK` dan `F_CHALLENGE` aktif, `tcp_challenge()` mengeluarkan paket *XDP_TX* pada SYN tak terverifikasi sehingga jumlah `hs_ack_matched` ikut dipengaruhi intervensi dataplane. Oleh karena itu:
   - Pada `M_NORMAL` dan `M_SUSPECT` (saat `tcp_challenge` tidak aktif atau hanya mengamati), `s3_try = non_ver_syn_plus_ack_probe` dan `s3_ok = hs_ack_matched` murni **100% pra-aksi**.
   - Pada `M_ATTACK` + `F_CHALLENGE`, komponen `V2_VFAIL` pada `C_TCP` tetap dibaca sebagai *observational indicator* untuk hysteresis keluar (karena hanya klien asli yang membalas RST-cookie lalu mengirim SYN+ACK-handshake lengkap), **atau** dikunci oleh aturan hysteresis `LAPIS-R` pada `mode_step` sehingga tidak ada risiko *feedback loop* penguncian permanen.
2. **`C_ICMP`:** Pada implementasi saat ini ([pktpath.h#L1191](file:///home/fxz/lapis/bpf/pktpath.h#L1191)), `g_icmp()` hanya menginkremen `try_[C_ICMP]` pada Echo Reply (`type=0`). Untuk Echo Request flood (`type=8`), `V2_VFAIL` tetap `0` (`s3_try < 8`) sehingga deteksi Echo Request flood ditopang langsung oleh `V2_UBASE_EXC`, `V2_POOL_PRESS`, `V2_STEP_ACCEL`, dan `V2_SZ_TVD` — tanpa memalsukan sinyal `V2_VFAIL`.

### 3.4 Simulasi Perbandingan E13 Lama vs E13-v2 pada Skenario Produksi

| Skenario Produksi (Steady-State setelah `ncold >= 10`) | E13 Lama (`models.json`) | Nilai Vektor `E13-v2` (`f[0..9]`) | Prediksi `E13-v2` |
| :--- | :--- | :--- | :--- |
| **Benign 10 Gbps TCP** (`1 Mpps`, 98% ver, `l3=50k`, `1.05× base`) | `RF=666` (**100% FPR**) | `[9, 0, 0, 20, 0, 15, 0, 18, 12, 0]` | **`NORMAL` (~0–50)** |
| **Benign Flash Crowd TCP** (`3× base`, `150 kpps`, 95% ver, 5k klien baru) | `DT=1000, RF=1000` (**FPR**) | `[71, 20, 0, 50, 30, 35, 180, 45, 25, 10]` | **`SUSPECT` lunak / `NORMAL`** (0 `ph_block`, 0 `M_ATTACK`) |
| **Benign 10k–200k QUIC/UDP** (`1200 B`, 90% ver `udp_server`, 5k klien) | `DT=1000, RF=1000, MLP=1000` (**100% FPR**) | `[0, 0, 0, 100, 0, 40, 0, 22, 0, 0]` | **`NORMAL` (~0–60)** |
| **Benign Busy DNS Resolver** (`200–50k pps`, 99% RFC 5452 match, DNSSEC) | `DT=1000, RF=666` (**100% FPR**) | `[0, 0, 0, 10, 0, 10, 0, 15, 10, 0]` | **`NORMAL` (~0–30)** |
| **Low-Rate Distributed SYN Botnet** (`+50 kpps` di atas `1 Mpps` 10G TCP, `base_u = 20k`) | `MLP=0` (**BUTA**) | `[6, 67, 79, 67, 47, 720, 420, 380, 67, 65]` | **`SUSPECT` / Koroborasi `ATTACK` (~750+)** |

### 3.5 Kepatuhan eBPF Verifier & Peta Dampak ABI

1. **Kepatuhan Verifier & Penghematan Stack:**
   - Seluruh operasi `V2_*` hanya menggunakan aritmetika `__u64`/`__s64`, pembagian integer hanya di jalur periodik `bpf_timer` (`feat_calc`, bukan paket *hot-path*), nol *floating point*, dan batas loop `szh[8]` hanya `8` iterasi (dapat di-*unroll* atau konstanta tetap).
   - **Pengurangan Stack Signifikan:** Dengan mengganti `f_szmode()` dan `f_burst()` (khususnya `f_burst()` yang menggunakan `isqrt64()` + array lokal dan memakan **88 B stack** pada rantai 6-frame `tick_decide_cb -> ... -> feat_calc -> f_burst`, total **408 B** di [PROD-READINESS-AUDIT.md#L107](file:///home/fxz/lapis/docs/PROD-READINESS-AUDIT.md#L107)) dengan `V2_SZ_TVD` (loop 8 bin integer ringan), puncak stack `tick_decide_cb` diproyeksikan turun dari **408 B ke ~296–320 B** (margin > 190 B terhadap batas 512 B di Linux 6.1 LTS & 6.8+).
2. **Dampak ABI (Dua Tahap Tanpa Merusak ABI 10 Sekarang):**
   - **Tahap Staging Zero-ABI-Change (ABI 10):** `V2_BASE_EXC`, `V2_POOL_PRESS`, `V2_UNVR`, `V2_NEW_DELTA` (dengan baseline dihitung di daemon user-space `lapis_run`), serta `V2_SZ_TVD` dapat dihitung dan dievaluasi **langsung di user-space** dari `EV_WINDOW` (`raw[]`, `off_pkts`, `off_unver`, `try_`, `ok_`) dan telemetry tanpa mengubah 1 byte pun di ABI 10.
   - **Tahap In-Kernel Deployment (ABI 12 / kandidat berikutnya setelah persetujuan):**
     - `struct feat` (`__u16 f[16]`) dan `struct lapis_ml_bank` (`ML_INPUTS = 13`) **tidak perlu diubah ukurannya**; penanda versi memakai flag `ML_E13_V2 = 4U` pada `dt.reserved` (atau bidang versi ABI baru).
     - `struct pc_bank` & `struct cagg` memerlukan 3 counter ringan tambahan: `s3_ok[C_N]` (inkremen pra-S4 di `peek_proof`/`g_arp`), `unver_syn` (SYN tanpa bukti `ver`), dan `frag_pkts` per kelas.
     - `struct mode_s` memerlukan state baseline tambahan: `baseline_unver_pps`, `prev_ppsu`, `baseline_unvr_pm`, `baseline_new_pm`, `baseline_syn_pm`, dan `base_szh_pm[8]` (`__u16[8]` = 16 B).

---

## 4. Strategi Training & Retraining Tahan *Label Poisoning* (Tanpa Labeling Manual)

Di lingkungan produksi, rekaman trafik tidak pernah dijamin 100% bersih (serangan *low-and-slow*, *probe*, atau *ramp-up* tersembunyi pasti ikut terekam), dan operator tidak mungkin melakukan *labeling* manual ribuan window per hari. Strategi berikut memutus rantai *label poisoning* secara **4 lapis**:

### Lapis 1 — Online Anti-Boiling-Frog Robust Baseline Tracker (Di Kernel + User-Space Anchor)

Masalah pada `mode_step()` ([timer.h#L570-L571](file:///home/fxz/lapis/bpf/timer.h#L570-L571)): EWMA simetris `alpha = 1/8` mudah diracuni oleh serangan *boiling-frog* (kenaikan lambat 5–10% per window di bawah ambang `SUSPECT` menggerek `baseline_pps` naik terus).

Perbaikan rancangan:
1. **Winsorized Asymmetric EWMA (In-Kernel):**
   - **Hard Cleanliness Gate:** Baseline hanya boleh memperbarui naik bila **semua** terpenuhi: `prev == NORMAL && ms->mode == NORMAL && !raw && LAPIS-R == NORMAL && V2_VFAIL < 100 && pool_pm < 400 && a->l4hit == 0 && (ts->sketch_factor <= 1 || sampled_calm(ts, a))`.
   - **Slew-Rate Clamping + Asimetri:**
     - Kenaikan per update di-clamp maksimal `+2%` dari baseline saat ini (`step = min(pps - base, max(1, base / 50))`) dengan `alpha_up = 1/64` (konstanta waktu ~64 detik untuk naik, kebal lonjakan singkat maupun ramp agresif).
     - Penurunan menggunakan `alpha_down = 1/32` tanpa clamp sempit agar cepat pulih setelah *flash crowd* mereda.
   - Update `baseline_unvr_pm`, `baseline_new_pm`, `baseline_syn_pm`, dan `base_szh_pm[8]` menggunakan *alpha* yang sama (`1/64`) dan hanya pada window yang lulus *Hard Cleanliness Gate*.
2. **7-Day Rolling Diurnal Anchor (Di Daemon `lapis_run`):**
   - Masalah *cold-start* saat daemon restart di tengah serangan: `lapis_run` menyimpan ringkasan persentil `P25/P50` per jam dari 7 hari terakhir (hanya dari window `valid && LAPIS-R == NORMAL`) secara atomik di disk. Saat start, `baseline_pps` di-seed dari anchor diurnal ini (jika tersedia) alih-alih dari window pertama yang mungkin sedang diserang.

### Lapis 2 — Automated Unlabeled Sanitization Pipeline (Zero Manual Labels)

Sebelum data produksi menyentuh proses retraining:
1. **Tahap 2a — Deterministic Quarantine & Temporal Guard Band:**
   - Setiap window `EV_WINDOW` yang memiliki `valid == 0`, `sketch_factor > 1`, `LAPIS-R != NORMAL`, `drops > 0`, `l4hit > 0`, `V2_VFAIL > 150`, atau `pool_pm >= 500` otomatis masuk **Quarantine Pool** (tidak pernah dilabeli sebagai benign `y=0`, juga tidak langsung dipercaya sebagai `y=1` untuk training).
   - Terapkan **Temporal Guard Band `±30` window (±30 detik)** di sekitar setiap window terkarantina agar fase *ramp-up* awal dan *tail* pasca-serangan ikut terbuang dari himpunan benign.
2. **Tahap 2b — Unsupervised Contamination Trimming ($\epsilon = 5\%$):**
   - Asumsikan bahwa setelah karantina deterministik pun, hingga **5% window** masih bisa mengandung serangan siluman (*stealthy low-rate* / *boiling-frog*).
   - Jalankan dua detektor *unsupervised* independen pada fitur `E13-v2`:
     1. **Robust Mahalanobis Distance** (Minimum Covariance Determinant / MinCovDet) di ruang 10-fitur `E13-v2`.
     2. **Isolation Forest** (`contamination=0.05`) + **Univariate Upper-Tail Trim** (buang top 1% ekor atas pada `V2_UBASE_EXC`, `V2_VFAIL`, dan `V2_UNVR_DELTA`).
   - Window yang disepakati bersih oleh keduanya membentuk **Core Benign Set** ($\approx 92\text{–}95\%$ data bersih), dengan bobot sampel $w_i \in (0, 1]$ berbanding terbalik dengan jarak Mahalanobis-nya. Seluruh *outlier* masuk ke Quarantine Pool.

### Lapis 3 — Model Family & Objective yang Kebal Poisoning

Terdapat dua jalur model yang berjalan mulus di dalam struktur `E13-v2` tanpa mengubah ukuran `struct lapis_ml_bank`:

#### Track A (Rekomendasi Utama Produksi Tier 1/2): Monotone Conformal Anomaly Scorer (Q14 Linear/1-Layer ReLU MLP)
- Karena seluruh 10 fitur `E13-v2` bersifat **searah (`+1`, makin tinggi = makin anomali)** dan bernilai `0` pada kondisi normal, skor anomali per kelas cukup berupa model aditif/monotonik berbobot non-negatif ($w_{h,f} \ge 0$, `output >= 0`) yang dipetakan ke skala `0..1000` oleh `lapis_ml_q14()`.
- **Keunggulan Anti-Poisoning:**
  1. **Zero Label Requirement:** Tidak membutuhkan satu pun sampel serangan berlabel dari produksi!
  2. **Split Conformal Calibration ([Vovk et al.](https://jmlr.org/papers/v9/shafer08a.html)):** Gunakan 20% akhir (*temporal holdout*) dari Core Benign Set untuk menetapkan `intercept` sehingga kuantil empiris $(1 - \alpha)$ dengan $\alpha = 10^{-4}$ jatuh tepat di bawah batas `M_SUSPECT` (`pred = 450`, atau untuk MLP murni `score < -3200`).
  3. Karena model terbatas menjadi **monotonik non-negatif**, keberadaan sisa serangan tersembunyi di Core Benign Set hanya dapat menggeser kuantil sedikit lebih konservatif (tidak akan pernah membalik arah keputusan menjadi batas palsu seperti `F_TOP8 <= 998 -> ATTACK`).

#### Track B (Untuk Perbandingan `DT`/`RF`/`MLP` Supervised Tanpa Labeling Manual): Counterfactual Synthesis + Structural Constraints
Jika operator/peneliti tetap ingin melatih 3 keluarga model (`DT`, `RF`, `MLP`) per kelas:
1. **Physics-Preserving Counterfactual Attack Overlay (Synthetic `y=1`) + Hard Negatives (`y=0`):**
   - Ambil *Core Benign Set* nyata sebagai latar belakang (`y=0`), lalu injeksikan vektor serangan berbasis fisika protokol secara matematis di ruang counter (`off_pkts' = off_pkts + Δ`, `off_unver' = off_unver + Δ`, `s3_try'`, `szh'`, `uniq'`, `new_src'`, `unver_syn'`, `frag_pkts'`) sebelum menghitung ulang `E13-v2`:
     - *Low-rate distributed*: `+0.5×..+3× floor_unv` dengan banyak sumber baru (`V2_NEW_DELTA` naik) dan `V2_VFAIL` tinggi.
     - *Volumetric SYN / ACK-RST / UDP / DNS amp / ICMP*: `+2×..+50× base_u` atau saturasi `L3` (`V2_POOL_PRESS > 0`).
   - Tambahkan **Hard Negative Benign Flash Crowd (`y=0`)**: kalikan `off_pkts` dan `off_ver` sebesar `2×..5×` **dengan tetap mempertahankan tingkat verifikasi S3 `s3_ok / s3_try >= 0.90`** dan `V2_UNVR` stabil. Ini memaksa model belajar membedakan lonjakan trafik sah terverifikasi dari serangan unverified!
2. **Kendala Struktural Anti-Poisoning saat Fitting:**
   - **Monotonicity Constraints wajib:** `monotonic_cst = [+1] * 10` pada `DecisionTreeClassifier` / `RandomForestClassifier` / `HistGradientBoostingClassifier` (tersedia di `scikit-learn >= 1.4`); dan *non-negative weight projection* (`W1 >= 0`, `W2 >= 0`) atau *L2 strong regularization* pada Q14 MLP.
   - **Minimum Leaf Support Besar:** Naikkan `min_samples_leaf` dari `4..5` menjadi `max(50, int(0.005 * N_benign))` dengan `max_depth <= 4` agar kontaminasi mikro atau *outlier* 5–20 window tidak bisa membentuk daun pohon sendiri.
   - **Penyelarasan Kalibrasi 4-Ambang Q14:** Ubah kalibrasi `b2_q14` di `train_and_export.py` agar mengoptimalkan **keempat batas aktual** `decide_class_mode()` (`350 / 450 / 500 / 650`), bukan hanya batas tunggal `score > 0` (`500`).
   - **Temporal Block Split:** Hari 1–5 untuk training, Hari 6 untuk kalibrasi conformal/ambang, Hari 7 (*strictly future*) untuk evaluasi holdout — dilarang mengacak window lintas waktu (*no random row split*).

### Lapis 4 — Governance & Promotion Gate

Pipeline retraining otomatis (mis. cron mingguan di control plane luar jalur paket) **tidak pernah** langsung mengaktifkan model baru ke dataplane:
1. Hanya mengekspor kandidat `models_e13v2_candidate.json` + laporan audit SHA-256.
2. Kandidat wajib lolos **seluruh Matriks Gate §5** terhadap *benchmark suite* + *regression replay* produksi lokal.
3. Operator meninjau selisih skor shadow dan melakukan promosi secara eksplisit melalui alur transaksi aman (`IMPORT-ML` dari direktori model terverifikasi -> `COMMIT <timeout>` -> `CONFIRM`).

---

## 5. Rencana Validasi, Upgrade Parity Test, & Gate FPR Produksi

### 5.1 Upgrade `ml_lapis/verify_parity_and_kernel.py`

Skrip verifikasi saat ini hanya memeriksa kesetaraan biner `{0, 1}` pada `models/models.h`. Untuk `E13-v2`, [verify_parity_and_kernel.py](file:///home/fxz/lapis/ml_lapis/verify_parity_and_kernel.py) harus diperluas mencakup **7 pemeriksaan wajib**:

1. **4-Way Bit-Exact Parity (Python $\equiv$ `models.h` $\equiv$ `lapis_ml.h` + `models.json` $\equiv$ BPF `kern_test`):**
   - Tidak cukup hanya mengecek `models/models.h` (`lapis_predict`); harus menguji `lapis_ml_predict()` ([lapis_ml.h#L110](file:///home/fxz/lapis/include/lapis_ml.h#L110)) yang memuat `models/models.json` (jalur aktual produksi/daemon).
2. **Full Margin Parity (`0..1000`) & 4-Threshold Agreement:**
   - Memverifikasi skor `0..1000` untuk `RF` dan `MLP` memiliki **0 mismatch** terhadap Python pada seluruh vektor uji, khususnya di sekitar ambang `350`, `450`, `500`, dan `650` (`raw` dan `stay` di `decide_class_mode()`).
3. **Bit-Exact `feat_calc()` Integer Parity (Uji Batas Ekstrem):**
   - Uji `feat_calc()` C-vs-Python pada nilai batas: `0` paket, `1..15` paket (*quiet guard*), `dt_ns = 0.5s` dan `2.0s`, serta skala **40 Gbps (`59.5 Mpps`, `off_bytes = 89 GB/s`)** untuk memastikan nol overflow `__u64`/`__s64` maupun wraparound `__u16`.
4. **Metamorphic Scale-Invariance Test:**
   - Untuk setiap skenario benign referensi (`TCP`, `QUIC/UDP`, `DNS`, `ICMP`, `ARP`), kalikan seluruh counter laju & baseline (`off_pkts`, `off_ver`, `off_unver`, `s3_try`, `s3_ok`, `uniq`, `new_src`, `l3_rate`, `floor_pps`, `baseline_pps`) dengan faktor $S \in \{1, 10, 100, 1000, 10000\}$.
   - **Syarat lulus:** Deviasi fitur `E13-v2` $\le 1$ LSB `q_log2` dan perubahan keputusan mode (`NORMAL`/`SUSPECT`/`ATTACK`) **= 0**.
5. **Monotonicity Property Test:**
   - Uji terprogram bahwa menaikkan komponen anomali manapun (`V2_UBASE_EXC`, `V2_VFAIL`, `V2_POOL_PRESS`, `V2_SZ_TVD`) **tidak pernah menurunkan** skor keluaran `0..1000`.
6. **Pre-Action Invariance Test:**
   - Mutasi `drops` (`0 -> off_pkts`) dan `l4hit` (`0 -> off_pkts`) tidak boleh mengubah satu bit pun dari `enc[0..15]` maupun keluaran `lapis_ml_predict()`.
7. **eBPF Verifier & Stack Budget Gate (Linux 6.1 LTS & 6.8+):**
   - `make clean && make all && make PROFILE=production all`
   - `sudo -n build-production/loader --load-only build-production/lapis.bpf.o`
   - `sudo -n build/kern_test build/lapis.test.bpf.o`
   - Inspeksi `llvm-objdump` / verifier stack: puncak stack `tick_decide_cb` wajib **< 350 B** (target $\le 320$ B).

### 5.2 Matriks Gate FPR, Recall, & Ketahanan Poisoning

Setiap skenario benign produksi dievaluasi minimal **$N = 3.600$ window** (setara 1 jam pada `window_ns = 1s`), menggunakan **Wilson Score 95% Upper Confidence Bound (UCB)** agar tidak mengulang cacat uji lab `n=39` (`UCB 8.97%`) yang tercatat di [PROD-READINESS-AUDIT.md#L82](file:///home/fxz/lapis/docs/PROD-READINESS-AUDIT.md#L82).

| Skenario Uji Wajib | Profil Trafik & Parameter Skala | Gate `FPR_attack` (Mode `M_ATTACK` / `ph_block`) | Gate `FPR_suspect` (Mode `M_SUSPECT`) | Gate Tambahan / Recall / TTD |
| :--- | :--- | :---: | :---: | :--- |
| **1. Benign 10 Gbps TCP** | `1 Mpps`, 97–99% verified (`tcp_flow`), variasi diurnal `±30%`, pola API koneksi pendek (`20%` SYN), 5k–50k IP klien | **`0.00%`**<br>*(Wilson 95% UCB `< 0.10%`)* | **`<= 0.50%`** | `0` `ph_block()` pada klien sah |
| **2. Benign QUIC / HTTP3 UDP** | `10k–500k pps`, ukuran `1200–1350 B`, `85–95%` verified `udp_server`, `500–20k` klien lintas `/24` | **`0.00%`**<br>*(Wilson 95% UCB `< 0.10%`)* | **`<= 0.50%`** | `0` false-trigger dari `V2_SZ_TVD` maupun `V2_POOL_PRESS` |
| **3. Benign Busy DNS Resolver** | `200–50k pps`, `98–99.5%` RFC 5452 match, campuran DNSSEC/EDNS0 (`120–1400 B`), `0.5–1.5%` *incomplete/late reply* | **`0.00%`**<br>*(Wilson 95% UCB `< 0.10%`)* | **`<= 0.50%`** | `0` trigger di bawah `1.5%` unverified DNS |
| **4. Benign Flash Crowd (TCP & UDP)** | Lonjakan organik cepat `2×–4×` dalam 10–30s, `5k–20k` klien baru, `s3_ok/s3_try >= 90%` | **`<= 0.50%`** *(0 `ph_block`)* | Diperbolehkan sementara (`<= 15` window pulih otomatis saat baseline/verif stabil) | Benign SR **>= 99.5%**, 0 pemutusan `tcp_flow` |
| **5. Low-Rate & Volumetric Attacks** | - *Low-rate*: `+50 kpps` distributed SYN/ACK/UDP botnet di atas `1 Mpps` 10G TCP.<br>- *Volumetric*: SYN, ACK/RST, UDP, DNS amp, ICMP, ARP flood (termasuk *pulsed* 1s ON/2s OFF). | N/A (Positif) | **`Recall_suspect >= 90%`** *(Low-rate)*<br>**`>= 98%`** *(Volumetric)* | `Recall_attack (corroborated LAPIS-R) >= 95%` (Volumetric); TTD `<= 3` window |
| **6. Label Poisoning & Boiling-Frog** | Injeksi kontaminasi `5%` & `10%` serangan tak berlabel ke data latih + *boiling-frog ramp* `+2%/window` di baseline | **`FPR < 0.10%`** pada Gate 1–3 | **`FPR_suspect < 1.0%`** | Penurunan Recall `< 5%` dibanding model terlatih pada data bersih |

---

## 6. Roadmap Implementasi Bertahap (Menunggu Persetujuan)

> **Catatan:** Sesuai batasan tugas, belum ada perubahan pada ABI 10, header C, kode eBPF, maupun skrip model hingga rancangan ini disetujui.

1. **Fase A — Shadow Offline Prototype (Tanpa Perubahan ABI 10):**
   - Implementasikan kalkulasi `E13-v2` + Lapis 2 *Sanitization Pipeline* + *Conformal Anomaly Scorer* sebagai evaluator/skrip Python offline di `ml_lapis/` menggunakan log `EV_WINDOW` dan replay PCAP 10G/QUIC/DNS.
   - Verifikasi seluruh gate **Matriks §5.2** secara offline sebelum menyentuh kode C/BPF.
2. **Fase B — Ekstensi Kernel `ML_E13_V2` (Pada ABI Kandidat Berikutnya, e.g. ABI 12):**
   - Tambah `s3_ok`, `unver_syn`, `frag_pkts` di `pc_bank`/`cagg`, state baseline Winsorized di `mode_s`, serta `feat_calc_v2()` (dan hapus `f_burst()`/`f_szmode()` dari jalur inferensi).
   - Aktifkan `ML_E13_V2 = 4U` dan perluas `verify_parity_and_kernel.py` + `tests/kern_test.c` + `tests/security_host.c`.
3. **Fase C — Kualifikasi Shadow Produksi 72 Jam (`Tier 1`):**
   - Jalankan `PROFILE=production` dengan `LAPIS-R` sebagai enforcer dan `E13-v2` sebagai *shadow scorer* di `EV_WINDOW` selama 72 jam pada trafik produksi nyata.
4. **Fase D — Aktivasi Opt-In `Tier 2` (Bounded `SUSPECT` Corroborator):**
   - Setelah 72 jam Shadow lolos `FPR_attack = 0%` dan `FPR_suspect < 0.5%`, aktifkan opsi kebijakan opt-in di mana `E13-v2` hanya berhak merekomendasikan `M_SUSPECT`.

---

## Poin Keputusan yang Membutuhkan Persetujuan Sebelum Implementasi

1. **Persetujuan Peran Arsitektural:** Apakah tim menyetujui penguncian peran ML di produksi pada **Hybrid 2-Tier** (Default = *Tier 1 Shadow Scorer*; Opt-In = *Tier 2 Bounded `SUSPECT`-Only Corroborator*; `M_ATTACK` & `ph_block` tetap dikontrol penuh oleh `LAPIS-R`)?
2. **Persetujuan Pembaruan ABI untuk In-Kernel `E13-v2`:** Karena `struct pc_bank`, `struct cagg`, dan `struct mode_s` perlu tambahan counter S3 (`s3_ok`) dan baseline terpisah (`baseline_unver_pps`, `base_szh_pm[8]`), implementasi in-kernel penuh memerlukan **ABI baru (atau Fase A shadow user-space terlebih dahulu di ABI 10)**. Apakah kita mulai dari **Fase A (prototipe offline + evaluasi gate pada data 10G/QUIC/DNS tanpa menyentuh ABI 10)** sebelum membuat patch ABI kernel?
3. **Pilihan Track Model Default:** Apakah Track A (*Monotone Conformal Anomaly Scorer* — tanpa butuh label serangan produksi) disetujui sebagai default produksi, sementara Track B (*Counterfactual + Monotone DT/RF/MLP*) difokuskan untuk benchmark komparatif?

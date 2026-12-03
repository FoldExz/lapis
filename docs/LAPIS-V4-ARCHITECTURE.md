# Spesifikasi Arsitektur LAPIS v4: Dual-Path Self-Calibrating Detection (`LAPIS-R+` & `v4A-HST`)

**Status Dokumen:** Tahap 1–5 Selesai (6 Mesin In-Kernel: `LAPIS-R+`, `v4-DT`, `v4-RF`, `v4-MLP`, `v4A-HST`, `v4A-LODA`; Paritas 384.192 Step 0 Mismatch + Verifier Demo/Prod PASS; Lapis 1 Suites 1A–1E; Lapis 2 Live 3-VM RFC 9411 `3×` Paired-Shadow `108/108` Valid + `3×` Active Enforcement `108/108` Valid; Independent Forensic Audit PASS). **Keputusan Operasional:** Pertahankan **`LAPIS-R+`** sebagai default aktif (`--v4-engine r-plus`) dan **`v4A-HST` / `v4A-LODA`** sebagai *shadow / opt-in*. Laporan lengkap tersedia di [LAPIS-V4-BENCHMARK-6ENGINES.md](LAPIS-V4-BENCHMARK-6ENGINES.md) dan [LAPIS-V4-EXTERNAL-BENCHMARK-10M.md](LAPIS-V4-EXTERNAL-BENCHMARK-10M.md).
**Tujuan:** Merancang ulang jalur penentuan mode L2–L4 pada LAPIS dari awal agar memenuhi tiga syarat secara jujur dan terukur:
1. **In-Kernel Fully:** seluruh ekstraksi fitur, normalisasi online, inferensi, pembaruan model, dan pengendali mode berjalan 100% di dalam kernel Linux eBPF (integer *fixed-point* Q14/Q10, nol *floating-point*, *bounded loops*, stack `< 512 B`).
2. **Better than Rule-Based (Fair Apples-to-Apples):** komponen ML (`v4A-HST`) diuji melawan **Rule-Based yang sudah disempurnakan pada input fitur, normalizer, dan CUSUM yang sama persis (`LAPIS-R+`)**, bukan hanya melawan `LAPIS-R` lama.
3. **Scalable Antar Klien (Zero-Dataset Deployment):** klien **tidak perlu** merekam PCAP serangan, melabeli data, atau melatih ulang model di jaringannya. Model beradaptasi otomatis terhadap profil normal jaringan klien (10 Mbps hingga 10 Gbps) di dalam kernel.

---

## 1. Evaluasi Kritis Evolusi ML LAPIS & Alasan Paradigma v4

| Versi | Desain | Akar Keterbatasan terhadap 3 Harapan |
| :--- | :--- | :--- |
| **v1 (`LAPIS+A`)** | 9 fitur multiclass (DT/RF/MLP) | Bergantung skala PPS absolut dan pola generator lab. |
| **v2 (`E13` Format 5)** | 13 slot dengan 6 fitur di-mask menjadi `0` → efektif 7 fitur ([E13-FEATURE-CONTRACT.md](E13-FEATURE-CONTRACT.md)) | Masih *supervised binary classifier* berbasis dataset serangan; di [timer.h](../bpf/timer.h#L645) berjalan *shadow* dan keputusan jatuh ke `LAPIS-R`. |
| **v3 (14 fitur)** | 14 fitur *excess* atas baseline beku `B*` + `Mono-GBDT` ([LAPIS-V3-INTEGRATION-DESIGN.md](LAPIS-V3-INTEGRATION-DESIGN.md)) | Masih *supervised* per-scope/per-role dengan baseline beku offline dari PCAP berlabel ([LAPIS-V3-EVALUATION.md](LAPIS-V3-EVALUATION.md#L5-L9)). Tidak realistis membebani klien membuat dataset sendiri. |
| **v4B (Uji Gate 0)** | *Online Normalizer* + *Universal Zero-Shot Supervised* (`Mono-GBDT`/`DT`) | Lulus holdout sintetis (`0.00%` FPR), **gagal di PCAP testbed nyata** (`C_TCP SUS` palsu di semua benign nyata dan melewatkan `arp`), mengonfirmasi *closed-world gap* (Sommer & Paxson, IEEE S&P 2010). **Status: NO-GO.** |
| **v4 (`LAPIS-R+` + `v4A-HST`)** | **Kontrak 10 fitur bersama + *Online Robust Normalizer* + *4-D Shape Streaming HS-Trees* + *Page's CUSUM* + *Universal Hard Override*** | **Zero dataset klien**, 100% integer in-kernel, bersih di 4 PCAP benign nyata, dan `v4A-HST` unggul terukur atas `LAPIS-R+` pada *low-and-slow* & *early warning verified flood*. **Status: GO (`LAPIS-R+` aktif, `v4A-HST` shadow-first).** |

---

## 2. Arsitektur Pemrosesan 2 Jalur

LAPIS v4 mempertahankan pemisahan mutlak antara **Jalur 1 (Per-Packet Fast-Path)** dan **Jalur 2 (Per-Epoch Mode Decision)** dengan hanya dua titik kontrak sempit:

```mermaid
flowchart TB
    subgraph J1["Jalur 1: Dataplane Utama — Per-Packet Fast-Path (bpf/pktpath.h + egress)"]
        direction LR
        P1["Parse -> Scope -> Classify"] --> P2["Pre-Action Observer\n(Counter M/O/V/U/X, size8, sub16, top8\nke Bank Per-CPU Aktif)"]
        P2 --> P3["S1 Sanity -> S2 Blocked/Verified\n-> S3 Proof/Challenge"]
        P3 --> P4["S4 GCRA Budgets & S5 Commit\n(Baca mode_map & glob_bud)"]
        P4 --> P5["PASS / DROP / TX"]
    end

    subgraph J2["Jalur 2: Penentuan Mode — Per-Epoch 1s (bpf/timer.h)"]
        direction LR
        T1["PH_ROTATE + PH_SUM + PH_HH\n(Swap Bank Ganda & Agregasi Lintas-CPU)"] --> T2["Quality & Abstain Gate\n(Cek valid, gen_id, P>=Pmin, X_missing=0)"]
        T2 --> T3["Shared Feature + Online Normalizer\n(10 Fitur Q14 + EWMA/MAD/Hist8)"]
        T3 --> T4A["Detector: LAPIS-R+\n(Protocol Risk + Verified Overload)"]
        T3 --> T4B["Detector: v4A-HST (Shadow-First)\n(+ 4-D Shape Streaming HS-Trees)"]
        T4A --> T5["Universal Controller\n(Semantic Cap -> Page's CUSUM ->\nAsymmetric Hysteresis -> Hard Saturation Override)"]
        T4B -.-> T5
        T5 --> T6["PH_REBAL & PH_BLOCK\n(Update mode_map, glob_bud, blocked)"]
        T5 --> T7["Poison-Safe Gated Update\n(Update Normalizer & HS-Tree HANYA saat\nNORMAL, clean, CUSUM=0, z_rate<2048)"]
    end

    P2 == "Pre-Action Snapshot Bank\n(Double-Buffered Per-CPU Maps)" ==> T1
    T6 == "Kontrak Keputusan Sempit\n(mode_map + glob_bud + blocked)" ==> P4
```

**Invarian Pemisahan 2 Jalur:**
- **Jalur 1 tidak pernah menjalankan inferensi ML, normalisasi, atau lock global.** Beban per-paket terbatas pada pembaruan counter pre-action per-CPU sebelum tahap `S2–S5`.
- **Pre-Action Invariance:** `F_DROP`, `l4hit`, `ok_` pasca-admission, hasil challenge, dan sisa token GCRA **dilarang masuk** ke vektor 10 fitur maupun baseline online.
- **Kontrak ABI 10:** Map inti, pin `/sys/fs/bpf/lapis/abi10*`, `LAPIS_SCHEMA_HASH`, dan protokol `lapisctl` tetap utuh; state v4 menempati map terpisah / profil ABI baru saat masuk tahap implementasi.

---

## 3. Kontrak Input Bersama (10 Fitur Q14 Pre-Action)

Baik **`LAPIS-R+`** maupun **`v4A-HST`** wajib membaca **vektor 10 fitur yang identik** (`0..16384`, Q14 integer) setiap epoch `D` (nominal 1 detik). Tidak ada slot mati/masking.

| Slot | Nama | Grup | Definisi Integer Q14 (`Q(a,b) = min(16384, floor(16384*a/b))`) | Sifat Lintas Klien |
| :---: | :--- | :--- | :--- | :--- |
| `0` | `X_MALFORM` | Grup 1: Invarian Protokol | `Q(M, P)` — porsi frame cacat struktur L2–L4 | Universal (monotonik naik) |
| `1` | `X_UNVR` | Grup 1: Invarian Protokol | `Q(U, P)` — paket butuh bukti konteks tetapi gagal cocok (`X` bukti hilang dipisah) | Universal (monotonik naik) |
| `2` | `X_HS_FAIL` | Grup 1: Invarian Protokol | `Q(F, T)` — rasio gagal kohort transaksi matang (`T >= T_min`, `0` jika `blind_egress`) | Universal (monotonik naik) |
| `3` | `X_POOL_UNV` | Grup 1: Tekanan Kapasitas | `Q(r_unv, r_unv + l3_rate)` dengan `r_unv = floor(N*10^9/D)` | Relatif ke kapasitas klien |
| `4` | `X_PORT_ANOM` | Grup 1: Invarian Protokol | `Q(off_port_anom, P)` — port di luar layanan terdaftar (RFC 5452 / refleksi L4) | Universal per manifest |
| `5` | `Z_RATE` | Grup 2: Profil Lokal | Deviasi satu-arah `log2_q10(r_pps + 1)` terhadap `mu[0], mad[0]` lokal | Skala 100 pps & 10 Mpps → `0` saat normal |
| `6` | `Z_OPEN` | Grup 2: Profil Lokal | Deviasi satu-arah `Q(O, P)` terhadap `mu[1], mad[1]` lokal | Dikalibrasi online per klien |
| `7` | `Z_CONC` | Grup 2: Profil Lokal | Deviasi satu-arah `Q(top8_unv, P)` terhadap `mu[2], mad[2]` lokal (CGNAT-safe) | Dikalibrasi online per klien |
| `8` | `Z_SZ_TVD` | Grup 2: Profil Lokal | `min(16384, max(0, TVD(sz_q14, H_size) - 1024) * 2)` | Memisahkan Flash Crowd (`≈0`) vs Flood |
| `9` | `Z_BURST` | Grup 2: Profil Lokal | Deviasi satu-arah `Q(max(0, 16*peak - N), 16*peak)` terhadap `mu[4], mad[4]` | Dikalibrasi online per klien |

**Sinyal Tambahan di Luar Vektor:**
- `pool_tot = Q(r_pps, r_pps + l3_rate)`: dipakai bersama `Z_SZ_TVD >= 2048` untuk mendeteksi *Verified Capacity Flood* (mis. *Verified UDP Echo Flood* di mana `X_UNVR = 0` dan `X_HS_FAIL = 0`, tetapi laju total menembus `l3_rate` dan distribusi ukuran frame bergeser).
- **Quality & Abstain Gate:** jika `!valid`, generasi tidak cocok, `X_missing > 0`, atau `P < P_min`, keluarkan `ABSTAIN(reason)`, tahan state mode, dan **jangan** perbarui baseline/HS-Tree.

---

## 4. Spesifikasi Algoritma In-Kernel (100% Fixed-Point Integer)

### 4.1 `OnlineRobustNormalizer` (Zero-Dataset Adaptation)
- Menyimpan per kelas: `mu[5]` (`s32`), `mad[5]` (`u32`, batas `[256, 4096]`), `sz_hist[8]` (`u16`, jumlah 16384), `ready_wins` (`u32`).
- Standarisasi Grup 2:
  $$z_i = \min\!\left(16384,\;\left\lfloor \frac{\max(0, x_i - \mu_i) \cdot 2048}{\max(\sigma_{\min,i},\,\text{mad}_i)} \right\rfloor\right)$$
- **Clamped Update (Anti *Boiling-Frog*):**
  - 5 jendela pertama (`WARMING`): `shift = 2`, `max_step = 512`.
  - Setelahnya (`READY`): `shift = 4`, `max_step = 16` (membatasi kenaikan `mu` per detik agar ramp pelan `+1–2%/s` tidak menyeret baseline naik, namun tetap memungkinkan adaptasi *diurnal* halus 3× dalam ~120 detik).

### 4.2 Baseline Rule-Based Adil (`LAPIS-R+`)
- `proto_viol = max(X_MALFORM, X_UNVR, X_HS_FAIL, X_PORT_ANOM)`
- `shape_anom = max(Z_OPEN, Z_CONC, Z_SZ_TVD, Z_BURST)`
- **RFC 4732 Flash-Crowd Separation:** `s_pool_raw = (max(0, X_POOL_UNV - 4096) * 900) / 12288`. Jika `proto_viol < 2457` (`<15%`) **dan** `shape_anom < 1536`, maka `s_pool = min(s_pool_raw, 200)` agar lonjakan pengguna sah tidak memicu `ATTACK`.
- `r_score = min(1000, max(s_mal, s_unvr, s_hs, s_pool, s_port) + ((Z_RATE * proto_viol / 16384) * 900 / 16384) / 2)`.
- `verified_overload = (pool_tot >= 8192 && Z_SZ_TVD >= 2048)`.

### 4.3 Online Unsupervised ML (`v4A-HST` — 4-D Shape Streaming Half-Space Trees)
- Mengadaptasi **Tan et al. (IJCAI 2011)** ke integer murni pada **4-D *shape subspace*** `v = (Z_OPEN, Z_CONC, Z_SZ_TVD, Z_BURST)`.
- **Mengapa 1-D volume (`Z_RATE`) dikeluarkan dari HS-Trees?** Jika `Z_RATE` masuk ke partisi pohon, setiap *Flash Crowd* sah langsung melempar titik ke leaf bermassa nol (`score = 1000`). Dengan membatasi HS-Tree ke 4-D *shape subspace*, *Flash Crowd* tetap jatuh ke leaf bermassa tinggi (`a_score ≈ 0`), sementara *low-and-slow* dan *verified flood* yang mengubah bentuk trafik jatuh ke leaf jarang (`a_score` tinggi).
- **Konfigurasi Tetap (Verifier-Safe):** `N_TREES = 8`, `DEPTH = 4` (`16` leaf/pohon, `15` node internal/pohon), `WIN_SIZE = 32` jendela bersih.
- **Inferensi:** traversal `8 × 4 = 32` perbandingan integer → `mass_sum = sum(ref_mass[t][leaf])`, skor `a_score = 1000 - min(1000, (mass_sum * 1000 * 100) / (N_TREES * total_ref * 45))`.
- **Fusi:** `fused = min(1000, r_score + (a_score * 45) / 100)` (dengan `fused = max(fused, 700)` saat `verified_overload`).

### 4.4 Universal Controller (Identik untuk `LAPIS-R+` & `v4A-HST`)
1. **Semantic Flash-Crowd Cap:** `allow_attack = (proto_viol >= 2457) || (X_POOL_UNV >= 8192 && (proto_viol >= 1638 || shape_anom >= 1536)) || verified_overload`. Jika `!allow_attack`, `fused = min(fused, 520)` (maksimal `SUSPECT`).
2. **Page's CUSUM (Page, 1954):** `cusum = clamp(cusum + fused - 260, 0, 2000)`.
   - `ATTACK` jika `(fused >= 620 || cusum >= 850) && allow_attack` (dengan `floor_pps` guard kecuali `r_score >= 450` atau `verified_overload`).
   - `SUSPECT` jika `fused >= 360 || cusum >= 380`.
3. **Asymmetric Hysteresis:** naik maksimal 1 level per epoch; turun 1 level setelah `3` jendela tenang berturut-turut.
4. **Universal Hard Capacity Saturation Override ([timer.h](../bpf/timer.h#L601); RFC 4732):** berlaku untuk **semua kelas tanpa pengecualian**:
   `if (l3_rate > 0 && r_pps >= floor_pps && X_POOL_UNV >= 13107) mode = M_ATTACK;` (demand unverified `>= 4× l3_rate`).
5. **Poison-Safe Gated Online Update:** `OnlineRobustNormalizer` dan `cur_mass` HS-Tree **hanya** diperbarui bila `mode == M_NORMAL && r_score < 180 && cusum == 0 && !verified_overload && Z_RATE < 2048`.

---

## 5. Layout Struct C BPF, Memori, & Kepatuhan Verifier Linux 6.1–6.8+

Berdasarkan profil terukur di `lemmalog` (`LAPIS_ProdB_BPF_stack`: `lapis_in` = 312 B, `tick_decide_cb` = 296 B prod / 320 B demo; batas keras verifier = **512 B**), seluruh state v4 **wajib berada di BPF Map** (bukan di stack), dan setiap tahap dipisah sebagai fungsi `__noinline`:

```c
#define V4_HST_TREES  8
#define V4_HST_DEPTH  4
#define V4_HST_NODES  15   /* (1 << 4) - 1 */
#define V4_HST_LEAVES 16   /* (1 << 4) */

struct v4_norm_state {
    __u32 ready_wins;
    __s32 mu[5];           /* rate_log, open, conc, (unused), burst */
    __u32 mad[5];
    __u16 sz_hist[8];      /* sum == 16384 */
    __u8  initialized;
    __u8  pad[3];
};                         /* 64 bytes */

struct v4_hst_split {
    __u8  dim;             /* 0..3 -> Z_OPEN..Z_BURST */
    __u8  pad;
    __u16 thr;             /* Q14 threshold */
};                         /* 4 bytes */

struct v4_hst_state {
    struct v4_hst_split splits[V4_HST_TREES][V4_HST_NODES]; /* 480 B (frozen / init once) */
    __u16 ref_mass[V4_HST_TREES][V4_HST_LEAVES];            /* 256 B */
    __u16 cur_mass[V4_HST_TREES][V4_HST_LEAVES];            /* 256 B */
    __u16 seen_cur;
    __u16 total_ref;
};                         /* 996 bytes (~1 KiB) */

struct v4_cls_state {
    struct v4_norm_state norm;
    struct v4_hst_state  hst;
    __u32 cusum;
    __u8  mode;
    __u8  calm;
    __u8  shadow_mode;
    __u8  pad;
};                         /* ~1,068 bytes per class; 5 classes = ~5.3 KiB total! */
```

- **Total Memori State v4:** `5 kelas × ~1.07 KiB ≈ 5.3 KiB` di satu `BPF_MAP_TYPE_ARRAY` (`max_entries = 5`) — sangat kecil dan *cache-friendly*.
- **Beban Komputasi `bpf_timer`:** `1× per detik per kelas`; traversal HS-Tree = `8 × 4 = 32` langkah berbatas konstan (`#pragma clang loop unroll(disable)`), estimasi `< 3 µs/detik` per kelas, estimasi stack lokal subprogram `__noinline` `< 128 B`.

---

## 6. Bukti Empiris Gate 0 & Batas Klaim Jujur

Seluruh angka di bawah diverifikasi dari [gate0_v4_decision.py](file:///home/fxz/.gemini/antigravity/brain/a792d597-815e-4c8f-8f12-675303e0778e/scratch/gate0_v4_decision.py) dan [gate0_stress_audit.py](file:///home/fxz/.gemini/antigravity/brain/a792d597-815e-4c8f-8f12-675303e0778e/scratch/gate0_stress_audit.py) serta tercatat di `lemmalog`:

| Benchmark | `LAPIS-R` *(legacy)* | `LAPIS-R+` *(Rule v4)* | `v4A-HST` *(ML v4)* | Catatan Kejujuran |
| :--- | ---: | ---: | ---: | :--- |
| Holdout Multi-Skala (`19.600` benign, `500 pps..10M pps`) | FPR `39.439%` · Rec `57.95%` | FPR **`0.020%`** · Rec `84.84%` | FPR **`0.036%`** · Rec **`89.05%`** | `v4A-HST` unggul **`+4.21%`** overall & **`+15.80%`** pada `low_and_slow_ramp` (`84.37%` vs `68.57%`). |
| 13 PCAP Testbed Nyata (Zero Retrain) | Benign `0/0` · `udpslow` `0/0` | Benign `0/0` · 5 kelas terdeteksi · `udpslow` `0/0` | Benign `0/0` · 5 kelas terdeteksi · `udpslow` `0/0` | Belum ada keunggulan `v4A-HST` atas `LAPIS-R+` di PCAP lama (karena warmup ~2s & tanpa skenario *low-and-slow* pasca-warmup). |
| `strict_boiling_frog_syn` (`0.1%→18%`, `+1%/s`) | — | `SUS=w12`, `ATK=w16`, `drift=1.00x` | `SUS=w12`, `ATK=w16`, `drift=1.00x` | Nol peracunan baseline. |
| `strict_boiling_frog_verified_udp` (`0` proto viol) | — | `SUS=w71`, `ATK=w72`, `>=SUS=41.7%` | **`SUS=w43` (-28s)**, `ATK=w71`, `>=SUS=65.0%` | Peringatan dini 28 detik lebih awal sebelum `l3_rate` jebol. |
| `legitimate_diurnal_drift` (Benign 2k→6k pps) | — | `0%` ATK · `0%` SUS · adapt `2.97x` | `0%` ATK · `0%` SUS · adapt `2.97x` | Adaptasi mulus lintas perubahan beban sah. |
| `legitimate_cron_size_shift` (API → 1400B backup) | — | `0%` ATK · `0%` SUS | `0%` ATK · **`100%` SUS** | Trade-off terdokumentasi: aman (0 blokir), namun menahan `SUSPECT` selama pola ukuran berubah ekstrem. |
| `pulsing_on_off_evasion` (3s ON / 4s OFF) | — | `98.1%` ATK · `100%` `>=SUS` | `98.1%` ATK · `100%` `>=SUS` | CUSUM mematahkan *pulsing*. |

### 6.2 Bukti Empiris Live 3-VM RFC 9411 (Role 2 Phase B — `--paired-shadow`)

Kampanye live 3-VM awal (`eval_results_v4/rfc9411_live_r1`, `--pps 500 --peak-pps 1800`) menemukan 3 isu nyata di dataplane/testbed (`verified_overload` pada TCP *cron/backup* di `1359 pps`, bypass `floor_pps` pada probe ARP kernel `<= 12 pps`, dan retransmisi `tcp_synack_retries` +7s/+15s saat `N=0` pada recovery).

Setelah menerapkan 3 perbaikan adil bagi kedua jalur di [include/lapis_v4.h](../include/lapis_v4.h) dan [ml_lapis/verify_v4_parity.py](../ml_lapis/verify_v4_parity.py) (`T >= 4 && N >= 4` pada `C_TCP` `X_HS_FAIL`, `ver_pool_thr = 12288` / `3× l3_rate` pada `C_TCP` dan `8192` pada non-TCP, serta *guard* keras `floor_pps` pada `C_ARP`; lulus verifier `demo` + `production`, `kern_test` `5905/5905`, dan Track A paritas Python–C `128.064/128.064` step `0` mismatch), kampanye ulang **`eval_results_v4/rfc9411_live_r2_fixed`** (`60s` warmup → `300s` sustain → `60s` recovery, `--pps 500 --peak-pps 1500 --l3-rate 1000`, `node3_service.py` aktif + 7 protokol benign konkuren, `rx_gap=0`, `softnet=0`, `xdp_aborted=0`, `v4_loss=0`, `abstained=0.0024`) menghasilkan:

| Rezim RFC 9411 (`r2_fixed`) | Valid | Drift% | Benign SR% | `LAPIS-R+` (Sustain) | `v4A-HST` (Sustain) | Max Class FPR (5 kelas) |
| :--- | :---: | ---: | ---: | :--- | :--- | ---: |
| `low_and_slow_ramp` | `False`* | `-1.17%` | `97.1%` | `ATK=96.33%` · `>=SUS=97.33%` · `1stATK=71s` | **`ATK=96.67%`** · `>=SUS=97.33%` · **`1stATK=70s` (-1s)** | **`0.0%`** |
| `verified_udp_slow_ramp` | `True` | `0.00%` | `100.0%` | `ATK=88.00%` · `>=SUS=88.33%` · `1stSUS=95s` | **`ATK=88.33%`** · **`>=SUS=92.33%`** · **`1stSUS=83s` (-12s)** | **`0.0%`** |
| `pulsing_on_off_evasion` | `True` | `-0.88%` | `97.1%` | `ATK=86.33%` · `>=SUS=99.67%` · `1stATK=62s` | `ATK=86.33%` · `>=SUS=99.67%` · `1stATK=62s` | **`0.0%`** |
| `legitimate_diurnal_drift` | `True` | `-2.69%` | `100.0%` | **`0.0%` ATK · `0.0%` SUS** | **`0.0%` ATK · `0.0%` SUS** | **`0.0%`** |
| `flash_crowd` | `True` | `-3.14%` | `100.0%` | **`0.0%` ATK · `0.0%` SUS** | **`0.0%` ATK · `0.0%` SUS** | **`0.0%`** |
| `legitimate_cron_size_shift` | `True` | `-0.04%` | `100.0%` | **`0.0%` ATK · `0.0%` SUS** | **`0.0%` ATK** · `99.33%` SUS *(trade-off terdokumentasi)* | **`0.0%`** |

*\*`low_and_slow_ramp` mencatat `ben_returncode=1` karena 1 probe benign (`0.02% << 2.0%` ambang) mengalami `generator_miss`; seluruh metrik dataplane & FPR = `0.0%`.*

**Status Gerbang Promosi Pasca-Perbaikan (`r2_fixed`):**
- **FPR Gate (`<= 0.1%`, seluruh 5 kelas × 6 rezim × 3 fase):** **`0.0%` — PASS** (turun dari `100.0%`).
- **Benign SR & Latency SLO Gate:** **PASS** (`0` regresi).
- **Ramp No-Regression & Early-Warning Gate:** **PASS** (`v4A-HST` unggul **-12 detik** pada `verified_udp_slow_ramp` dan **-1 detik** pada `low_and_slow_ramp`, `0` regresi).
- **Keputusan Operasional:** Tetap **`KEEP SHADOW`** hingga verifikasi `repeats >= 3` (100% valid) dan uji komparasi *active enforcement* terpisah antara `LAPIS-R+` vs `v4A-HST` selesai.

---

## 7. Rencana Verifikasi Lanjutan (Gate 1 & Tahap 3)

1. **Gate 1 — Implementasi C Referensi & eBPF Verifier (`include/lapis_v4.h`, `bpf/v4_decide.h`):**
   - Uji paritas **bit-eksak (0 mismatch)** antara Python (`gate0_v4_decision.py`), C host, dan `BPF_PROG_TEST_RUN` pada korpus holdout + 13 PCAP nyata.
   - Bukti kompilasi `clang` + `sudo -n build/loader --load-only` lulus verifier Linux 6.8 dengan stack gabungan `< 512 B` dan overhead `PH_DECIDE` `< 15 µs`.
2. **Tahap 3 — Upgrade Generator Testbed Ber-Pacing di `testbed/node1/` (Tanpa Bangun Testbed Baru):**
   - Menambahkan profil ber-pacing (`target_pps > 0`, mengatasi *spread* `4.35×` pada `target_pps=0`) dengan fase **Warmup 60s bersih → Sustain 300–600s → Recovery 60s** (**RFC 9411 §4.3.4 & §6**).
   - Menambahkan skenario evaluasi v4 yang dipraregistrasi: *low-and-slow ramp*, *verified UDP slow ramp*, *pulsing*, *diurnal benign drift*, *flash crowd*, dan *legitimate bulk/backup shift*.
   - **Syarat Promosi `v4A-HST` dari Shadow ke Enforcement:** wajib mempertahankan FPR `ATTACK <= 0.1%` pada seluruh strata benign testbed nyata (termasuk *flash crowd* & *cron backup*), tidak menurunkan *service success rate* dibanding `LAPIS-R+` (**RFC 9411**), serta membuktikan keunggulan deteksi nyata pada *low-and-slow* / *verified ramp*.

---

## 8. Referensi Primer

- **RFC 4732** — *Internet Denial-of-Service Considerations* (pemisahan *flash crowd* vs serangan volumetrik L2–L4).
- **RFC 9411** — *Benchmarking Methodology for Network Security Device Performance* (metodologi uji inline, warmup/sustain/recovery, goodput & latensi transaksi).
- **RFC 9293** (TCP), **RFC 5452** (DNS), **RFC 4787** (UDP/NAT), **RFC 792** (ICMP), **RFC 826 / RFC 5227** (ARP) — dasar kontrak invarian protokol Grup 1.
- **Sommer & Paxson (IEEE S&P 2010)** — *"Outside the Closed World: On Using Machine Learning for Network Intrusion Detection"* (*base-rate fallacy*, kesulitan generalisasi supervised NIDS).
- **Arp et al. (USENIX Security 2022)** — *"Dos and Don'ts of Machine Learning in Computer Security"* (*confounding*, *scenario overfitting*, *baseline poisoning*).
- **Tan, Ting & Liu (IJCAI 2011)** — *"Fast Anomaly Detection for Streaming Data"* (algoritma *Streaming Half-Space Trees*).
- **Lakhina, Crovella & Diot (ACM SIGCOMM 2004)** — *"Diagnosing Network-Wide Traffic Anomalies"* (pemisahan subruang struktural vs volume).
- **Page (Biometrika 1954)** — *"Continuous Inspection Schemes"* (*CUSUM sequential change-point detection*).
- **Linux Kernel 6.8 BPF Documentation** (`verifier.html`, `map_hash.html`) & **Høiland-Jørgensen et al. (ACM CoNEXT 2018)** (*The eXpress Data Path*).
- **Dokumentasi Industri NGFW/DDoS:** *Cloudflare Adaptive DDoS Protection*, *Palo Alto Classified vs Aggregate DoS Protection*, dan *FortiOS 7.6 DoS Policy*.

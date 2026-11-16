# BAB 4 EKSPERIMEN DAN ANALISIS

Dokumen ini disusun sebagai naskah kerja **Bab 4 (Eksperimen dan Analisis)** untuk Buku Proyek Akhir Sarjana Terapan Politeknik Elektronika Negeri Surabaya (PENS) mengacu pada pedoman penulisan [Panduan_Buku_PA_SarjanaTerapan_A4_Rev05.pdf](file:///home/fxz/lapis/Panduan_Buku_PA_SarjanaTerapan_A4_Rev05.pdf) serta standar pengukuran perangkat keamanan jaringan **RFC 2544** [1] dan **RFC 9411** [2]. Seluruh data empiris sistem diekstraksi secara programatik melalui [analyze_pa.py](file:///home/fxz/lapis/eval_suite/analyze_pa.py) dari **235 eksekusi Matriks 1**, **7 eksekusi studi kasus ARP pra-perbaikan**, serta **21 eksekusi Matriks 2 (`eval_cmp_acad_v6`)** (total **263 eksekusi**), sementara metrik pelatihan, ablasi, generalisasi lintas-domain, dan paritas *Machine Learning* (ML) diekstraksi dari [metrics_e13.json](file:///home/fxz/lapis/ml_lapis/results/metrics_e13.json), [parity_report_e13.json](file:///home/fxz/lapis/ml_lapis/results/parity_report_e13.json), [metrics_9feat_proposal.json](file:///home/fxz/lapis/ml_proposal/results/metrics_9feat_proposal.json), dan [evaluation_report.json](file:///home/fxz/lapis/academic_resource/models/evaluation_report.json). Seluruh luaran terindeks tersimpan dalam [computed_metrics.json](file:///home/fxz/lapis/eval_results/analysis_pa/computed_metrics.json) dan rincian per-eksekusi pada [appendix_tables.md](file:///home/fxz/lapis/eval_results/analysis_pa/appendix_tables.md) (**Lampiran A–E**).

---

## 4.1 Parameter Eksperimen

Evaluasi menyeluruh sistem LAPIS beserta seluruh pembanding dibagi menjadi dua lapisan metrik: **parameter kinerja jaringan (*system & data-plane metrics*)** mengacu pada **RFC 2544** [1], **RFC 9411** [2], serta kerangka evaluasi DDoS Mirkovic & Reiher, dan **parameter klasifikasi *Machine Learning*** untuk menilai ketepatan detektor *in-kernel* tanpa ketergantungan pada *floating point*.

### 4.1.1 Parameter Kinerja Jaringan dan Data Plane
1. **Rasio Mitigasi Serangan ($M$)**: Persentase paket serangan yang ditahan agar tidak diteruskan ke simpul target (*node3*), diukur berdasarkan definisi pada [summarize_enforce.py](file:///home/fxz/lapis/eval_suite/summarize_enforce.py):
   - Untuk lalu lintas L3/L4 (*SYN, DNS-Amp, ICMP, UDP*):
     $$M_{\mathrm{L3/L4}} = \left(1 - \frac{N_{\mathrm{fwd}}}{N_{\mathrm{off}}}\right) \times 100\% \tag{4.1}$$
   - Untuk profil L2 (*ARP Flood*, yang tidak dirutekan ke *node3* sehingga $N_{\mathrm{fwd}} = 0$):
     $$M_{\mathrm{ARP}} = \frac{N_{\mathrm{xdp\_drop}}}{N_{\mathrm{off}}} \times 100\% \tag{4.2}$$
   dengan $N_{\mathrm{off}}$ adalah paket serangan ditawarkan ke *node2*, $N_{\mathrm{fwd}}$ adalah paket lolos menuju *node3*, dan $N_{\mathrm{xdp\_drop}}$ adalah paket yang dijatuhkan di lapisan XDP pada *node2*.

2. **Kelangsungan Lalu Lintas Sah ($\mathrm{SR}_{\min}$ dan $\mathrm{SR}_{\mathrm{agg}}$)**: Mengukur kerusakan kolateral (*collateral damage*) pada tujuh protokol benign (`arp`, `dns`, `http`, `https`, `icmp`, `ssh`, `udp`) selama serangan berlangsung:
   $$\mathrm{SR}_{\min} = \min_{p \in \mathcal{P}} \left(\frac{\mathrm{OK}_p}{\mathrm{Req}_p} \times 100\%\right), \qquad \mathrm{SR}_{\mathrm{agg}} = \frac{\sum_{p \in \mathcal{P}} \mathrm{OK}_p}{\sum_{p \in \mathcal{P}} \mathrm{Req}_p} \times 100\% \tag{4.3}$$
   Pada uji cepat *breaking point* ($10\text{ s}$), protokol berfrekuensi rendah seperti `ssh` ($\mathrm{Req}_{\mathrm{ssh}} = 3$) dan `arp` ($\mathrm{Req}_{\mathrm{arp}} = 5$) memiliki langkah diskret $33{,}3\%$ dan $20{,}0\%$ per probe, sehingga $\mathrm{SR}_{\mathrm{agg}}$ dari $203$ probe total digunakan mendampingi $\mathrm{SR}_{\min}$.

3. **Pergeseran Latensi Persentil ke-95 ($\Delta P_{95}$)**: Selisih rata-rata latensi persentil ke-95 antara fase serangan dan fase bersih sesuai prinsip pengukuran latensi **RFC 2544** [1]:
   $$\Delta P_{95} = \frac{1}{|\mathcal{P}|}\sum_{p \in \mathcal{P}} \left(P_{95,\mathrm{serangan}}(p) - P_{95,\mathrm{bersih}}(p)\right) \quad [\text{ms}] \tag{4.4}$$

4. **Waktu Menuju Mitigasi ($\mathrm{TTM}$)**: Jeda sejak jendela deteksi awal memantau serangan hingga sistem masuk kondisi mitigasi stabil:
   $$\mathrm{TTM} = t_{\mathrm{mitigasi\_aktif}} - t_{\mathrm{awal\_serangan}} \quad [\text{ms}] \tag{4.5}$$

5. **Goodput Antarmuka L2/L1, Konsumsi CPU/RSS, dan *Callback Budget* ($t_{\mathrm{cb},P95}$)**: Mengacu konvensi **RFC 2544** [1] untuk bingkai terpendek $60\text{ B}$ L2 ($+24\text{ B}$ *preamble/SFD/IFG* $= 84\text{ B}$ L1):
   $$R_{\mathrm{L2}} = \frac{\mathrm{rx\_pps} \times 60 \times 8}{10^6}\ [\text{Mbps}], \qquad R_{\mathrm{L1}} = \frac{\mathrm{rx\_pps} \times 84 \times 8}{10^6}\ [\text{Mbps}] \tag{4.6}$$
   didampingi metrik utilisasi CPU (`n2_cpu_avg`, `n2_cpu_peak`), pencacah `/proc/net/softnet_stat` (`softnet_squeeze`, `softnet_drop`), puncak memori `RSS/HWM` ($\text{MB}$), serta persentil ke-95 waktu eksekusi *bpf_timer callback* $t_{\mathrm{cb},P95}$ ($\text{ns}/\mu\text{s}$).

### 4.1.2 Parameter Evaluasi Model *Machine Learning*
Untuk menilai performa klasifikasi pada domain statis maupun *live*, baik pada skema biner per-kelas maupun *multi-class* 6-kelas, digunakan empat metrik klasifikasi baku beserta dua metrik ketepatan implementasi kernel:
1. **Akurasi, Presisi, *Recall* (ADR), $F_1$-Score, dan *False Positive Rate* ($\mathrm{FPR}$)**:
   $$\mathrm{Accuracy} = \frac{\mathrm{TP} + \mathrm{TN}}{\mathrm{TP} + \mathrm{TN} + \mathrm{FP} + \mathrm{FN}}, \qquad F_1 = \frac{2 \cdot \mathrm{Precision} \cdot \mathrm{Recall}}{\mathrm{Precision} + \mathrm{Recall}} \tag{4.7}$$
   $$\mathrm{FPR} = \frac{\mathrm{FP}}{\mathrm{FP} + \mathrm{TN}}, \qquad \mathrm{Macro\text{-}F1} = \frac{1}{K}\sum_{k=1}^{K} F_{1,k} \tag{4.8}$$
   Dalam konteks pertahanan DDoS (**RFC 9411** [2]), $\mathrm{FPR}$ rendah mendapat prioritas tinggi agar lalu lintas sah tidak ikut terblokir (*collateral damage*).
2. **Paritas Numerik C vs Python ($\mathrm{Parity}$)**: Persentase kesesuaian prediksi identik antara model *floating-point* pelatihan Python (`scikit-learn`) dan kode C integer titik-tetap **Q14** (`>> 14`, `int32_t`) yang diekspor ke dalam kernel Linux.
3. **Sertifikasi Kompilasi & Kepatuhan Verifier eBPF**: Bukti bahwa kode C hasil ekspor kompilator `clang -O2 -target bpf` lolos pemeriksaan statis dan batas kompleksitas *verifier* kernel Linux `6.8` [3].

---

## 4.2 Karakteristik Data, Taksonomi Model, dan Skenario Pengujian

### 4.2.1 Taksonomi dan Penamaan Akademik Varian Engine
Agar konsisten sepanjang naskah, tabel, dan grafik, seluruh **12 *engine*** yang diuji diberi label akademik standar pada **Tabel 4.1**. Dua keluarga model ML diuji di atas *data plane* eBPF/XDP LAPIS yang sama: (1) **`E13-DT/RF/MLP`** berbasis **13 fitur bukti terkuantisasi per-kelas** (dilatih dari 23.929 jendela bukti dengan ablasi fitur sensitif-generator `F_SZMODE` dan `F_BURST` untuk mencegah *shortcut learning* [25]), dan (2) **`ModelA-DT/RF/MLP`** (*dalam kode: `LAPIS+A` / `prop_*`*) yang merupakan implementasi model *single-head* 6-kelas berbasis **9 fitur agregat per jendela 1 detik** sesuai rancangan *Sistem A* pada Proposal Bab 3 ([amod.h](file:///home/fxz/lapis/bpf/amod.h), [train_and_export_9feat.py](file:///home/fxz/lapis/ml_proposal/train_and_export_9feat.py)).

| Tabel 4.1 Pemetaan Penamaan Akademik dan Arsitektur Seluruh Engine yang Dievaluasi | | | |
| :--- | :--- | :--- | :--- |
| **Label Akademik** | **ID CLI / Kode** | **Kelompok & Lapisan Eksekusi** | **Karakteristik Deteksi & Mitigasi** |
| **`None`** | `none` | Baseline tanpa mitigasi (Kernel Bridge/Route) | Meneruskan seluruh paket melalui *network stack* `sk_buff` tanpa penyaringan |
| **`Observe`** | `observe` | LAPIS Mode Observasi (XDP Passive) | Mengamati jendela bukti `E13` dan `bpf_timer`, tanpa penegakan blokir (`enforce=0`) |
| **`nftables`** | `nftables` | Baseline Firewall Kernel (Netfilter hook) | Penyaringan aturan `limit/meter` pada jalur *hook* Netfilter `sk_buff` |
| **`Suricata`** | `suricata` | Baseline IPS User-Space (`NFQUEUE`) | Suricata 7.0.3 dengan inspeksi tanda tangan/aliran via NFQ (`fail-open: yes`) |
| **`Snort 3`** | `snort3` | Baseline IPS User-Space (`DAQ NFQ`) | Snort++ 3.13.2.0 via NFQ `queue_maxlen=4096` dan `fail_open` |
| **`LAPIS-Rule`** | `lapis-r` | LAPIS Utama — Kontroler Aturan (eBPF/XDP) | Ambang deterministik per-kelas pada vektor bukti `E13` + XDP guard |
| **`E13-DT`** | `lapis-dt` | LAPIS + ML E13 *Decision Tree* (eBPF/XDP) | 5 pengklasifikasi biner per-kelas (`max_depth <= 5`), 13 fitur terablasi |
| **`E13-RF`** | `lapis-rf` | LAPIS + ML E13 *Random Forest* (eBPF/XDP) | 5 pohon per-kelas (`max_depth <= 5`), 13 fitur bukti terkuantisasi (`<= 32767`) |
| **`E13-MLP`** | `lapis-mlp` | LAPIS + ML E13 *MLP Q14* (eBPF/XDP) | Jaringan saraf `13 -> 8 -> 1` ReLU titik-tetap `Q14 int32` per-kelas |
| **`ModelA-DT`** | `lapis-prop-dt` | Model A Proposal 9-Fitur *DT* (eBPF/XDP `ph_a`) | Detektor tunggal 6-kelas pada 9 fitur jendela (`dt_final.h` / `models_prop.h`) |
| **`ModelA-RF`** | `lapis-prop-rf` | Model A Proposal 9-Fitur *RF* (eBPF/XDP `ph_a`) | Ensembel pohon 6-kelas pada 9 fitur agregat per detik via `ph_a()` |
| **`ModelA-MLP`** | `lapis-prop-mlp` | Model A Proposal 9-Fitur *MLP Q14* (eBPF/XDP `ph_a`) | MLP `9 -> 16 -> 6` titik-tetap `Q14` pada 9 fitur jendela (`mlp_final.h`) |

### 4.2.2 Desain Matriks Faktorial, Karakteristik Dataset ML, dan Batasan Validitas `CIC-DDoS2019`
Agar perbandingan antar-arsitektur bebas dari bias *closed-world* (Sommer & Paxson, 2010) [24] maupun bias pencampuran variabel (*confounded comparison* antara perbedaan fitur dan perbedaan data latih; Arp dkk., 2022) [25], evaluasi disusun ke dalam **dua matriks faktorial terkontrol**:
1. **Matriks 1 (*Fair Same-Domain Architecture Comparison*)**: Membandingkan **`E13`** (`23.929` baris per-kelas: `ARP=4.806`, `ICMP=4.855`, `TCP=4.833`, `UDP=4.615`, `DNS=4.820`; *Stratified 5-Fold Group CV* per skenario, *Cross-Campaign Holdout `1001->2002`*, serta derivasi multikelas `1.968` epoch untuk kondisi *Full-13* dan *Ablated* `F_SZMODE=0, F_BURST=0`) melawan **`ModelA-Combined`** (`190.908` jendela gabungan `CIC-DDoS2019 + TRex + 3.776 Live Campaign PCAPs`; `152.686` latih / `38.222` uji) pada domain pengujian testbed yang sama (`eval_cmp_v6`, `eval_pps_stress`, dan `eval_breaking_point`).
2. **Matriks 2 (*Cross-Domain Shift & Fail-Safe Guard Resilience*)**: Menguji secara khusus tiga model murni proposal lama di [academic_resource/models](file:///home/fxz/lapis/academic_resource/models/evaluation_report.json) (**`Acad-DT`** `b-S1::d06`, **`Acad-RF`** `c-S2::d8n3`, **`Acad-MLP`** `a::16`, yang dilatih pada `187.132` jendela `CIC-DDoS2019 + TRex` tanpa satu pun data testbed) terhadap dua pengujian lintas-domain: (a) evaluasi *offline* C langsung pada `3.776` jendela PCAP testbed ([dataset_campaign_9feat_1s.csv](file:///home/fxz/lapis/ml_proposal/data/dataset_campaign_9feat_1s.csv)), dan (b) eksekusi *live* pada 21 skenario biasa testbed (`eval_cmp_acad_v6`) menggunakan pembungkus eBPF terisolasi [export_academic_header.py](file:///home/fxz/lapis/ml_proposal/export_academic_header.py) dan [build_acad/lapis.bpf.o](file:///home/fxz/lapis/build_acad/lapis.bpf.o).
3. **Keterbatasan Struktural Dataset Lama (Alasan `E13` Tidak Diuji pada CSV `CIC-DDoS2019`)**:
   - Fitur **`E13`** pada [pcap_to_e13.py](file:///home/fxz/lapis/ml_lapis/pcap_to_e13.py#L4-L55) menuntut telemetri *stateful* dua arah (`F_VS`, `F_UNVR`, `F_BASE`, `F_POOL`), sedangkan CSV [academic_resource/data](file:///home/fxz/lapis/academic_resource/data/tables/table_C_source_windows.csv) hanya merekam 9 penghitung satu arah (*unidirectional*).
   - Audit [table_C_source_windows.csv](file:///home/fxz/lapis/academic_resource/data/tables/table_C_source_windows.csv) mengungkap artefak pembangkit pada korpus lama: seluruh jendela serangan `SYN`, `UDP`, dan `DNS` diekstrak per-`(src_ip, window_id)` sehingga memiliki **`unique_src_ip_mean = 1,0`**, sementara `ARP` dan `ICMP` TRex memiliki `avg_packet_size_mean = 60,0 B` dan `unique_src_ip_mean = 19,0 / 17,0` konstan. Selain itu, [table_A_pcap_distribution_by_class.csv](file:///home/fxz/lapis/academic_resource/data/tables/table_A_pcap_distribution_by_class.csv) menunjukkan PCAP `DNS amp` CIC-DDoS2019 hanya memuat **6,99%** paket DNS (selebihnya `33,46%` UDP dan `59,53%` paket lain), sehingga *replay* mentah PCAP pasif tanpa *return-path* aktif tidak layak untuk mengukur $\mathrm{SR}_{\min}$ maupun *evidence verification* (**RFC 9411** [2]).

Sementara itu, skenario pengujian *live* mencakup kondisi `control`, `flash` crowd (mengacu Jung dkk. WWW 2002 [5]), `syn` (**RFC 4987** [6], **RFC 9293** [7], *SYN-cookie* XDP [8]), `dns-amp` (**RFC 5358** [9], Rossow NDSS 2014 [10], pencocokan kanonik **RFC 5452 §9.1** [11]), `icmp` (**RFC 792** [12], **RFC 6192** [13]), `udp` (**RFC 8085** [15], GCRA **RFC 2697/2698** [14], *Space-Saving* `32x4` [16]), dan `arp` (**RFC 826** [17], **RFC 5227** [18], *Cisco DAI 15 pps* [19]). Cakupan lima kampanye (`84 + 96 + 55 + 7 + 21 = 263 run`) diringkas pada **Tabel 4.2**.

| Tabel 4.2 Ringkasan Cakupan Kampanye Eksperimen LAPIS (Matriks 1 & Matriks 2) | | | | |
| :--- | :--- | :---: | :---: | :--- |
| **Kampanye / Direktori** | **Tujuan Ilmiah** | **Engine Diuji** | **Jumlah Run** | **Status Kelengkapan** |
| **1. `eval_cmp_v6`** *(Matriks 1)* | Komparasi paritas lintas 7 skenario (`control`, `flash`, `arp`, `syn`, `dns-amp`, `icmp`, `udp`) | 12 (Seluruh Tabel 4.1) | **84** | 48 `PASS`, 36 `PARTIAL` *(by-design)* |
| **2. `eval_pps_stress`** *(Matriks 1)* | Skalabilitas laju bertingkat: *SYN* (`8k–64k`), *DNS* (`1k–8k`), *UDP* (`8k–64k`) | 8 (`None`, `Observe`, `nftables`, `Suricata`, `Snort 3`, `LAPIS-Rule`, `E13-RF`, `ModelA-RF`) | **96** | 54 `PASS`, 26 `PARTIAL`, 16 `FAIL` |
| **3. `eval_breaking_point`** *(Matriks 1)* | Uji batas kehancuran *SYN* `64k, 100k, 150k, 200k` & `wire-max` (`pps=0`, $10\text{ s}$) | 11 (`None`, 7 LAPIS aktif, `nftables`, `Suricata`, `Snort 3`) | **55** | 55 terekam (`Snort 3` di `wire-max` tanpa `benign.json`) |
| **4. `backup_cmp_v6_arp_2nic`** | Studi kasus kausal pra-perbaikan *policy routing* (`table 123`) pada *ARP Flood* | 7 varian aktif LAPIS | **7** | 7 pra-perbaikan vs 7 pasca-perbaikan (`eval_cmp_v6`) |
| **5. `eval_cmp_acad_v6`** *(Matriks 2)* | Uji *live* model `academic_resource` murni `CIC+TRex` pada 7 skenario biasa (tanpa *breaking test*) | 3 (`Acad-DT`, `Acad-RF`, `Acad-MLP` via `build_acad`) | **21** | 12 `PASS`, 9 `PARTIAL` *(seluruhnya komparasi `PASS`)* |

---

## 4.3 Tempat Ujicoba

Seluruh pengujian dilaksanakan di lingkungan **laboratorium testbed virtualisasi terisolasi tiga simpul** berbasis KVM/QEMU melalui jaringan privat host-to-host tanpa koneksi publik:
- **`node1` (*Traffic Generator & Benign Client*)**: Membangkitkan serangan (`pktgen`, raw socket, `dnsmasq`) dan probe klien sah pada 7 protokol melalui antarmuka terpisah dengan *policy routing `table 123`*.
- **`node2` (*Device Under Test / DUT*)**: Jembatan/router perantara (*inline forwarding*) tempat dipasangnya program XDP eBPF (`build/lapis.bpf.o`), aturan `nftables`, atau daemon IPS `Suricata`/`Snort 3` via `NFQUEUE`.
- **`node3` (*Target Server*)**: Menyediakan layanan target (`HTTP`, `HTTPS`, `SSH`, `DNS`, `UDP echo`, `ICMP`) dan pencatatan utilitas sistem target.

---

## 4.4 Waktu Ujicoba

Eksekusi pengukuran terekam pada stempel waktu UTC tanggal **15 November 2026** sebagai berikut:
- **Pra-perbaikan Studi Kasus ARP (`backup_cmp_v6_arp_2nic`)**: ~`2026-11-15T04:40Z` UTC.
- **Kampanye 1 (`eval_cmp_v6`, 84 run)**: `2026-11-15T03:01:00Z` – `2026-11-15T10:21:40Z` UTC.
- **Kampanye 2 (`eval_pps_stress`, 96 run)**: `2026-11-15T05:09:30Z` – `2026-11-15T08:24:15Z` UTC.
- **Kampanye 3 (`eval_breaking_point`, 55 run)**: `2026-11-15T10:47:12Z` – `2026-11-15T11:15:01Z` UTC.
- **Kampanye 5 (`eval_cmp_acad_v6`, 21 run — Matriks 2)**: `2026-11-15T13:34:00Z` – `2026-11-15T14:06:06Z` UTC.

Sebanyak **748 berkas `.pcap`** bukti pengamatan lalu lintas dari kampanye paritas dan stres diarsipkan terkompresi di `/home/fxz/lapis/eval_results/pcap_archive_20261115.tar.zst` ($1{,}1\text{ GiB}$).

---

## 4.5 Spesifikasi Peralatan Ujicoba

Konfigurasi perangkat keras dan perangkat lunak yang terverifikasi pada simpul testbed dirangkum pada **Tabel 4.3**.

| Tabel 4.3 Spesifikasi Perangkat Keras, Antarmuka Jaringan, dan Perangkat Lunak Testbed | | |
| :--- | :--- | :--- |
| **Komponen** | **Spesifikasi Terukur** | **Keterangan Konfigurasi** |
| **Prosesor Host / VM** | Intel Core i5-6500 @ 3.20 GHz | x86_64 tervirtualisasi KVM |
| **Alokasi vCPU & RAM** | `node1`: 3 vCPU, 3.8 GiB RAM<br>`node2` (DUT): 2 vCPU, 3.8 GiB RAM<br>`node3` (Target): 2 vCPU, 3.8 GiB RAM | Sumber daya DUT terbatas (2 vCPU) untuk menguji ketahanan arsitektural di bawah tekanan |
| **Antarmuka (`ens18`)** | VirtIO-net (`virtio_net`) | `Combined: 1` (antrean tunggal), `RX ring = 1024`, `TX ring = 256`, `txqueuelen = 1000`, `speed = -1` |
| **Sistem Operasi & Kernel** | `node1` & `node2`: `Linux 6.8.0-149-generic`<br>`node3`: `Linux 6.8.0-147-generic` | Mendukung penuh XDP driver-mode `virtio_net`, `bpf_timer`, dan peta per-CPU |
| **Kompilator & Binari eBPF** | `Ubuntu clang version 18.1.3` | `build/lapis.bpf.o` (dikompilasi 14 Nov 2026 14:26, ABI 8, vektor `raw[14]`/`enc[16]`) |
| **Pembanding Baseline** | `nftables v1.0.9 (Old Doc Yak #3)`<br>`Suricata 7.0.3 RELEASE`<br>`Snort++ Version 3.13.2.0` | Suricata via NFQ `fail-open: yes`; Snort 3 via DAQ NFQ `queue_maxlen=4096` `fail_open` |

---

## 4.6 Hasil Eksperimen

Seluruh hasil disajikan secara berurutan mulai dari validasi model *Machine Learning* hingga pengujian *data-plane* pada grafik **Gambar 4.1 s.d. Gambar 4.6** serta tabel ringkas **Tabel 4.4 s.d. Tabel 4.13** yang menampilkan seluruh *engine* uji tanpa pengecualian. Rincian penuh **263 eksekusi** tersedia pada **Lampiran A–E** ([appendix_tables.md](file:///home/fxz/lapis/eval_results/analysis_pa/appendix_tables.md)).

### 4.6.1 Hasil Evaluasi Model *Machine Learning*: Offline, Domain Shift, Ablasi, Verifier, & Runtime
Validasi model ML tidak hanya bertumpu pada *Macro-F1*, melainkan mengevaluasi **Akurasi, *Macro-Precision*, *Recall/ADR*, *False Positive Rate* (FPR), performa per-kelas, pergeseran domain (*domain shift*), ablasi fitur *shortcut*, paritas titik-tetap C (`Q14 int32`), kepatuhan *verifier* kernel Linux `6.8`, dan konsistensi klasifikasi *runtime*** (**Tabel 4.4–4.7**, **Gambar 4.1–4.2**).

| Tabel 4.4 Kinerja Klasifikasi *Offline* Keluarga **`E13`** (`23.929` Baris; Perbandingan Fitur Terablasi vs Penuh) | | | | | | | | |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Skema Evaluasi** | **Varian** | **Acc (%)** | **Precision (%)** | **Recall/ADR (%)** | **F1-Score (%)** | **FPR (%)** | **Paritas C vs Python** | **Catatan Fitur / Cakupan** |
| **Per-Kelas `E13-Ablated` (`5-Fold Grouped CV`)** | `E13-DT` | 97,55 | 83,76 | 81,44 | 80,86 | 1,14 | **0 mismatch** *(71.787 eval)* | Tanpa `F_SZMODE` & `F_BURST` (produksi) |
| | `E13-RF` | 97,84 | 85,94 | 82,27 | 83,50 | **0,89** | **0 mismatch** | Mean lintas 5 kelas (`ARP,ICMP,TCP,UDP,DNS`) |
| | `E13-MLP` | **98,12** | **86,12** | **85,92** | **84,91** | 0,95 | **0 mismatch** | Arsitektur Q14 `int32` (`13->8->1`) |
| **Per-Kelas `E13-Ablated` (`Holdout 1001->2002`)** | `E13-DT` | 97,69 | 80,36 | 76,03 | 77,93 | 1,10 | *(idem)* | `TCP F1 = 97,89%`, namun `ICMP F1 = 26,67%` |
| | `E13-RF` | **98,69** | 93,35 | **84,19** | **88,07** | 0,43 | *(idem)* | Paling stabil (`TCP 96,4%`, `DNS 92,2%`, `UDP 87,5%`) |
| | `E13-MLP` | 97,43 | **97,74** | 70,02 | 77,93 | **0,10** | *(idem)* | FPR sangat rendah, namun `TCP Recall = 23,33%` |
| **Derivasi Multikelas `E13-Ablated` (`1.968` Epoch)** | `E13-DT` | **94,46** | **95,29** | 94,36 | **94,46** | **5,03** | **0 mismatch** | Bandingkan *Full-13*: `95,27% Acc`, `95,22% F1` |
| | `E13-RF` | 94,41 | 95,20 | **94,42** | 94,37 | 5,62 | **0 mismatch** | Bandingkan *Full-13*: `94,66% Acc`, `94,68% F1` |
| | `E13-MLP` | 93,50 | 94,67 | 93,37 | 93,60 | 5,92 | **0 mismatch** | Bandingkan *Full-13*: `93,90% Acc`, `93,96% F1` |

| Tabel 4.5 Kinerja Klasifikasi *Offline* Keluarga **`Model A` (Proposal 9-Fitur 6-Kelas)** Lintas Tiga Domain Dataset | | | | | | | |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Dataset (`5-Fold Grouped CV`)** | **Model** | **Acc (%)** | **Macro-Prec (%)** | **Macro-Recall (%)** | **Macro-F1 (%)** | **FPR (%)** | **ADR (%)** |
| **1. `CIC-DDoS2019 + TRex`** ($187{.}132$ win) | `ModelA-DT` | **99,99** | **100,00** | **99,91** | **99,95** | **0,00** | **99,98** |
| | `ModelA-RF` | 99,97 | 99,89 | 99,87 | 99,88 | **0,00** | 99,92 |
| | `ModelA-MLP` | 99,48 | 97,19 | 99,61 | 98,36 | 0,80 | 99,92 |
| **2. `Live Campaign PCAPs`** ($3{.}776$ win) | `ModelA-DT` | 49,13 | 43,99 | 60,05 | 48,94 | 60,56 | 63,85 |
| | `ModelA-RF` | **53,32** | 48,52 | 70,84 | 54,60 | 62,50 | 77,36 |
| | `ModelA-MLP` | 51,41 | **50,67** | **80,22** | **55,68** | **74,78** | **91,22** |
| **3. `Combined` (Model Produksi `models_prop.h`)** ($190{.}908$ win) | `ModelA-DT` | 98,88 | 86,82 | 95,90 | 90,84 | 1,25 | 99,09 |
| | `ModelA-RF` | **98,93** | **87,38** | 96,81 | **91,53** | **1,24** | 99,19 |
| | `ModelA-MLP` | 98,55 | 83,18 | **98,14** | 89,11 | **2,15** | **99,62** |

| Tabel 4.6 Verifikasi Kompleksitas Verifier Kernel eBPF & Paritas C-vs-Python (`Model A`, [table3_ebpf_complexity.csv](file:///home/fxz/lapis/academic_resource/tables/table3_ebpf_complexity.csv)) | | | | | | | |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Model** | **Konfigurasi Kompilasi** | **Bytecode Insns** | **Processed Insns** | **Verifier States** | **Status `-O2` / `-O3`** | **Stack Usage** | **Paritas C-vs-Python** |
| **`ModelA-DT`** | `b-S1::d06` (`max_depth=6`) | **102** | **403** *(0,04% batas 1M)* | **34** | **PASS / PASS** | `< 128 B` | **0 / 5.000 mismatch** |
| **`ModelA-RF`** | `c-S2::d8n3` (`depth=8, n=3`) | 204 | 5.152 *(0,52% batas 1M)* | 325 | **PASS / PASS** | `< 256 B` | **0 / 5.000 mismatch** |
| **`ModelA-MLP`** | `a::16` (`1x16, Q14 int32`) | 338 | 7.139 *(0,71% batas 1M)* | 80 | **PASS / PASS** | `< 192 B` | **0 / 5.000 mismatch** |

| Tabel 4.7 Kinerja Klasifikasi *Runtime* Jendela 1-Detik pada `eval_cmp_v6` (`lapis-events.jsonl`) | | | | |
| :--- | :---: | :---: | :---: | :--- |
| **Varian** | **FP `Ctrl+Flash`** | **FP Lintas-Kelas** | **Total Window Serangan Terdeteksi** | **Rincian Deteksi Per Serangan (`M1+M2 / Total Epoch`)** |
| **`LAPIS-Rule`** | **0 / 390** | **0 / 780** | 156 / 195 *(80,0%)* | `ARP 33/39`, `ICMP 32/39`, `SYN 37/39`, `UDP 15/39`, `DNS 39/39` |
| **`E13-DT`** | **0 / 390** | **0 / 780** | **162 / 195 *(83,1%)*** | `ARP 34/39`, `ICMP 33/39`, `SYN 38/39`, `UDP 18/39`, `DNS 39/39` |
| **`E13-RF`** | **0 / 390** | **0 / 784** | 157 / 196 *(80,1%)* | `ARP 34/39`, `ICMP 33/40`, `SYN 38/39`, `UDP 13/39`, `DNS 39/39` |
| **`E13-MLP`** | **0 / 390** | **0 / 780** | 158 / 195 *(81,0%)* | `ARP 33/39`, `ICMP 33/39`, `SYN 38/39`, `UDP 15/39`, `DNS 39/39` |
| **`ModelA-DT`** | **0 / 390** | **0 / 780** | 159 / 195 *(81,5%)* | `ARP 33/39`, `ICMP 33/39`, `SYN 38/39`, `UDP 16/39`, `DNS 39/39` |
| **`ModelA-RF`** | **0 / 390** | **0 / 780** | 158 / 195 *(81,0%)* | `ARP 33/39`, `ICMP 32/39`, `SYN 38/39`, `UDP 16/39`, `DNS 39/39` |
| **`ModelA-MLP`** | **0 / 390** | **23 / 784 *(2,93%)*** | **151 / 196 *(77,0%)*** | `ARP 33/39`, **`ICMP 26/39`**, `SYN 38/40`, `UDP 15/39`, `DNS 39/39`; **23× salah picu kelas UDP saat uji ICMP** |

![Gambar 4.1 Evaluasi Offline Machine Learning: Multi-Metrik, Domain Shift & Ablasi Fitur](../eval_results/analysis_pa/fig4_1_ml_offline_eval.png)

**Gambar 4.1** memperlihatkan evaluasi multi-metrik seluruh 6 varian ML (*Accuracy*, *Macro-Precision*, *ADR/Recall*, *Macro-F1*, dan *FPR*) pada panel kiri serta uji *domain shift* dan ablasi fitur pada panel kanan: **`ModelA`** jatuh dari `Macro-F1 98,4%–100,0%` (`CIC+TRex`) menjadi `48,9%–55,7%` (`FPR 60,6%–74,8%`) saat dihadapkan langsung pada `Live Campaign PCAPs`, sedangkan ablasi fitur *shortcut* pada **`E13`** hanya mengurangi `Macro-F1` sebesar `0,31%–0,76%`.

![Gambar 4.2 Performa Per-Kelas Offline & Konsistensi Klasifikasi In-Kernel Runtime](../eval_results/analysis_pa/fig4_2_ml_perclass_runtime_verifier.png)

**Gambar 4.2** menghubungkan kelemahan per-kelas *offline* langsung ke *runtime*: pada panel kiri, **`ModelA-MLP`** mencatat *F1-Score* terendah pada kelas `UDP` (`71,4%`), yang tepat di belakangnya (panel kanan) termanifestasi sebagai **satu-satunya varian** dengan **`23` *false positive* lintas-kelas (`ICMP -> UDP`)** serta cakupan deteksi `ICMP` terendah (`77,0%` total) saat dieksekusi di kernel.

### 4.6.2 Hasil Uji Paritas Lintas Skenario (`eval_cmp_v6`, 84 Run) & Benign `wire-max`
Pada skenario `control` dan `flash` ($24$ run), ketujuh varian aktif LAPIS serta `Observe` menjaga **`max_mode = 0`**, **`flaps = 0`**, dan **$\mathrm{SR}_{\min} = 100{,}0\%$** dengan CPU $2{,}25\%\text{–}3{,}03\%$ dan $\mathrm{RSS}$ konstan $11{,}20\text{–}11{,}25\text{ MB}$. Kinerja mitigasi lintas lima serangan serta ketahanan *benign* `wire-max` ditunjukkan pada **Tabel 4.8** dan **Gambar 4.3**.

| Tabel 4.8 Rekapitulasi Kinerja Lintas Lima Serangan pada `eval_cmp_v6` (Seluruh 12 Engine) | | | | | | | |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Profil ($N_{\mathrm{off}}$)** | **Kelompok Engine** | **Mitigasi $M$ (%)** | **Lolos ($N_{\mathrm{fwd}}$)** | **Benign $\mathrm{SR}_{\min}$ (%)** | **$\Delta P_{95}$ (ms)** | **$\mathrm{TTM}$ (ms)** | **CPU (%) / RSS (MB)** |
| **`syn`** ($96{.}000$) | `LAPIS-Rule`, `E13-*`, `ModelA-*` | **98,40 – 98,51** | 1.430 – 1.534 | **100,0** | -1,17 – +1,33 | 1.000,0–2.000,0* | 2,73–3,28 / 11,2 |
| | `nftables` / `Suricata` / `Snort 3` | 85,02 / 87,50 / **99,58** | 14.376 / 12.000 / 400 | 100,0 | -0,46 – +0,72 | – | 3,24 / 11,92 / 17,33 CPU; `Snort 3` **236,0 MB** |
| **`dns-amp`** ($9{.}600$) | `LAPIS-Rule`, `E13-*`, `ModelA-*` | **94,84 – 94,85** | 494 – 495 | **100,0** | -1,05 – +0,84 | 1.000,0 – 1.000,2 | 3,20–4,91 / 11,2 |
| | `nftables` / `Suricata` / `Snort 3` | 85,66 / 87,50 / **99,58** | 1.377 / 1.200 / 40 | 100,0 | -0,39 – +1,32 | – | 3,50 / 6,73 / 8,02 CPU; 45,6–48,0 MB |
| **`icmp`** ($23{.}724$) | `LAPIS-Rule`, `E13-*`, `ModelA-*` | **95,82 – 95,97** | 955 – 992 | **100,0** | -0,06 – +0,40 | 5.000,3 – 5.001,2 | 3,44–3,94 / 11,2 |
| | `nftables` / `Suricata` / `Snort 3` | 83,48 / 91,91 / 91,82 | 3.920 / 1.920 / 1.940 | 100,0 | +0,35 – +1,09 | – | 3,95 / 7,26 / 7,49 CPU; 45,8–48,0 MB |
| **`udp`** ($13{.}180$) | `LAPIS-Rule`, `E13-*`, `ModelA-*` | **90,39 – 91,02** | 1.184 – 1.266 | **100,0** | -1,25 – +2,55 | 2.000,0 – 2.000,2 | 2,33–5,03 / 11,2 |
| | `nftables` / `Suricata` / `Snort 3` | 65,31 / 84,60 / 84,60 | 4.572 / 2.030 / 2.030 | 100,0 | -0,87 – +2,00 | – | 2,70 / 4,56 / 5,01 CPU; 45,6–48,0 MB |
| **`arp`** ($7{.}120$) | `LAPIS-Rule`, `E13-*`, `ModelA-*` | **98,64 – 98,83** | 0 *(XDP drop)* | **100,0** | -1,76 – +0,68 | *(Mode 2 aktif)* | 5,37–6,50 / 11,2 |
| | `nftables` / `Suricata` / `Snort 3` | **0,00 / 0,00 / 0,00** | 0 | 100,0 | -0,37 – +0,10 | – | 3,45–4,34 CPU; 0–48,0 MB |

\*Catatan: Pada `syn`, 6 varian LAPIS (`LAPIS-Rule`, `E13-DT/RF/MLP`, `ModelA-DT/RF`) mencatat $\mathrm{TTM} = 1.000{,}0\text{–}1.000{,}1\text{ ms}$, sedangkan `ModelA-MLP` mencatat $2.000{,}0\text{ ms}$. Baseline pasif `None` & `Observe` selalu $M = 0{,}00\%$ (kecuali $0{,}01\%$ derau 2 paket pada `icmp-Observe`). Nilai rinci per varian terdapat pada **Gambar 4.3** dan **Lampiran A**.

![Gambar 4.3 Kinerja Data-Plane: Ketahanan Benign Wire-Max & Mitigasi Lintas 5 Serangan](../eval_results/analysis_pa/fig4_3_mitigation_and_wiremax_benign.png)

**Gambar 4.3** merangkum performa *data-plane* secara konsisten: panel kiri membandingkan kelangsungan trafik sah seluruh **11 engine** pada beban ekstrem `wire-max` (menampilkan `Min SR` vs `Aggregate SR` dari $203$ probe dan kegagalan penyelesaian `benign.json` pada `Snort 3`), sedangkan panel kanan menyajikan *heatmap* mitigasi **10 engine mitigasi aktif × 5 serangan** (`Observe` dan `None` tidak disertakan pada matriks mitigasi karena bersifat pasif).

### 4.6.3 Hasil Uji Skalabilitas dan Batas Kehancuran (`eval_pps_stress` & `eval_breaking_point`)
Pada `eval_pps_stress` (`96` run), di tingkat beban `syn 64k pps`, tiga varian representatif LAPIS (`LAPIS-Rule`, `E13-RF`, `ModelA-RF`) mempertahankan mitigasi **$99{,}94\%$**, $\mathrm{SR}_{\min} = 100{,}0\%$, dan CPU $8{,}49\%\text{–}10{,}74\%$; pada laju puncak `dns 8k` dan `udp 64k`, mitigasi ketiganya mencapai berturut-turut **$99{,}78\%\text{–}99{,}79\%$** dan **$97{,}78\%$**; sementara `Suricata` merosot ke $\mathrm{SR}_{\min} = 36{,}7\%$ (`syn 64k`, $\Delta P_{95} = +337{,}4\text{ ms}$) dan `Snort 3` anjlok ke mitigasi **$43{,}57\%$** ($1{.}063{.}970$ lolos, $\mathrm{SR}_{\min} = 75{,}0\%$, $\Delta P_{95} = +520{,}8\text{ ms}$, HWM puncak $989{,}4\text{ MB}$ di `syn 32k` dan $796{,}7\text{ MB}$ di `syn 64k`). Pada `eval_breaking_point` (`64k–200k pps`), seluruh **28/28 eksekusi LAPIS** meraih **$\mathrm{SR}_{\min} = 100{,}0\%$**, **`0` `softnet_drop`**, kebocoran **`56,4–63,6 PPS`**, dan CPU rata-rata **`6,91%–13,47%`**. Kondisi batas `wire-max` tercantum pada **Tabel 4.9–4.10** serta **Gambar 4.4–4.5**.

| Tabel 4.9 Kinerja Titik Jenuh `wire-max` (`pps=0`, $10\text{ s}$) Seluruh 11 Engine pada `eval_breaking_point` | | | | | | | |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Engine** | **TX / RX (PPS)** | **$R_{\mathrm{L2}}$ / $R_{\mathrm{L1}}$ RX (Mbps)** | **Fwd Leak (PPS)** | **CPU Avg / Peak (%)** | **Softnet Sqz / Drop** | **$\mathrm{SR}_{\min}$ / $\mathrm{SR}_{\mathrm{agg}}$ (%)** | **$P_{95}$ Max (ms) / $t_{\mathrm{cb},P95}$ ($\mu\text{s}$)** |
| **`LAPIS-Rule`** | **742.314 / 752.041** | **361,0 / 505,4** | 59,2 | 29,96 / 42,79 | 21 / 0 | 66,7 / 96,55 (196/203) | 402,1 / 60,4 |
| **`E13-DT`** | 646.335 / 662.221 | 317,9 / 445,0 | 57,9 | **26,73 / 33,15** | 28 / 0 | 66,7 / 98,52 (200/203) | 396,2 / 51,7 |
| **`E13-RF`** | 654.188 / 671.597 | 322,4 / 451,3 | 61,9 | 27,30 / 34,95 | 41 / 0 | 80,0 / 98,03 (199/203) | 437,1 / 43,1 |
| **`E13-MLP`** | 650.315 / 643.843 | 309,0 / 432,7 | 60,7 | 28,97 / 50,54 | 35 / 0 | 96,0 / 98,52 (200/203) | 470,3 / 68,0 |
| **`ModelA-DT`** | 690.985 / 699.247 | 335,6 / 469,9 | 59,2 | 28,00 / 39,67 | 50 / 0 | 96,0 / 97,54 (198/203) | 416,4 / 99,3 |
| **`ModelA-RF`** | 692.447 / 699.293 | 335,7 / 469,9 | 61,0 | 27,82 / 37,63 | 40 / 0 | 98,0 / 99,01 (201/203) | 618,2 / 61,5 |
| **`ModelA-MLP`** | 674.188 / 679.463 | 326,1 / 456,6 | 61,8 | 27,75 / 31,87 | 28 / 0 | **100,0 / 100,0 (203/203)** | 1.056,2 / 42,7 |
| **`nftables`** | 755.538 / 357.230 | 171,5 / 240,1 | 23,7 | 56,65 / 61,50 | 15 / 0 | 66,7 / 84,24 (171/203) | **2.773,4** / – |
| **`None`** | 439.313 / 245.340 | 117,8 / 164,9 | **242.909,4** | 70,36 / 77,67 | **296** / 0 | 86,0 / 90,15 (183/203) | **2.673,3** / – |
| **`Suricata`** | 381.401 / 204.181 | 98,0 / 137,2 | **164.544,1** | **99,84 / 100,0** | **284** / 0 | 80,0 / 84,73 (172/203) | **1.922,0** / – |
| **`Snort 3`** | 364.482 / 191.758 | 92,0 / 128,9 | **171.982,6** | **99,29 / 100,0** | **227** / 0 | *gagal selesai* | *gagal selesai* / – |

| Tabel 4.10 Rincian *Success Rate* (`%`) dan Latensi $P_{95}$ (`ms`) Per-Protokol Benign pada `wire-max` | | | | | | | |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Engine** | **`arp`** (5 req) | **`dns`** (50 req) | **`http`** (25 req) | **`https`** (10 req) | **`icmp`** (10 req) | **`ssh`** (3 req) | **`udp`** (100 req) |
| **`LAPIS-Rule`** | 80,0 (17,7) | 98,0 (8,8) | **100,0 (30,9)** | **100,0 (24,4)** | 80,0 (9,0) | 66,7 (402,1) | 98,0 (7,2) |
| **`E13-DT`** | 100,0 (27,4) | 98,0 (7,7) | **100,0 (33,8)** | **100,0 (37,0)** | 90,0 (19,3) | 66,7 (396,2) | **100,0 (6,1)** |
| **`E13-RF`** | 80,0 (21,1) | 100,0 (8,5) | **100,0 (222,2)** | **100,0 (219,2)** | 90,0 (15,2) | 100,0 (437,1) | 98,0 (7,2) |
| **`E13-MLP`** | 100,0 (15,7) | 96,0 (6,4) | **100,0 (16,5)** | **100,0 (18,9)** | 100,0 (11,5) | 100,0 (470,3) | 99,0 (9,1) |
| **`ModelA-DT`** | 100,0 (19,2) | 98,0 (5,7) | **100,0 (24,6)** | **100,0 (234,3)** | 100,0 (10,9) | 100,0 (416,4) | 96,0 (6,9) |
| **`ModelA-RF`** | 100,0 (16,1) | **100,0 (6,3)** | **100,0 (12,8)** | **100,0 (237,1)** | 100,0 (13,5) | 100,0 (618,2) | 98,0 (7,2) |
| **`ModelA-MLP`** | **100,0 (20,5)** | **100,0 (15,1)** | **100,0 (18,1)** | **100,0 (1.056,2)** | **100,0 (13,9)** | **100,0 (454,0)** | **100,0 (7,3)** |
| **`nftables`** | 80,0 (17,5) | 86,0 (8,4) | 96,0 (**2.773,4**) | 90,0 (**2.085,3**) | 90,0 (10,3) | 66,7 (**2.449,6**) | 80,0 (8,4) |
| **`None`** | 100,0 (33,2) | 86,0 (32,4) | 100,0 (**1.067,3**) | 100,0 (**1.010,1**) | 100,0 (48,8) | 100,0 (**2.673,3**) | 87,0 (24,8) |
| **`Suricata`** | 100,0 (21,1) | 80,0 (148,1) | 96,0 (**1.063,6**) | 100,0 (**1.552,8**) | 90,0 (16,7) | 100,0 (**1.922,0**) | 81,0 (140,8) |

![Gambar 4.4 Skalabilitas Breaking Point: Utilisasi CPU & Kebocoran Paket Seluruh 11 Engine](../eval_results/analysis_pa/fig4_4_breaking_point_curves.png)

**Gambar 4.4** menampilkan kurva skalabilitas `64k pps` hingga `wire-max` untuk seluruh **11 engine** dengan pita rentang *min–max* untuk keluarga `E13` dan `Model A`. Pada panel kiri, ketujuh varian LAPIS menjaga rata-rata CPU tetap landai di **$26{,}7\%\text{–}30{,}0\%$** pada puncak RX $644\text{k–}752\text{k PPS}$, jauh di bawah saturasi penuh $99{,}3\%\text{–}100{,}0\%$ pada `Suricata` dan `Snort 3`. Pada panel kanan, kebocoran paket menuju *node3* seluruh tujuh varian LAPIS bertahan stabil di **`56,4–63,6 PPS`**, kontras dengan kebocoran `164.544–171.983 PPS` akibat kejenuhan `NFQUEUE` pada `Suricata` dan `Snort 3`.

![Gambar 4.5 Efisiensi Memori & Anggaran Callback eBPF Seluruh Varian](../eval_results/analysis_pa/fig4_5_overhead_rss_cbns.png)

**Gambar 4.5** mendemonstrasikan efisiensi sumber daya proses user-space seluruh **10 engine** (`11,2 MB` konstan pada delapan varian eBPF vs $109{,}4\text{ MB}$ `Suricata` dan $989{,}4\text{ MB}$ `Snort 3`), serta anggaran waktu eksekusi *bpf_timer* pada kedelapan varian eBPF ($42{,}7\text{–}99{,}3\text{ }\mu\text{s}$ pada `wire-max`).

### 4.6.4 Hasil Studi Kasus Kausal ARP Flood (`backup_cmp_v6_arp_2nic` vs `eval_cmp_v6`)
Tabel 4.11 membuktikan perubahan keberhasilan probe `arping` dengan biner `build/lapis.bpf.o` yang tidak dimodifikasi sama sekali.

| Tabel 4.11 Dampak Perbaikan *Policy Routing* (`table 123`) terhadap Keberhasilan Probe `arping` | | | | |
| :--- | :---: | :---: | :---: | :---: |
| **Varian** | **Pra-Fix `arping` OK/15** | **Pra-Fix Mitigasi $M$ (%)** | **Pasca-Fix `arping` OK/15** | **Pasca-Fix Mitigasi $M$ (%)** |
| **`LAPIS-Rule`** | 8 / 15 *(53,3%)* | 98,65 | **15 / 15 *(100,0%)*** | **98,64** |
| **`E13-DT`** | 7 / 15 *(46,7%)* | 98,93 | **15 / 15 *(100,0%)*** | **98,83** |
| **`E13-RF`** | 7 / 15 *(46,7%)* | 98,85 | **15 / 15 *(100,0%)*** | **98,83** |
| **`E13-MLP`** | 9 / 15 *(60,0%)* | 98,67 | **15 / 15 *(100,0%)*** | **98,64** |
| **`ModelA-DT`** | 7 / 15 *(46,7%)* | 98,65 | **15 / 15 *(100,0%)*** | **98,65** |
| **`ModelA-RF`** | 11 / 15 *(73,3%)* | 98,82 | **15 / 15 *(100,0%)*** | **98,65** |
| **`ModelA-MLP`** | 8 / 15 *(53,3%)* | 98,65 | **15 / 15 *(100,0%)*** | **98,65** |

### 4.6.5 Hasil Matriks 2: Generalisasi Lintas-Domain & Uji Live Model `academic_resource` (`eval_cmp_acad_v6`, 21 Run)
Untuk mengukur ketahanan model murni `CIC-DDoS2019 + TRex` tanpa campur tangan data latih testbed, ketiga *header* asli [dt_final.h](file:///home/fxz/lapis/academic_resource/models/dt_final.h), [rf_final.h](file:///home/fxz/lapis/academic_resource/models/rf_final.h), dan [mlp_final.h](file:///home/fxz/lapis/academic_resource/models/mlp_final.h) dikompilasi ke dalam [build_acad/lapis.bpf.o](file:///home/fxz/lapis/build_acad/lapis.bpf.o) (lulus `clang-18 -Wall -Wextra -Werror`, paritas C-ke-C `0` mismatch dari `10.000` vektor, serta verifikasi kernel nyata `BPF load PASS`). Kinerja *offline* lintas-domain tercantum pada **Tabel 4.12**, sedangkan hasil eksekusi *live* `21` skenario biasa pada testbed dirangkum pada **Tabel 4.13** dan **Gambar 4.6**.

| Tabel 4.12 Kinerja Klasifikasi C Eksak Model `academic_resource` (`CIC+TRex`): *In-Domain* vs *Cross-Domain* (`3.776` Window Testbed) | | | | | | | |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **Domain Pengujian** | **Model (`academic_resource`)** | **Acc (%)** | **Macro-Prec (%)** | **Macro-Rec (%)** | **Macro-F1 (%)** | **FPR Normal (%)** | **Temuan Kunci Per-Kelas / Matriks Konfusi** |
| **1. *In-Domain* (`CIC+TRex` Split Uji)** | `Acad-DT` (`b-S1::d06`) | **99,99** | 99,99 | **100,00** | **100,00** | 0,015 | Seluruh 6 kelas *recall* $\ge 99{,}99\%$ |
| | `Acad-RF` (`c-S2::d8n3`) | 99,98 | 99,99 | 99,79 | 99,89 | 0,020 | Hanya 4 FP dari `20.142` window Normal |
| | `Acad-MLP` (`a::16`, Q14) | **99,99** | **100,00** | 99,58 | 99,79 | **0,000** | `0` FP pada split uji `CIC+TRex` |
| **2. *Cross-Domain* (`Live Campaign PCAPs`)** | `Acad-DT` (`b-S1::d06`) | 58,55 | 38,81 | 35,22 | 30,07 | 17,70 *(404/2.282)* | **`SYN` 0/420 (`0%`)**; `UDP` 8/324; `DNS` 29/294; `ICMP` 32/192 |
| | `Acad-RF` (`c-S2::d8n3`) | 59,51 | **52,61** | **58,84** | 48,72 | 44,70 *(1.020/2.282)* | `SYN` 413/420, namun **`ICMP` 8/192** (`F1 7,8%`) & `DNS` 84/294 |
| | `Acad-MLP` (`a::16`, Q14) | **59,69** | 44,75 | 57,99 | **48,85** | 43,51 *(993/2.282)* | **`ICMP` 0/192 (`0%`)**; `6` window `SYN` salah ditebak `ICMP` |

| Tabel 4.13 Perbandingan Live Testbed `eval_cmp_acad_v6` (Matriks 2) vs `eval_cmp_v6` (`ModelA-Combined`, 7 Skenario Biasa) | | | | | | |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **Skenario ($N_{\mathrm{off}}$)** | **Mitigasi `Acad` (%)** | **Mitigasi `ModelA-Comb` (%)** | **TTM `Acad` (ms)** | **Benign $\mathrm{SR}_{\min}$** | **FP Drop `Ctrl/Flash`** | **Perbedaan Perilaku Transisi `mode` di Kernel (`lapis-events.jsonl`)** |
| **`control` & `flash`** | – *(0 drop)* | – *(0 drop)* | – | **100,0%** | **0 / 0** | Kedua kelompok tetap stabil `mode = 0` di seluruh jendela |
| **`arp`** (`7.120`) | **98,64** | 98,65 | *(Mode 2)* | **100,0%** | 0 | Sama-sama aktif pada `epoch 4` (`blocks = 64`) |
| **`icmp`** (`23.724`) | **95,81 – 95,94** | 95,82 – 95,97 | 5.000,5–5.000,7 | **100,0%** | 0 | **`Acad`: hilang deteksi dini `0->1`**; lompat langsung **`0->2` via `G4 R_hard` di `epoch 8`** (`pool 1.259–1.483`), keluar dini (`ep. 28–29`) |
| **`syn`** (`96.000`) | **98,49 – 98,53** | 98,40 – 98,49 | **1.000,0** | **100,0%** | 0 | `Acad-MLP` lebih cepat `1.000 ms` vs `2.000 ms`, namun **memicu kelas palsu `ICMP 0->1` di `ep. 2` (`pps=0`)** |
| **`dns-amp`** (`9.600`) | **94,85** | 94,85 | 1.000,0–1.000,1 | **100,0%** | 0 | Penjagaan `g_dns` (`LV_DNSU`) + `G4` langsung aktif di `ep. 1` |
| **`udp`** (`13.180`) | **90,94 – 91,00** | 91,00 | 2.000,0–2.000,1 | **100,0%** | 0 | **`Acad`: hilang `0->1` di `ep. 4`**; lompat `0->2` di `ep. 5` via `R_hard`, lalu **`Acad-DT` keluar prematur ke `mode 1` di `ep. 10`** (vs `ep. 15`) |

![Gambar 4.6 Matriks 2: Pergeseran Domain Model CIC+TRex vs Kompensasi Fail-Safe LAPIS Live](../eval_results/analysis_pa/fig4_6_matriks2_cross_domain_guard.png)

---

## 4.7 Analisis Hasil Eksperimen

### 4.7.1 Kesenjangan Arsitektural Data Plane: XDP vs Netfilter vs IPS User-Space (`NFQUEUE`)
Mengacu pada prinsip rancangan XDP oleh Høiland-Jørgensen dkk. (CoNEXT 2018) [3] dan Brouer & Høiland-Jørgensen (LPC 2018) [4], XDP melakukan penjatuhan paket di *driver hook* sebelum alokasi struktur `sk_buff` terjadi. Pada **Tabel 4.9** dan **Gambar 4.4**:
- **`None`** memproses `sk_buff` penuh melalui jalur bridge/routing sehingga 2 vCPU *node2* jenuh di `245.340 RX PPS` (`70,4%` rata-rata / `77,7%` puncak CPU, `296` *softnet squeeze*), membengkakkan latensi HTTP/HTTPS ke $1{.}010\text{–}1{.}067\text{ ms}$ dan SSH ke $2{.}673\text{ ms}$.
- **`nftables`** menahan laju lolos dengan baik (`23,7 PPS`), tetapi alokasi `sk_buff` dan pemeriksaan aturan Netfilter membatasi penerimaan pada `357.230 RX PPS` (`56,7%–61,5%` CPU), menjatuhkan $\mathrm{SR}_{\mathrm{agg}}$ menjadi $84{,}24\%$ dan melambungkan HTTP $P_{95}$ menjadi **$2{.}773{,}4\text{ ms}$**.
- **`Suricata` & `Snort 3`** di mode `NFQUEUE` membayar *context switch* kernel–*user-space* dua kali dan inspeksi aliran memori tinggi (`Snort 3` HWM mencapai `989,4 MB` di `syn 32k` dan merosot ke $43{,}57\%$ mitigasi di `syn 64k`). Pada `wire-max`, keduanya mengalami saturasi penuh **$99{,}3\%\text{–}100{,}0\%$ CPU** pada hanya `192k–204k RX PPS`, memicu kondisi `fail-open` ([baselines.py](file:///home/fxz/lapis/eval_suite/baselines.py)) serta membocorkan **`164.544–171.983 PPS`** ke target.
- Sebaliknya, ketujuh varian LAPIS memproses **`643.843–752.041 RX PPS`** (`309,0–361,0 Mbps` L2 / `432,7–505,4 Mbps` L1) dengan CPU rata-rata hanya **`26,7%–30,0%`**, **`0` `softnet_drop`**, dan kebocoran stabil **`57,9–61,9 PPS`**. Dengan $\sim 70\%$ kapasitas rata-rata CPU *node2* yang masih tersisa, batas RX tersebut merupakan batas antrean tunggal `virtio_net` (`Combined: 1`) dan kapasitas TX generator `node1`, bukan batas kapasitas CPU kode eBPF LAPIS.

### 4.7.2 Mengapa Kondisi `None` Terlihat Lebih Stabil dari `Snort 3` dan `Suricata` saat Beban Ekstrem?
Anomali di mana `None` memperoleh $\mathrm{SR}_{\min} = 90{,}0\%$ (`syn 64k`) dan $\mathrm{SR}_{\mathrm{agg}} = 90{,}15\%$ (`wire-max`) — lebih baik daripada `Suricata` ($36{,}7\%$ / $84{,}73\%$) maupun `Snort 3` ($75{,}0\%$ / gagal menyelesaikan `benign.json`) — dijelaskan oleh mekanisme *head-of-line blocking* pada `NFQUEUE`. Pada **`None`**, seluruh paket mengalir di jalur *in-kernel* tanpa *context switch*, sehingga meski terhambat antrean FIFO (*latency bloat* $1\text{–}2{,}67\text{ s}$), koneksi sah masih sempat mendapat balasan. Pada **`Suricata`/`Snort 3`**, setiap paket baru — baik flood SYN maupun probe benign — dipaksa mengantre di soket `NFQ` (`4.096` slot) menunggu proses user-space yang sedang *CPU-starved* di $75\%\text{–}100\%$, sehingga probe benign ikut mengalami *timeout* sebelum *verdict* dikembalikan ke kernel.

### 4.7.3 Analisis Model Machine Learning: *Closed-World Bias*, Ablasi *Shortcut Learning*, dan Dampak ke Runtime
Penggabungan hasil **Tabel 4.4–4.7** dan **Gambar 4.1–4.2** dengan data *runtime* mengungkap tiga kesimpulan penting seputar pemodelan ML untuk XDP:
1. **Terbuktinya *Closed-World Bias* pada `Model A` 9-Fitur (Sommer & Paxson, 2010) [24]**:
   Pada dataset statis `CIC-DDoS2019 + TRex`, `ModelA-DT/RF/MLP` menghasilkan angka nyaris sempurna (`Acc 99,48%–99,99%`, `Macro-F1 98,36%–99,95%`, `FPR <= 0,80%`). Namun saat dievaluasi terhadap lalu lintas terukur testbed (`Live Campaign PCAPs`), kinerja jatuh drastis ke `Macro-F1 48,94%–55,68%` dengan **`FPR 60,56%–74,78%`**. Penyebabnya adalah pemakaian fitur laju absolut mentah (`packet_rate`, `byte_rate`, `syn_count`) dalam arsitektur 6-kelas tunggal (*single-head*), sehingga variasi skala antar skenario menggeser batas keputusan (*domain shift*). Penyatuan dalam `Combined Dataset` memulihkan `Macro-F1` ke `89,11%–91,53%`, namun tetap menyisakan `FPR` `1,24%–2,15%` — terburuk pada **`ModelA-MLP` (`2,15%` FPR, `Macro-Prec 83,18%`, `UDP F1 = 71,40%`)**.
2. **Validitas Ablasi Fitur, Ketahanan Verifier, & Konsistensi Keluarga `E13` (Arp dkk., 2022) [25]**:
   Untuk menghilangkan ketergantungan pada artefak pembangkit paket (`shortcut learning`), fitur `F_SZMODE` dan `F_BURST` diablasi (*bobot 0*). Dampaknya terhadap *Multiclass Window Derivation* (`1.968` epoch) sangat kecil: `DT` hanya bergeser $0{,}76\%$ (`95,22%` ke `94,46%` Macro-F1) dan `RF` hanya $0{,}31\%$ (`94,68%` ke `94,37%`), dengan **ketepatan paritas `0` mismatch dari `71.787` evaluasi Q14 `int32`**. Pada uji *Cross-Campaign Holdout (`1001->2002`)*, **`E13-RF` tampil paling tangguh** (`Acc 98,69%`, `Mean F1 88,07%`, `FPR 0,43%`), mengungguli `E13-DT` (`ICMP F1 = 26,67%`) dan `E13-MLP` (`TCP Recall = 23,33%`) karena kekuatan ensembel pohonnya membatasi variansi antar-kampanye. Di sisi *kernel*, seluruh model `Model A` hanya menggunakan $403\text{–}7.139$ *processed instructions* ($<0{,}72\%$ dari batas 1 juta instruksi *verifier* Linux `6.8` pada `-O2` maupun `-O3`, **Tabel 4.6**).
3. **Korelasi Langsung Metrik ML dengan Perilaku Runtime (`eval_cmp_v6` & `wire-max`)**:
   - **Kesamaan Mitigasi & Perlindungan *Mode Controller***: Karena keluaran detektor ML di *timer* masuk ke logika proteksi bersama (`two-window rule`, *hysteresis*, *hard rate floor*, dan *XDP guard*) ([amod.h](file:///home/fxz/lapis/bpf/amod.h)), pada beban nominal seluruh varian `LAPIS-Rule`, `E13-*`, dan `ModelA-*` mencatat `0/390` *false-positive* pada `control` dan `flash`, serta mitigasi serangan seragam (`98,40%–98,83%` SYN/ARP; `94,84%–95,97%` DNS/ICMP).
   - **Mengapa `ModelA-MLP` Salah Memicu Kelas UDP pada Runtime?**: Tingginya `FPR` *offline* `ModelA-MLP` (`2,15%` di *Combined CV* dan `74,78%` di *Live Campaign*) langsung terbukti pada **Tabel 4.7** dan **Gambar 4.2**: `ModelA-MLP` menjadi **satu-satunya varian** dengan **`23/784` (`2,93%`) *cross-class false positive*** — secara keliru memicu kelas `UDP` saat serangan `ICMP` berlangsung — serta hanya mendeteksi `26/39` epoch `ICMP`, melambatkan `TTM` `SYN` ke `2.000 ms`, dan pada `wire-max` kembali memicu `14` jendela palsu `UDP mode=1` (bertepatan dengan lonjakan $P_{95}$ `HTTPS` menjadi **$1.056{,}2\text{ ms}$**).
   - **Mengapa `E13-DT` & `LAPIS-Rule` Terlihat Lebih Rendah `Min SR`-nya dibanding `ModelA-RF/MLP` pada `wire-max`?**: Pemeriksaan per-protokol (**Tabel 4.10**) membuktikan bahwa `E13-DT` mencapai `100%` pada `ARP`, `HTTP` ($33{,}8\text{ ms}$), `HTTPS` ($37{,}0\text{ ms}$), dan `UDP` ($6{,}1\text{ ms}$) — dengan $\mathrm{SR}_{\mathrm{agg}} = 98{,}52\%$ ($200/203$) — dan angka $\mathrm{SR}_{\min} = 66{,}7\%$ semata disebabkan kegagalan **1 dari 3 probe `ssh` ($2/3$)** di jendela singkat $10\text{ s}$ saat `node1` membangkitkan *wire-max flood* paralel (`LAPIS-Rule` bahkan mendorong `tx_pps` 10% lebih tinggi di `node1`, $742\text{k}$ vs $650\text{k PPS}$). Sebaliknya, `ModelA-RF` (`99,01%` $\mathrm{SR}_{\mathrm{agg}}$, `100%` SSH, namun `HTTPS` $237{,}1\text{ ms}$) menunjukkan profil agregat terbaik di antara model Proposal tanpa cacat `cross-class FP`.

### 4.7.4 Analisis Matriks 2: Mengapa Model `academic_resource` yang Gagal di Offline Tetap Memitigasi 91%–99% Saat Live?
Hasil **Tabel 4.12–4.13** dan **Gambar 4.6** menjawab dilema komparasi lintas-dataset (*CIC-DDoS2019 + TRex* vs testbed):
1. **Bukti Nyata *Shortcut & Domain Shift* di Korpus Lama (Arp dkk., 2022) [25]**: Model `Acad-DT/RF/MLP` yang meraih `99,79%–100,00%` Macro-F1 pada korpus `CIC+TRex` langsung merosot ke **`30,07%–48,85%` Macro-F1** pada `Live Campaign PCAPs` (mis. `Acad-DT` mencatat `0/420` deteksi `SYN`, `Acad-MLP` mencatat `0/192` deteksi `ICMP`, dan `FPR Normal` melonjak ke `17,70%–44,70%`). Hal ini sesuai dengan temuan artefak `unique_src_ip_mean = 1,0` pada jendela serangan `CIC-DDoS2019` dan ukuran paket `60 B` konstan pada `TRex` (**Subbab 4.2.2**).
2. **Mekanisme *Fail-Safe* LAPIS Mengompensasi Kegagalan ML**: Ketika ketiga model `academic_resource` dijalankan *live* di `eval_cmp_acad_v6` tanpa `breaking_point`, mitigasi tetap mencapai **`90,94%–98,64%`**, `Benign SR_min = 100,0%`, dan `0` *false-positive drop* pada `control/flash`. Pemeriksaan kode kernel menjelaskan dua lapis pengaman yang **selalu aktif saat `--enforce` menyala** terlepas dari kualitas ML:
   - ***Per-Packet Protocol Guards* & *Hierarchical GCRA Budget* ([pktpath.h](file:///home/fxz/lapis/bpf/pktpath.h#L503-L676), [lapis_cfg.h](file:///home/fxz/lapis/include/lapis_cfg.h#L44-L66))**: Bahkan di `mode = 0 (Normal)`, `g_arp()` membatasi MAC tak dikenal ke pool `L3 = 20 pps`, `g_dns()` membatasi respons DNS tak berpasangan (`LV_DNSU = 20 pps`), dan `pk_budget()` membatasi lalu lintas *unverified* pada level `L1u` (`10–50 pps`), `L2 /24` (`100–1.000 pps`), dan `L3` (`20–1.000 pps`).
   - ***Hard Ceiling* `G4 (R_hard)` & *Floor Guard* `G2` ([timer.h](file:///home/fxz/lapis/bpf/timer.h#L401-L414))**: Ketika kejenuhan pool `L3` menyentuh **`>= 95%` (`pool >= 950`)** atau `a->l4hit > 0`, `G4 R_hard` memaksa `mode` melompat `0 -> 2` (`M_ATTACK`) tanpa menunggu persetujuan ML; sebaliknya `G2 (floor_pps)` (`{200, 200, 500, 300, 100}` pps) serta syarat *2-window streak* menahan ratusan *false alarm* dari `Acad-RF/MLP` agar `control/flash` dan `syn->cls 1` (`epoch 2` pada `Acad-MLP`) tidak menjatuhkan paket sah.
3. **Nilai Nyata Model ML Terlatih Baik (`Matriks 1`)**: Jejak `lapis-events.jsonl` membuktikan bahwa `ModelA-Combined` dan `E13` masih unggul secara perilaku kontroler: pada `icmp` dan `udp`, model terlatih testbed menaikkan **deteksi dini `0 -> 1`** pada `epoch 4–5` sebelum `R_hard` tersentuh, sedangkan seluruh model `academic_resource` melewatkan fase `0 -> 1` dan hanya bereaksi setelah `G4 R_hard` aktif di `epoch 5` (`udp`) / `epoch 8` (`icmp`), lalu keluar lebih dini (`epoch 10` untuk `Acad-DT` di `udp`, `epoch 28–29` untuk `Acad-RF/MLP` di `icmp`).

### 4.7.5 Audit Kausal Kasus ARP & `arping` serta Batasan Arsitektural
Audit pada kode sumber `bpf/pktpath.h` (`mark_mac_known` di baris `322`/`369`, `g_arp` di baris `613–631`), stempel kompilasi `build/lapis.bpf.o`, dan `lapis-events.jsonl` mengkonfirmasi bahwa biner eBPF **tidak diubah** antara uji pra-fix dan pasca-fix (**Tabel 4.11**). Pada pra-fix, lalu lintas TCP *node1* memintas melalui antarmuka selain jalur pengujian sehingga peta `arp_mac` gagal menandai `known == 1` (`f_vs = 0`), menyebabkan paket `arping` berbagi kolam `LV_L3` dengan *ARP flood*. Begitu *policy routing `table 123`* diarahkan melewati `ens21 -> ens18`, penanda `known == 1` aktif dan seluruh **7 varian LAPIS melonjak ke `15/15 (100,0%)` `arping` OK** sambil menahan `98,64%–98,83%` banjir ARP. Namun sebagai keterbatasan desain yang jujur untuk dicatat, *host* baru yang mengirim ARP sebelum pernah menyelesaikan trafik TCP apa pun (`known == 0`) masih tetap berbagi kolam `LV_L3` apabila banjir ARP terjadi secara bersamaan.

### 4.7.6 Evaluasi Validitas Metodologis dan Keterbatasan Lingkungan
1. **Penjelasan `36` `PARTIAL` (`eval_cmp_v6`) & `26` `PARTIAL` (`eval_pps_stress`)**: Terjadi *by design* sesuai logika pada [compare_baselines.py](file:///home/fxz/lapis/eval_suite/compare_baselines.py#L75-L112) karena tidak adanya *PCAP arrival proof* pada skenario `control`/`flash` (tanpa serangan) serta penggunaan mekanisme query/response `dnsmasq` pada profil `dns`. Begitu pula `9` `PARTIAL` pada `eval_cmp_acad_v6` (`control`, `flash`, `dns`), yang pada `dns` seluruhnya mencatat `compare: PASS`.
2. **Penjelasan `16` `FAIL` (`eval_pps_stress`)**: Sebanyak `14/16` kegagalan disebabkan generator `node1` mencapai kejenuhan tepat di bawah batas ketat `offered_matches_plan` (`1,808M–1,885M` vs target `1,920M` pada `syn 64k` dan sedikit di bawah target `dns 4k/8k`), bukan gagalnya mitigasi LAPIS (tetap $99{,}94\%$ di `syn 64k`).
3. **Keterbatasan Virtualisasi VirtIO & Ketiadaan `xdp_bench`**: Karena *node2* berjalan pada `virtio_net` antrean tunggal (`Combined: 1`) dan tidak disertai *microbenchmark* `xdp_bench` terpisah, puncak capaian `752.041 RX PPS` ($505{,}4\text{ Mbps}$ L1) mencerminkan batas atas link virtual testbed, sehingga pengujian skalabilitas multi-core menuju `10 Gbps` memerlukan replikasi *bare-metal* dengan NIC multi-antrean RSS (`ixgbe`/`mlx5`).

---

## Ringkasan Implikasi untuk Bab 5 (Kesimpulan dan Saran)

- **Kesimpulan Utama**: (1) Pada **Matriks 1**, arsitektur eBPF/XDP + kontroler *in-kernel* LAPIS memitigasi seluruh 5 vektor serangan `eval_cmp_v6` hingga `98,64%–98,83%` (ARP), `98,40%–98,51%` (SYN), `94,84%–94,85%` (DNS), `95,82%–95,97%` (ICMP), dan `90,39%–91,02%` (UDP) — serta `99,94%` (`syn 64k`), `99,79%` (`dns 8k`), dan `97,78%` (`udp 64k`) pada `eval_pps_stress` — dengan `0` *false-positive* pada `control`/`flash`, RSS konstan `11,2 MB`, paritas `0` mismatch, kompleksitas *verifier* $<0{,}72\%$ batas `1M` instruksi, dan `bpf_timer` $42{,}7\text{–}99{,}3\text{ }\mu\text{s}$. (2) Pada beban `wire-max`, ketujuh varian LAPIS menangani `644k–752k RX PPS` pada CPU rata-rata $26{,}7\%\text{–}30{,}0\%$ dengan `0` `softnet_drop`, mengungguli `Suricata`/`Snort 3` yang mengalami saturasi `100%` CPU pada `192k–204k RX PPS` (bocor $>164\text{k PPS}$) dan menjaga latensi `HTTPS` jauh lebih rendah dibanding `nftables`. (3) Pada **Matriks 1 + Matriks 2**, model murni `CIC-DDoS2019 + TRex` (`Acad-9F`) runtuh dari `99,79%–100,00%` ke `30,07%–48,85%` Macro-F1 di data testbed karena bias sampling korpus publik, namun di eksekusi *live* (`eval_cmp_acad_v6`) tetap terselamatkan oleh *defense-in-depth* LAPIS (`pk_budget + G4 R_hard + G2 floor`, mitigasi `90,94%–98,64%`, `0` FP drop), sementara **`E13-RF`** dan **`LAPIS-Rule`** memberi keseimbangan terbaik antara generalisasi lintas-kampanye dan deteksi dini sebelum `R_hard`.
- **Saran Pengembangan**: (1) Replikasi pada perangkat keras *bare-metal* dengan NIC multi-antrean RSS (`ixgbe`/`mlx5`) disertai pengukuran `xdp_bench`. (2) Penambahan mekanisme verifikasi *cold-start* ringan untuk host ARP baru yang belum memiliki histori trafik TCP (`known == 0`). (3) Perpanjangan durasi uji *wire-max* menjadi $\ge 30\text{–}60\text{ s}$ guna memperbesar jumlah sampel `ssh`/`arp` agar metrik $\mathrm{SR}_{\min}$ tidak terdistorsi granularitas sampel kecil.

---

## Daftar Pustaka

- [1] S. Bradner and J. McQuaid, "Benchmarking Methodology for Network Interconnect Devices," RFC 2544, IETF, Mar. 1999.
- [2] IETF, "Benchmarking Methodology for Network Security Device Performance," RFC 9411, Mar. 2023.
- [3] T. Høiland-Jørgensen dkk., "The eXpress Data Path," in *Proc. ACM CoNEXT*, 2018.
- [4] J. D. Brouer and T. Høiland-Jørgensen, "XDP: challenges and future work," *Linux Plumbers Conference (LPC)*, 2018.
- [5] J. Jung, B. Krishnamurthy, and M. Rabinovich, "Flash Crowds and Denial of Service Attacks," in *Proc. WWW*, 2002.
- [6] IETF, "TCP SYN Flooding Attacks and Common Mitigations," RFC 4987.
- [7] IETF, "Transmission Control Protocol (TCP)," RFC 9293.
- [8] M. Mikityanskiy, "bpf: Add helpers to issue and check SYN cookies in XDP," Linux Kernel Commit `33bf9885040c399cf6a95bd33216644126728e14`, 2022.
- [9] IETF, "Preventing Use of Recursive Nameservers in Reflector Attacks," RFC 5358 (BCP 140).
- [10] C. Rossow, "Amplification Hell," in *Proc. NDSS*, 2014.
- [11] IETF, "Measures for Making DNS More Resilient against Forged Answers," RFC 5452, §9.1.
- [12] IETF, "Internet Control Message Protocol (ICMP)," RFC 792.
- [13] IETF, "Protecting the Router Control Plane," RFC 6192.
- [14] IETF, "srTCM and trTCM," RFC 2697 dan RFC 2698.
- [15] IETF, "UDP Usage Guidelines," RFC 8085 (BCP 145).
- [16] A. Metwally dkk., "Space-Saving," in *Proc. ICDT*, 2005.
- [17] IETF, "Ethernet Address Resolution Protocol (ARP)," RFC 826.
- [18] IETF, "IPv4 Address Conflict Detection," RFC 5227.
- [19] Cisco Systems, "Dynamic ARP Inspection (DAI)," *Cisco Configuration Guide* (default 15 pps pada port tak tepercaya).
- [20] I. Sharafaldin dkk., "CIC-DDoS2019," in *Proc. IEEE ICCST*, 2019.
- [21] J. Zhang dkk., "NN int32 in-kernel dengan eBPF," in *Proc. DSN*, 2024.
- [22] N. Anand dkk., "eBPF dengan ML (DT dan RF)," 2023; dan `emlearn` (https://emlearn.org).
- [23] J. Gallego-Madrid dkk., "MLP dengan eBPF," 2024.
- [24] R. Sommer and V. Paxson, "Outside the Closed World: On Using Machine Learning for Network Intrusion Detection," in *Proc. IEEE S&P*, 2010, pp. 305–316.
- [25] D. Arp dkk., "Dos and Don'ts of Machine Learning in Computer Security," in *Proc. USENIX Security Symp.*, 2022.

---

## Daftar Lampiran

Data mentah lengkap **263 eksekusi pengujian** tersedia pada dokumen terpisah [appendix_tables.md](file:///home/fxz/lapis/eval_results/analysis_pa/appendix_tables.md):
- **Lampiran A**: Tabel Lengkap 84 Run Kampanye `eval_cmp_v6` *(Matriks 1)*
- **Lampiran B**: Tabel Lengkap 96 Run Kampanye `eval_pps_stress` *(Matriks 1)*
- **Lampiran C**: Tabel Lengkap 55 Run Kampanye `eval_breaking_point` *(Matriks 1)*
- **Lampiran D**: Tabel Lengkap 7 Run Pra- vs Pasca-Perbaikan Studi Kasus ARP (`backup_cmp_v6_arp_2nic` vs `eval_cmp_v6`)
- **Lampiran E**: Tabel Lengkap 21 Run Matriks 2 `eval_cmp_acad_v6` (Model `academic_resource` CIC+TRex Live & Transisi `mode`)

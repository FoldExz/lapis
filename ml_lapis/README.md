# Model E13 LAPIS

## Dataset format 5

Bank format 5 dilatih dari split train dan dikalibrasi pada benign validation serta fixture worst-case. Evaluasi holdout dibuka setelah bank dibekukan. Mode live tetap memakai LAPIS-R saat observer format 5 belum menyediakan snapshot lengkap.
[Kontrak E13](../docs/E13-FEATURE-CONTRACT.md) · [Audit dan artefak Chat 2](DATASET-REPORT.md)

```bash
python3 ml_lapis/generate_scale_invariant_dataset.py
python3 ml_lapis/validate_e13_dataset.py
python3 ml_lapis/train_and_export.py
```

Perintah terakhir memeriksa matriks biner split train. Opsi `--split validation`
dan `--split holdout` memilih split lain secara eksplisit.

`make ml-lapis` melatih DT, RF, dan MLP Q14 untuk kelima kelas, mengekspor bank ke `models/`, lalu menguji paritas Python/C. Gunakan `make test KERN_TEST_RUNNER='sudo -n'` untuk menguji vektor yang sama dengan BPF. Laporan sintetis tersimpan di [metrics_e13_format5.json](results/metrics_e13_format5.json). Opsi `E13_BASELINE_JSON` pada Make menerima salinan bank format 3 untuk pembanding.

## Pipeline historis

Pipeline ini mengekstrak fitur E13 dari PCAP dan telemetri kernel. Model DT,
RF, dan MLP Q14 dilatih per kelas ARP, ICMP, TCP, UDP, dan DNS. Ekspor ke
`ml_lapis/results/legacy/models.h` menghasilkan model C berbasis integer. Uji paritas
membandingkan prediksi C dan Python sebelum uji verifier Linux 6.8.

---

## 1. Landasan Standar RFC, Paper Akademik, & Arsitektur Anti-DDoS Enterprise

1. **Dekomposisi Per-Kelas Protokol (`C_ARP..C_DNS`) & Bukti Pra-Aksi (*Pre-Action Invariance*)**:
   - **RFC 826 & Dynamic ARP Inspection (DAI)**: Pelacakan pasangan MAC–IP dan *rate* permintaan/balasan ARP (`C_ARP = 0`).
   - **RFC 792 & RFC 1122**: Validasi pasangan transaksi *ICMP Echo Request/Reply* dan *rate* tipe pesan ICMP (`C_ICMP = 1`).
   - **RFC 9293 §3.5 & RFC 4987**: Pelacakan *passive 3-way handshake* TCP dan mitigasi *SYN flood* (`C_TCP = 2`). Sesuai kontrak pra-aksi ([spesifikasi E13](../docs/ARSITEKTUR-DUAL-MODE-DAN-ADAPTIVE-ML.md#10-kontrak-vektor-bukti-e13-abi-10)), fitur `enc[F_VS]` pada `C_TCP` dikunci `0` karena rasio keberhasilan SYN bergantung pada intervensi *challenge* (`XDP_TX`).
   - **RFC 4787**: Pelacakan asosiasi 5-*tuple* UDP yang diinisiasi dari dalam (*inside-out*) dan pemisahan *reflection ports* (`C_UDP = 3`).
   - **RFC 1035 & RFC 5452**: Pencocokan ID transaksi + *canonical question* 132-byte (`struct dnsq_key`) secara atomik untuk mendeteksi respons amplifikasi DNS tanpa *query* (`C_DNS = 4`).
2. **Struktur Data *Streaming Sketch* In-Kernel**:
   - **Flajolet et al. (AOFA 2007), *HyperLogLog***: Estimator kardinalitas sumber unik (`HLL_M = 1024`, $p=10$) dengan *linear counting fallback* (`bpf/ln_tab.h`) untuk fitur `F_UNIQ` dan `F_NEWSRC` ($|U_t \cup U_{t-1}| - |U_{t-1}|$).
   - **Metwally, Agrawal, & El Abbadi (ICDT 2005), *Space-Saving***: Ringkasan *heavy-hitter* per-CPU (`32 sets x 4 ways`) yang digabung pada `PH_HH` untuk fitur konsentrasi sumber `F_TOP1` dan `F_TOP8`.
3. **Metodologi Evaluasi ML Keamanan & *Anti-Shortcut Learning***:
   - **Sommer & Paxson (IEEE S&P 2010), *"Outside the Closed World"*** & **Arp et al. (USENIX Security 2022), *"Dos and Don'ts of Machine Learning in Computer Security"***:
     - Pemisahan grup skenario dengan `StratifiedGroupKFold` dan pengujian lintas-kampanye (*cross-campaign holdout*) untuk mencegah *temporal leakage*.
     - **Ablasi Fitur Generator (`F_SZMODE` indeks 9 & `F_BURST` indeks 10)**: Model produksi dilatih dan diekspor dengan mengablasikan `F_SZMODE` dan `F_BURST` sehingga keputusan model di kernel **100% invarian** terhadap artefak ukuran paket maupun pola *sub-interval burst* generator trafik.
     - **Invariansi Pra-Aksi (`F_DROP` indeks 13)**: Rasio *drop* disimpan di `raw[13]` untuk audit tetapi selalu `0` pada `enc[13]` agar model tidak mengalami *feedback loop* saat mode `enforce` aktif.
4. **Kuantisasi *Fixed-Point* Q14 untuk Verifier eBPF**:
   - **Zhang et al. (2021) / Su et al. (2024)**: Bobot dan bias MLP dikuantisasi ke bilangan bulat *fixed-point* Q14 (`>> 14`) menggunakan akumulator `__s64`, tanpa instruksi `float`/`double` dan tanpa pemanggilan fungsi di luar batas *stack* 512 byte eBPF.

---

## 2. Daftar Berkas di `ml_lapis/`

- `pcap_to_e13.py`:
  - Mengekstrak dataset E13 (`dataset_e13_full.csv` dan `dataset_e13_ablated.csv`) dari direktori kampanye (`runs-new-1001`, `runs-new-2002`, `runs-supp-1001`, `runs-supp-2002`) dengan memvalidasi kedatangan paket serangan aktual pada `lapis/ingress.pcap` serta merekonstruksi jendela kalibrasi dari `calibrate/ingress.pcap` + `calibrate/egress.pcap`.
  - Mendukung mode **rekonstruksi PCAP murni (`--from-pcap ingress.pcap [--egress-pcap egress.pcap]`)** yang mensimulasikan *state machine* S0–S3 + `bpf_timer` LAPIS ABI 10 secara *offline* langsung dari file `.pcap`.
- `train_and_export.py`:
  - Melatih 15 model biner (5 kelas $\times$ 3 keluarga: `sel=1 DT`, `sel=2 RF`, `sel=3 Quantized MLP`), mengevaluasi *5-fold StratifiedGroupKFold*, *Cross-Campaign Holdout*, serta derivasi multikelas 6-kelas tingkat jendela.
  - Mengekspor `models/models.h` (`LAPIS_MODELS_READY 1`, `lapis_predict(cls, sel, x)`).
- `verify_parity_and_kernel.py`:
  - Membandingkan prediksi C dengan Python pada vektor E13 dan memeriksa invariansi terhadap fitur generator yang diablasi.

---

## Menjalankan pipeline

```bash
# Latih dan verifikasi bank format 5
make ml-lapis

# Reproduksi jalur format lama:
python3 ml_lapis/pcap_to_e13.py
python3 ml_lapis/train_and_export.py --csv ml_lapis/data/dataset_e13_full.csv

# Rekonstruksi E13 murni dari file PCAP tunggal/berpasangan:
python3 ml_lapis/pcap_to_e13.py \
  --from-pcap runs-new-1001/lapis-1001-syn-r1/lapis/ingress.pcap \
  --egress-pcap runs-new-1001/lapis-1001-syn-r1/lapis/egress.pcap \
  --pcap-cls 2

# Kompilasi eBPF & jalankan seluruh pengujian kernel dengan model terpasang:
make all
sudo ./build/loader --load-only build/lapis.bpf.o
sudo ./build/kern_test build/lapis.test.bpf.o

# Menjalankan daemon LAPIS dengan pilihan model (r | dt | rf | mlp | prop-dt | prop-rf | prop-mlp):
sudo ./build/lapis_run build/lapis.bpf.o ens18 ens20 run.jsonl --enforce --require-native --model rf
```


# LAPIS ABI 8 — Pipeline 1 (`ml_lapis/`): PCAP & Telemetry $\rightarrow$ E13 Dataset $\rightarrow$ In-Kernel Models (`models/models.h`)

Pipeline resmi **LAPIS ABI 8 (`LAPIS-M`)** yang mengubah rekaman `.pcap` (`ingress.pcap` + `egress.pcap`) dan telemetri kernel (`lapis-events.jsonl`) menjadi dataset **Evidence Vector E13 (`enc[0..12]`, `u16` $\in [0, 32767]$)** per kelas protokol (`C_ARP=0`, `C_ICMP=1`, `C_TCP=2`, `C_UDP=3`, `C_DNS=4`), melatih 3 keluarga model (`DT`, `RF`, `Quantized Q14 MLP`), mengekspor kode C bebas-*floating-point* ke `/home/fxz/lapis/models/models.h`, serta memverifikasi paritas numerik C-vs-Python 100% dan kompilasi eBPF Linux 6.8.

---

## 1. Landasan Standar RFC, Paper Akademik, & Arsitektur Anti-DDoS Enterprise

1. **Dekomposisi Per-Kelas Protokol (`C_ARP..C_DNS`) & Bukti Pra-Aksi (*Pre-Action Invariance*)**:
   - **RFC 826 & Dynamic ARP Inspection (DAI)**: Pelacakan pasangan MAC–IP dan *rate* permintaan/balasan ARP (`C_ARP = 0`).
   - **RFC 792 & RFC 1122**: Validasi pasangan transaksi *ICMP Echo Request/Reply* dan *rate* tipe pesan ICMP (`C_ICMP = 1`).
   - **RFC 9293 §3.5 & RFC 4987**: Pelacakan *passive 3-way handshake* TCP dan mitigasi *SYN flood* (`C_TCP = 2`). Sesuai kontrak `G2` (`docs/E-KONTRAK.md`), fitur `enc[F_VS]` pada `C_TCP` dikunci `0` karena rasio keberhasilan SYN bergantung pada intervensi *challenge* (`XDP_TX`).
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
  - Mengekstrak dataset E13 (`dataset_e13_full.csv` dan `dataset_e13_ablated.csv`) dari direktori kampanye (`runs-20261113-100937`, `runs-20261113-063550`) dengan memvalidasi kedatangan paket serangan aktual pada `lapis/ingress.pcap` serta merekonstruksi jendela kalibrasi dari `calibrate/ingress.pcap` + `calibrate/egress.pcap`.
  - Mendukung mode **rekonstruksi PCAP murni (`--from-pcap ingress.pcap [--egress-pcap egress.pcap]`)** yang mensimulasikan *state machine* S0–S3 + `bpf_timer` LAPIS ABI 8 secara *offline* langsung dari file `.pcap`.
- `train_and_export.py`:
  - Melatih 15 model biner (5 kelas $\times$ 3 keluarga: `sel=1 DT`, `sel=2 RF`, `sel=3 Quantized MLP`), mengevaluasi *5-fold StratifiedGroupKFold*, *Cross-Campaign Holdout*, serta derivasi multikelas 6-kelas tingkat jendela (`docs/Rancangan-Sistem-LAPIS.md` §7.8).
  - Mengekspor `/home/fxz/lapis/models/models.h` (`LAPIS_MODELS_READY 1`, `lapis_predict(cls, sel, x)`).
- `verify_parity_and_kernel.py`:
  - Mengompilasi *harness* C terhadap `/home/fxz/lapis/models/models.h` dan menguji seluruh baris dataset E13 (71.787 evaluasi) untuk memastikan **0 selisih prediksi (100% paritas C-vs-Python)** dan **100% invariansi ablasi generator**.

---

## 3. Cara Menjalankan Pipeline 1

```bash
# Jalankan seluruh Pipeline 1 (Ekstraksi E13 -> Training -> Export models/models.h -> Verifikasi Paritas C)
make ml-lapis

# Atau jalankan per tahap:
python3 ml_lapis/pcap_to_e13.py
python3 ml_lapis/train_and_export.py
python3 ml_lapis/verify_parity_and_kernel.py

# Rekonstruksi E13 murni dari file PCAP tunggal/berpasangan:
python3 ml_lapis/pcap_to_e13.py \
  --from-pcap runs-20261113-100937/lapis-1001-syn-r1/lapis/ingress.pcap \
  --egress-pcap runs-20261113-100937/lapis-1001-syn-r1/lapis/egress.pcap \
  --pcap-cls 2

# Kompilasi eBPF & jalankan seluruh pengujian kernel dengan model terpasang:
make all
sudo ./build/loader --load-only build/lapis.bpf.o
sudo ./build/kern_test build/lapis.test.bpf.o

# Menjalankan daemon LAPIS dengan pilihan model (r | dt | rf | mlp):
sudo ./build/lapis_run build/lapis.bpf.o ens19 ens20 run.jsonl --enforce --require-native --model rf
```


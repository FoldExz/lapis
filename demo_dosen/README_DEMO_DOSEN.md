# Paket Data Demo Dosen — LAPIS (XDP/eBPF DDoS Mitigation)

## Demo live dari Node 2

LAPIS memasang pemeriksaan XDP pada dua interface di jalur menuju server.
**Observe** menghitung keputusan deteksi dan menampilkan trafik. **Enforce**
menerapkan kebijakan mitigasi. Operator bisa mengubah kebijakan per protokol,
memeriksa perbedaannya, dan menguji perubahan dengan timer rollback.

Periksa layanan yang sedang berjalan dari SSH Node 2.

```bash
cd ~/lapis
python3 -m demo_dosen.live_demo --check
```

Untuk memakai konsol yang mengelola proses, kosongkan port WebUI 8080, port
exporter 9108, dan soket control plane dengan menghentikan proses yang
sebelumnya kamu jalankan secara manual di terminalnya. Jalankan orkestrator
dari direktori repo.

```bash
cd ~/lapis
sudo python3 -m demo_dosen.live_demo
```

Akun login WebUI:
- **Username:** `admin`
- **Password:** `admin`

Konsol secara otomatis mengelola pembersihan socket/proses lama dan menyiapkan file autentikasi. Opsi
`--seconds 30` memendekkan demo saat latihan. Konsol memakai Grafana
dan Prometheus yang sudah berjalan di Windows. Tambahkan
`--windows-ssh USER@HOST` untuk menyalakan layanan Windows bernama
`Grafana` dan `Prometheus` jika keduanya terdaftar sebagai service dan
akun SSH boleh menjalankannya.

Konsol baru mencetak tautan Grafana Live dan membuka prompt `lapis-demo>`
setelah permintaan HTTP Node 1 ke Node 3 menaikkan counter XDP di Prometheus.
Jika HTTP berhasil tetapi counter diam, periksa attachment dan pastikan
exporter membaca file log sesi daemon saat ini.

| Perintah | Hasil |
|---|---|
| `start [detik]` | **Jalankan LIVE serangan multi-attack 10 menit (5 vektor serentak wire-max >200 kpps)** dari Node 1 + probe transaksi sah 7 protokol paralel. Durasi default 600 detik (10 menit), atau bisa ditentukan misal `start 30` atau `start 60`. Menampilkan live throughput, XDP drop rate, fwd rate, dan CPU Node 2 secara real-time di terminal. |
| `http [detik]` | Kirim permintaan HTTP normal sah dari Node 1 ke Node 3 (default 30 detik). |
| `results` | Tampilkan ringkasan metrik dari pengujian live terakhir serta tabel komparasi benchmark 10 menit terhadap 11 engine (LAPIS vs Suricata, Snort 3, nftables). |
| `status` | Periksa attachment XDP, jalur HTTP, WebUI, dan target Live Prometheus. |
| `training` | Latih ulang PC-DT, PC-RF, dan PC-MLP dari dataset E13 yang sudah ada, lalu deploy objek bpf baru ke kernel. |
| `training-dt` | Latih ulang PC-DT saja dan reload ke kernel. |
| `quit` | Hentikan seluruh proses Node 2 yang dimulai oleh konsol. |

### Yang bisa ditunjukkan ke dosen

1. **Interfaces.** Tunjukkan pasangan Outside dan Inside serta mode XDP yang
   terpasang. Coba **Detach** lalu attach lagi sebelum menjalankan `start`.
2. **Overview → Live.** Jalankan `start` dan tunjukkan Received dan Passed.
   Tunjukkan **History** atau tautan **Grafana Live** yang dicetak konsol. Tautan
   itu memilih sumber `lapis-node2` pada dashboard Windows.
3. **Policy → Per protocol.** Jalankan `training-dt`, buka laporan
   `comparison.json`, lalu pilih **PC-DT** untuk salah satu protokol.
   Klik **Save draft**, buka **Review**, lalu **Apply temporarily**. Verifikasi
   layanan dan pilih **Confirm and save** atau **Roll back now**. Jika waktu
   habis, LAPIS memulihkan kebijakan sebelumnya.
4. **UDP services** dan **Blocklist.** Tunjukkan registrasi port UDP, entri
   blokir, dan status deteksi di Overview. Demo HTTP normal terutama
   memperlihatkan paket yang lolos.

Training membandingkan prediksi C lama dan baru pada baris E13 yang sama.
Laporan mencatat jumlah perubahan pada seluruh dataset dan holdout, bersama
hash model. Pipeline memeriksa paritas C dan Python, lalu menguji apakah kernel
bisa memuat objek baru dalam standby. Setelah itu konsol mengganti objek pada
daemon demo dan mengembalikan pasangan interface serta mode XDP. Pergantian objek
menimbulkan jeda attachment singkat. Simpan atau batalkan draf di Review
sebelum training. Artefak dan log sesi tersimpan di `build/demo/`.

Folder ini berisi **khusus** data ringkasan dan metrik penting untuk presentasi/demo ke dosen (tanpa PCAP atau log mentah gigabyte), mencakup 3 bagian:

1. **`01_ml_training/`** — Hasil pelatihan, Cross-Validation, Holdout (`1001 -> 2002`), Challenge Set (`3003`), dan Paritas Kernel C vs Python.
2. **`02_eval_suite_407_runs/`** — Hasil pengujian terstandar 15 jam (`407` run lintas Step 1–5 + Soak 600s).
3. **`03_multi_attack_10m/`** — Hasil uji ketahanan terbaru **5 serangan acak serentak (ARP + ICMP + TCP + UDP + DNS Amp)** dengan rotasi IP acak (`0,3–1,8s`) & *morph epoch* acak (`5–10s`) selama **10 menit per engine** (`11` engine, plus uji validasi `60s` pada `lapis-r`).

File gabungan JSON ringkas: [`demo_master_summary.json`](./demo_master_summary.json)

---

## Ringkasan 1 — Pelatihan & Validasi ML (`01_ml_training/`)

* **Model Produksi LAPIS E13** (`ml_lapis/metrics_e13.json`, `cv_sweep_and_eval.json`, `parity_report_e13.json`):
  * Dataset training observasi: `13.170` baris per-kelas (`1.762` epoch tersinkronisasi); Holdout lintas kampanye `seed 1001 -> 2002`: `1.027` epoch tersinkronisasi.
  * Evaluasi multikelas (`ablated_e13_production`, tanpa fitur artefak `F_SZMODE`/`F_BURST`):
    * **Training/In-domain (`1.762` epoch):** `DT Macro-F1 = 99,94%` (`FPR = 0,0%`), `RF Macro-F1 = 99,89%` (`FPR = 0,0%`), `MLP Macro-F1 = 99,89%` (`FPR = 0,40%`).
    * **Holdout `seed 2002` (`1.027` epoch):** `DT`, `RF`, dan `MLP` semuanya mencapai **`Accuracy = 99,90%`**, **`Macro-F1 = 99,92%`**, **`FPR = 0,0%`**, **`ADR = 99,88%`**.
  * **Paritas Kernel C vs Python (`parity_report_e13.json`):** `0` mismatch dari seluruh evaluasi paritas.
* **Model Proposal 9-Fitur** (`ml_proposal/metrics_9feat_proposal.json`, `cv_sweep_and_eval.json`):
  * 5-Fold Group CV (`seed 1001`, `1.802` window): `RF Macro-F1 = 98,92%` (`FPR = 1,51%`), `DT = 96,17%` (`FPR = 22,64%`), `MLP = 91,33%` (`FPR = 22,64%`).
  * Cross-campaign holdout (`1.540` latih / `1.531` uji): `DT Macro-F1 = 100,0%`, `RF = 99,91%`, `MLP = 98,48%`.

---

## Ringkasan 2 — Evaluasi 407 Run (`02_eval_suite_407_runs/`)

File lengkap: [`all_steps_eval_complete.json`](./02_eval_suite_407_runs/all_steps_eval_complete.json) (`407` run total):
* `step1_compare`: `156` run (`13` skenario × `12` engine)
* `step2_sweep_pps`: `90` run (`syn`, `udp`, `dns` × `1k..64k PPS`)
* `step3_sweep_window`: `42` run (`syn`, `udp` × `500/1000/2000 ms` × `7` selector)
* `step4_sweep_netem`: `8` run (`baseline`, `regional`, `cross_continent`, `severe_wan` pada `RF` & `Prop-RF`)
* `step5_breaking_point`: `110` run (`syn`, `udp` × `64k..wire-max` × `11` engine)
* `step5_soak_600s`: `1` run (uji stabilitas 600s `lapis-rf`)

---

## Ringkasan 3 — Pengujian Multi-Attack 5 Vektor Acak 10 Menit × 11 Engine (`03_multi_attack_10m/`)

Sumber rinci: [`multi5_summary.md`](./03_multi_attack_10m/multi5_summary.md) & [`mitigation_analysis.json`](./03_multi_attack_10m/mitigation_analysis.json)

| Engine | Mitigasi vs RX Node 2 | Mitigasi Non-ARP vs RX | XDP Forward Mitigasi | N2 Fwd PPS | N2 CPU Avg/Peak | N3 CPU% | RSS (MB) | Benign Min SR | Classes ATK (A/I/T/U/D) |
|---|---:|---:|---:|---:|---|---:|---:|---:|---|
| `lapis-dt` | **99,89%** | **99,85%** | **99,88%** | **252,1** | 19,15% / 54,92% | 4,90% | 11,2 | 91,3% | 2/2/2/2/2 |
| `lapis-mlp` | **99,87%** | **99,83%** | **99,87%** | 307,6 | 20,38% / 58,59% | **4,63%** | 11,2 | 91,3% | 2/2/2/2/2 |
| `lapis-prop-mlp` | **99,84%** | **99,78%** | **99,83%** | 373,9 | 20,06% / 58,00% | 4,86% | 11,2 | **95,7%** | 2/2/2/2/2 |
| `lapis-prop-dt` | **99,83%** | **99,78%** | **99,82%** | 374,3 | 20,19% / 55,21% | 4,94% | 11,2 | 87,0% | 2/2/2/2/2 |
| `lapis-rf` | **99,78%** | **99,71%** | **99,76%** | 450,5 | 19,48% / 54,08% | 5,43% | 11,2 | **95,7%** | **2/2/2/2/2** (`605/605` tiap kelas) |
| `lapis-r` | **99,74%** | **99,65%** | **99,72%** | 466,7 | **18,49%** / 59,59% | 5,17% | 11,2 | **98,9%** | 2/2/2/2/2 |
| `lapis-prop-rf` | **99,73%** | **99,65%** | **99,72%** | 453,8 | 18,52% / 55,10% | 5,22% | 11,2 | 91,3% | 2/2/2/2/2 |
| `nftables` | **74,65%** | **65,92%** | - | 18.807,4 | 49,73% / 81,99% | 36,66% | - | 68,9% | - |
| `suricata` | **48,07%** | **31,12%** | - | 38.324,0 | 91,24% / 100,0% | 56,92% | 86,5 | 60,0% | - |
| `snort3` | **34,88%** | **12,09%** | - | 42.985,7 | 96,35% / 100,0% | 64,98% | 794,2 | 65,2% | - |
| `none` | **28,45%** | **4,31%** | - | 40.127,7 | 53,68% / 80,39% | 48,68% | - | 77,8% | - |

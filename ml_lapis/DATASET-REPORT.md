# Serah-terima dataset E13 format 5

Dataset sintetis seed `521957` memuat 39.000 jendela offered berdurasi satu detik. Kelima kelas memakai masing-masing satu target biner dengan matriks 13 kolom Q14. Slot aktif `{2,3,6,7,8,11,12}` mengikuti rumus kontrak. Slot `{0,1,4,5,9,10}` bernilai nol. Matriks hanya mengambil `enc[0..12]`. PPS dan label berada di metadata. [Kontrak E13](../docs/E13-FEATURE-CONTRACT.md)

## Temuan audit pipeline

| Jalur | Temuan | Penanganan |
| --- | --- | --- |
| `pcap_to_e13.py` | CSV dan rekonstruksi timer membawa semantik legacy. Slot `F_VS` memakai fraksi SYN untuk TCP dan estimasi verifikasi kebijakan pada kelas lain. CSV juga kurang bukti offered dan histori snapshot yang diperlukan. | Pertahankan ekstraktor untuk reproduksi historis. Korpus format 5 dibangun dari kontrak counter offered. |
| `train_and_export.py` | Mask enam slot pada CSV legacy saja tidak mengubah definisi fitur. Evaluasi lama mengelompokkan seed dan dapat mengekspor bank format 3. | Perintah default membentuk matriks biner dari satu split format 5 yang eksplisit, dengan validasi SHA-256 dan rumus Q14. `--csv` memilih jalur historis. |
| Generator dan validator lama | Generator memakai encoding legacy. Audit mengharuskan semua positif mencapai `M_ATTACK` pada Hard Safety Gate. | Label mengikuti jadwal episode. Fixture cap mencakup benign yang membuka cap dan positif yang tetap dibatasi cap. |

## Statistik per kelas

Setiap sel menunjukkan jumlah `NORMAL` / `ATTACK`.

| Kelas | Train | Validation | Holdout | Total |
| --- | ---: | ---: | ---: | ---: |
| `C_ARP` | 1.800 / 1.800 | 900 / 900 | 1.200 / 1.200 | 7.800 |
| `C_ICMP` | 1.800 / 1.800 | 900 / 900 | 1.200 / 1.200 | 7.800 |
| `C_TCP` | 1.800 / 1.800 | 900 / 900 | 1.200 / 1.200 | 7.800 |
| `C_UDP` | 1.800 / 1.800 | 900 / 900 | 1.200 / 1.200 | 7.800 |
| `C_DNS` | 1.800 / 1.800 | 900 / 900 | 1.200 / 1.200 | 7.800 |

Pembagian train, validation, dan holdout memakai 300, 150, dan 200 grup induk. Audit menemukan nol irisan grup, trace, site sintetis, rate, snapshot baseline, dan generasi kapasitas. Setiap kelas juga memiliki satu workload yang hanya muncul di holdout. Rentang korpus mencakup tepat 500 hingga 10.000.000 pps, dengan kedua titik ujung di holdout. Setiap kelas dan label mendapat jumlah yang sama di masing-masing dari sepuluh bin log pada tiap split.

Setiap jendela induk dan kelas memasangkan satu `NORMAL` dengan satu `ATTACK` pada PPS yang identik. Dengan distribusi empiris yang sama, Pearson `r = 0` dan ROC AUC dari PPS saja `= 0,5` pada setiap kelas dan split. Audit juga menemukan nol vektor model identik dengan label bertentangan. Split berdasarkan konteks yang menaungi beberapa jendela mengikuti prinsip evaluasi ML dalam penelitian Arp dkk. [USENIX Security 2022](https://www.usenix.org/conference/usenixsecurity22/presentation/arp)

| Skenario `NORMAL` | Jendela korpus | Kondisi yang diaudit |
| --- | ---: | --- |
| TCP bulk | 246 | 100 kpps hingga 10 Mpps pada profil sintetis, 95–99,5% verified |
| QUIC sibuk | 474 | 85–95% verified, banyak sumber, frame besar |
| Game server UDP | 468 | 85–95% verified, banyak sumber, frame besar |
| DNS resolver sibuk | 528 | 98–99,8% transaksi dengan bukti konteks yang cocok |
| Flash crowd | 2.820 | 3×–10× baseline beku, maksimal 5% offered unmatched |
| NAT bersama | 2.838 | Minimal 40% paket dari sumber teratas, maksimal 5% offered unmatched |

DNS menggunakan strata match alamat dan port, ID, serta question dari transaksi terbuka sesuai RFC 5452 §9.1. TCP SYN awal yang valid tidak menambah `U` karena paket pembuka tidak memerlukan state pendahulu. Strata QUIC Initial, Retry, dan migrasi menyertakan simulasi bagian offered yang memerlukan bukti konteks. Persentase di tabel ditetapkan sebagai parameter simulasi. [RFC 5452 §9.1](https://www.rfc-editor.org/rfc/rfc5452.html#section-9.1), [RFC 9293 §3.5](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.5), [RFC 9000 §8–9](https://www.rfc-editor.org/rfc/rfc9000.html#section-8)

Korpus mencakup SYN, ACK, dan RST flood, UDP amplification dan reflection, DNS unmatched, ICMP flood, serta ARP spoof dan flood sebagai counter sintetis. Ada 4.668 jendela positif low-rate pulse, 4.620 pool exhaustion, dan 2.700 jendela kelas positif pada episode multi-vector. Pulse bergantian ON dan OFF di atas trafik normal aktif. Dua trace dengan fase berlawanan menjaga pasangan PPS serta seluruh turunan dalam grup yang sama.

## Golden fixture dan cakupan

- 100 fixture skala mencakup lima kelas, lima PPS dari 1 kpps hingga 10 Mpps, serta empat kombinasi scaling baseline dan kapasitas. Jika seluruh counter, sejarah EWMA, dan kapasitas diskalakan bersama, ketujuh fitur aktif identik bit demi bit. Jika salah satu referensi ditahan, perbedaan hanya muncul pada slot yang bergantung pada referensi itu.
- 92 fixture worst-case benign mencakup kondisi di bawah kapasitas dan overload unverified. Flash crowd diuji pada 3×, 5×, dan 10× baseline. Fixture TCP 1 Mpps memodelkan 10 Gb/s dengan frame L2 rata-rata 1.226 byte dan biaya wire 24 byte per frame. Fixture TCP 10 Mpps menguji skala secara terpisah.
- Lima pasangan pre-action mengubah kebijakan, challenge, budget efektif, dan telemetri masked di luar input. Encoding tetap identik dan slot event 13 diharapkan nol. Sepuluh fixture tambahan membawa input simulasi Hard Safety Gate di luar matriks.
- 65 kasus batas mencakup 55 abstensi yang diharapkan, termasuk `P = 0/127`, mixed epoch, observasi state hilang, dan kapasitas nol. `P = 128` dan aritmetika yang melampaui pembilang 64-bit tetap menghasilkan encoding.
- 25 jendela golden menunjukkan timeline pulse ON/OFF. Satu fixture ambiguitas merekam dua episode TCP dengan SYN awal sah dan observasi yang identik. Fixture tersebut berada di luar korpus pelatihan.

Observer ini menghasilkan counter sintetis dengan asumsi bukti lengkap. Parser, TTL, rekonstruksi lintas jendela, eviction, estimator heavy hitter, dan bukti transaksi dari trace dua arah membutuhkan pengujian tersendiri. IPv6 berada di luar E13. Fragmen, DNS TCP fallback, serta trafik ICMP dan UDP yang memerlukan konteks tambahan tercatat sebagai gap pada manifest. Verifikasi live 10 Gb/s dan 10 Mpps, skor shadow, FPR, dan paritas C/BPF berada di luar bukti dataset ini. Holdout berisi 200 grup induk secara keseluruhan, di bawah kebutuhan 2.995 unit independen per strata untuk batas FPR kontrak dengan nol kejadian. [Kontrak E13](../docs/E13-FEATURE-CONTRACT.md), [RFC 9411 §4](https://www.rfc-editor.org/rfc/rfc9411.html#section-4)

## Artefak untuk Chat 3

- [Manifest dan SHA-256](data/e13_format5/manifest.json).
- [Train](data/e13_format5/train.jsonl.gz), [validation](data/e13_format5/validation.jsonl.gz), dan [holdout](data/e13_format5/holdout.jsonl.gz).
- [Golden vectors](data/e13_format5/golden_vectors.json) dan [laporan audit JSON](results/dataset_e13_scale_invariant_report.json).
- [Encoder referensi](e13_format5.py) dan [pembaca matriks per kelas](train_and_export.py).

```bash
python3 ml_lapis/generate_scale_invariant_dataset.py
python3 ml_lapis/validate_e13_dataset.py
python3 ml_lapis/train_and_export.py
python3 ml_lapis/train_and_export.py --split validation
```

`load_format5_training_data(directory, split)` mengembalikan `(X, y, parent_groups)` per indeks kelas. Gunakan `train` untuk fitting dan `validation` untuk kalibrasi. Buka `holdout` setelah ambang dan aturan abstain dibekukan. Berkas JSONL mempertahankan urutan jendela, ID trace, strata, counter, histori, kapasitas, dan bukti cakupan untuk evaluasi per episode.

Gunakan `scenario` untuk memilih strata jendela. Field `workload` mengidentifikasi trafik latar pada kedua label.

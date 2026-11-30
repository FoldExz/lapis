# Evaluasi LAPIS v3 pada benchmark campuran

## Status

ABI 12 dapat menjalankan observer skema 5 dan scorer ARP gateway pada fixture kernel. Belum ada bank skema 5 dari PCAP testbed yang memenuhi gerbang train dan kalibrasi, pilot holdout dengan skor live yang cocok dengan replay, atau kampanye 600 detik yang baru. Hasil fixture menguji jalur eksekusi dan verdict LAPIS-R. Hasil itu belum mengukur kinerja layanan atau kualitas deteksi pada testbed.

Tiga koleksi benign lanjutan membuktikan capture pre-verdict dua arah pada XDP native dan replay observer skema 5. Audit 97 jendela benign menemukan dua jendela layak pada cutoff satu paket. Arsip positif memuat 249.792 frame stimulus yang diverifikasi dari PCAP, dengan nol jendela positif yang dapat dipasangkan dengan event skema 5 dan reverse RX. Jadwal draf 39 slot lulus periksa struktur. [Laporan kesiapan dan bukti mentah](lapis-v3-evaluation/resume-20261129/READINESS.md).

Pengujian lanjutan memverifikasi capture fentry benign pada LAPIS observer, none, nftables, Suricata, dan Snort3. Audit dataset terbaru memiliki 3 dari 129 jendela benign layak dan nol positif. Validator v2 mengikat PCAP dan artefak efektif ke jadwal 39 slot. Jumlah pasangan campuran 600 detik yang lolos tetap nol. [Validitas dan kondisi gerbang](lapis-v3-evaluation/evidence-closure-20261129/VALIDITY.md).

## Audit benchmark 17 November 2026

Log kampanye mencatat sebelas arm, masing-masing satu kali. Tabel memakai urutan log. Laju RX dan TX node 2 adalah agregat interface dari ringkasan historis. Angka dibulatkan ke paket per detik. Seed lengkap, drop, probe per layanan, dan SHA-256 berkas mentah tersedia pada audit JSON. [Log kampanye](../demo_dosen/03_multi_attack_10m/bench.log), [audit JSON](lapis-v3-evaluation/historical-audit.json).

| Arm | Selector efektif | TX raw node 1 | RX node 2 | TX interface dalam | Timing layanan valid |
| --- | ---: | ---: | ---: | ---: | --- |
| none | — | 136.635 | 56.081 | 40.128 | Tidak |
| lapis-r | 0 | 177.838 | 178.640 | 467 | Tidak |
| lapis-dt | 1 | 227.938 | 228.191 | 252 | Ya |
| lapis-rf | 2 | 202.534 | 203.185 | 450 | Ya |
| lapis-mlp | 3 | 243.611 | 244.243 | 308 | Ya |
| lapis-prop-dt | 4 | 228.115 | 228.448 | 374 | Ya |
| lapis-prop-rf | 5 | 170.463 | 171.302 | 454 | Ya |
| lapis-prop-mlp | 6 | 232.381 | 232.766 | 374 | Ya |
| nftables | — | 140.016 | 74.181 | 18.807 | Tidak |
| suricata | — | 122.910 | 73.774 | 38.324 | Tidak |
| snort3 | — | 117.237 | 66.010 | 42.986 | Tidak |

### Mode model dan versi

Ketujuh arm LAPIS historis mencatat ABI 8, XDP native di kedua interface, dan `enforce=1`. Setiap arm mempunyai 3.050 window valid dengan selector yang tercantum pada tabel. Selector 1–3 adalah E13 DT, RF, dan MLP yang dipakai pada jalur keputusan. Selector 4–6 adalah LAPIS+A. Marker `enc[14]` historis bernilai 0. Arsip tidak memuat bank model atau hash objek yang dimuat. Arm eksternal dan kontrol tercatat pada log kampanye, sementara arsip tidak menyimpan status attachment atau konfigurasi ruleset yang dapat diverifikasi. [Event DT](../demo_dosen/03_multi_attack_10m/runs/multi5-max-lapis-dt/lapis-events.jsonl), [audit JSON](lapis-v3-evaluation/historical-audit.json).

Pada kode saat ini, E13 format 5 mencatat prediksi shadow di `enc[15]` dan memilih LAPIS-R untuk keputusan. Log ABI 12 sekarang mencatat selector yang dikonfigurasi untuk tiap kelas. Pemeriksaan menggabungkan selector tersebut dengan selector efektif setiap window dan bukti skor aktual. Arm yang meminta E13 format 5 tetapi tidak menghasilkan prediksi shadow gagal validasi. Arm LAPIS+A memerlukan binary dengan dukungan proposal aktif. [Keputusan timer](../bpf/timer.h), [konfigurasi startup](../user/lapis_run.c), [profil build](../Makefile).

Checkpoint `b03c060` pada hari yang sama menyimpan calon versi historis generator dengan SHA-256 `c2548bc75061e64eb5013b4a277e92a803637750d26dd693508a1142f0e125ca`. SHA-256 file saat ini adalah `6965081a9025a9b9f23338dd8007e4804240e20602c25f525a07473a24f6767c`. Arsip tidak memuat hash file yang dieksekusi di node 1. Dokumentasi historis menyebut campuran ARP, ICMP, TCP, UDP, dan DNS. Log generator merekam profil efektif, seed, jumlah kiriman, dan perubahan jadwal. Tidak ada rekaman pacing aktual per kelas. [Ringkasan demo](../demo_dosen/README_DEMO_DOSEN.md), [audit JSON](lapis-v3-evaluation/historical-audit.json).

### Durasi, layanan, dan loss

- Generator mencatat 600,0000–600,0896 detik dan nol send error raw. Mode laju tercatat `target_pps=0` pada semua arm. RX node 2 bervariasi antara 56.081 dan 244.243 paket/detik. Sebelas seed berbeda dan tidak ada replikasi. Perbedaan hasil antar-arm mencakup perbedaan beban yang tiba.
- Checkpoint `b03c060` membatasi job probe ke 90 detik. Sebelas job arsip cocok dengan batas itu. Log probe mencatat 90,08–92,79 detik dan 3.488 operasi per arm. Jam dinding node 1 menempatkan akhir probe sekitar 88,6–91,3 detik setelah snapshot awal generator. Hubungan ini hanya menempatkan log pada host yang sama. Arsip tidak mengikat fase ke clock node 2 atau node 3.
- Job mencatat delapan sumber benign, pola `burst`, skala 1, dan layanan ARP, ICMP, DNS, HTTP, HTTPS, SSH, serta UDP. Checkpoint node 3 mendefinisikan UDP echo, DNS dengan EDNS, HTTP, dan HTTPS bila sertifikat disediakan. Versi daemon, argv layanan efektif, sumber konfigurasi baseline eksternal, dan hash konfigurasi tidak tercatat. Audit menghitung ulang success rate, p95/p99 transaksi sukses, dan laju byte respons sukses dari log operasi. Angka ini hanya mencakup job probe sekitar 90 detik.
- Node 2 menyimpan 597–601 sampel berindeks tanpa timestamp akhir atau panjang masing-masing bucket. Pemantauan historis memakai tidur sekitar satu detik. Jumlah sampel tidak membuktikan durasi sustain, warmup, recovery, atau keselarasan jam antarnode. Arsip mencatat nol `softnet_drops` dan 97,5–139,2 juta `rx_dropped` pada interface luar arm LAPIS. Posisi kehilangan dan hubungannya dengan verdict belum dapat ditentukan dari counter agregat itu. Arsip tidak memiliki capture pre-verdict dua arah yang terikat ke kampanye ini.

Harness saat ini menghapus batas probe 90 detik, menyediakan seed per ulangan, dan mengambil delta statistik layanan node 3. Ia tetap memulai probe dan generator dengan jeda tetap, menyimpan indeks sampel tanpa timestamp ini, dan merangkum sampel dengan pemotongan dua ujung. Pengaturan `--resume` historis mengandalkan keberadaan catatan TX. Perubahan tersebut belum cukup untuk membuktikan overlap layanan 600 detik atau pasangan beban datang. [Harness saat ini](../eval_suite/multi_attack_bench.py).

## Bukti ARP dan gerbang pilot

Pilot benign yang sudah ada mencatat observer skema 4 pada tiga node, XDP generic, dan mode observe. Dari 17 epoch yang diperbandingkan, replay mencocokkan 317 paket ingress, 318 paket arah balik dan 135 pasangan UDP echo dengan nol selisih. Tidak ada reply ARP yang cocok dengan binding. Dari 38 event ARP skema 4 yang tersimpan, 35 tidak memiliki paket ingress. Tiga lainnya mencatat 1, 2, dan 11 paket. Pilot ini tidak memberi bukti skema 5 atau skor live. Audit dari arsip lama juga mencatat nol epoch benign ARP yang lolos minimum prototipe 32 paket. [Riwayat pilot](../ml_lapis/v3/README.md#benchmark-campuran-600-detik), [hasil replay dan hash input](lapis-v3-evaluation/replay-evidence.json).

Bank lokal 32 pohon memakai PCAP sintetis. Training offline lulus pada data tersebut. Fixture kernel memeriksa verdict LAPIS-R. Replay PCAP fixture skema 5 mencocokkan 10 pasangan kelas dan arah dengan nol selisih, termasuk satu reply ARP sesuai binding. Sampel sintetis dan pilot skema 4 tidak memenuhi input kampanye. [Log kernel lokal](lapis-v3-evaluation/kernel-local.log), [hasil replay fixture](lapis-v3-evaluation/replay-evidence.json).

Uji kernel terakhir lulus 57 pemeriksaan. Benchmark fixture memberi skor pada 128 dari 128 epoch shadow. Rerata fase `PH_DECIDE` tercatat 4,43 µs pada LAPIS-R, 11,32 µs dengan observer, dan 12,82 µs dengan scorer. Pengukuran memakai satu CPU observer dengan dua paket ARP per epoch. Hasil tersebut berlaku untuk fixture ini. [Log kernel lokal](lapis-v3-evaluation/kernel-local.log).

Jalankan `shadow_arp.py audit` pada manifest train dan kalibrasi untuk menghitung jendela layak dan alasan abstain per sesi dan label. Trainer membutuhkan paling sedikit 16 jendela layak per label pada masing-masing split, serta observasi benign dari dua sesi train untuk baseline. Gunakan asal data `provenance: "testbed"` pada manifest pembangunan dan holdout. Bekukan SHA-256 bank di `bank_sha256` sebelum holdout. Pemeriksa pilot menolak kampanye yang dipakai saat pengembangan dan PCAP yang dipakai ulang. Pemeriksa juga mencocokkan event aturan LAPIS-R dengan observer, termasuk generasi, mode, history ARP, alasan abstain, 14 nilai Q14, margin Q10, dan mode shadow. [Pemeriksa replay](../ml_lapis/v3/shadow_arp.py), [panduan manifest](../ml_lapis/v3/README.md#bank-dari-pcap-dan-pilot).

Perekam testbed menggolongkan tcpdump ingress lokal ketika XDP terpasang sebagai pasca-XDP. Koleksi benign lanjutan mengambil PCAP pada entri program XDP di kedua interface. Dataset masih perlu pasangan PCAP Ethernet dan event skema 5 dari sesi train dan kalibrasi independen. Sertakan label kedatangan yang teramati serta bukti clock dan loss. Holdout memerlukan event inline ABI 12 dengan `--v3-shadow --model r` dan bank yang dibekukan. Hasil replay perlu mengandung skor ARP dan nol selisih untuk epoch yang dapat diperbandingkan. Scope klaim deteksi tetap ARP gateway. [Pemeriksaan titik capture untuk perekam lama](../testbed/node2/node2_recorder.py#L210) · [Bukti capture fentry](lapis-v3-evaluation/resume-20261129/READINESS.md#capture-dan-audit-arp-gateway).

## Validasi rekaman kampanye

`v3_campaign_evidence.py` mengolah artefak rekaman lokal. Plan memuat tiga seed berbeda atau lebih, seluruh 13 arm, `order_seed`, dan urutan `[seed, arm]` dari fungsi `schedule`. Rangkaian tiga arm LAPIS-R mengukur biaya observer terhadap LAPIS-R dan biaya scorer terhadap observer. Arm lain dipasangkan terhadap LAPIS-R pada seed yang sama.

Bekukan plan sebelum pengukuran. Field `frozen` memuat `source`, `collector`, `generator`, dan `service_config` sebagai referensi artefak `{"path": ..., "sha256": ...}`. Simpan revisi sumber, konfigurasi efektif, versi alat, dan perintah pada artefak ini. Setiap entri `arms` memuat `mode` dan referensi `artifacts` untuk binary, aturan, konfigurasi, dan model yang relevan. Arm LAPIS mencatat dua mode attachment pada `xdp`. Ketiga arm LAPIS-R memakai `xdp`, artefak `bpf_object`, dan `daemon` yang sama. Arm v3 menyertakan artefak `bank` dan `pilot_parity`.

Nilai `mode` LAPIS adalah `lapis-r`, `model-enforcement`, atau `e13-format5-shadow`. Arm v3 memakai `lapis-r` karena skor v3 hanya dicatat pada observer.

Plan menetapkan `warmup_s`, `recovery_s`, `max_phase_overrun_ns`, `max_sample_ns`, `max_arrival_gap_ns`, `max_clock_bound_ns`, dan `offered_relative_tolerance` berdasarkan metode koleksi dan pilot. Batas gap kedatangan berlaku pada rangkaian sampel sustain tanpa paket yang tiba. Tetapkan `services`, gap observasi per layanan pada `max_service_gap_ns[service]`, serta jumlah transaksi yang dijadwalkan pada `transaction_counts[seed][phase][service]`. Pemeriksa menilai gap jadwal dan gap dispatch dari tepi awal hingga akhir fase.

Satu manifest percobaan mencatat `plan_sha256`, `slot` urutan berbasis nol, `seed`, `arm`, `frozen_sha256`, dan `arm_sha256`. Simpan `warmup_start_ns`, `sustain_start_ns`, `sustain_end_ns`, dan `recovery_end_ns` dari clock monotonic node 2. Referensi `evidence` menunjuk artefak berikut dengan SHA-256.

- `samples` berupa JSONL dengan `start_ns` dan `end_ns` aktual. Setiap sampel memuat `arrival` berisi paket dan byte per kelas pada titik pre-verdict, counter forwarded, drop NIC dan softnet, CPU, `observations_lost` serta `counter_resets`. Sampel berturut-turut harus mencakup keseluruhan setiap fase. Lihat nama field pada pemeriksa.
- `clock` memuat `start_ns`, `end_ns`, dan `bound_ns`. Simpan pembacaan clock mentah sebagai referensi tambahan.
- `transactions` berupa JSONL dengan `id`, `service`, `scheduled_ns`, `start_ns`, `end_ns`, `outcome`, `response_bytes`, dan `latency_ns`. Gunakan hasil `success`, `failure`, atau `missed` untuk setiap operasi terjadwal. `start_ns` adalah waktu dispatch aktual, dengan nilai `null` untuk `missed`. Gunakan nol byte dan latensi untuk operasi yang tidak sempat didispatch. Normalisasikan waktu ke clock node 2 dan simpan log asal. Goodput dihitung dari byte respons sukses yang selesai dalam fase. p95/p99 memakai latensi transaksi sukses dari kohort terjadwal. Waktu recovery menunjukkan kapan operasi yang dijadwalkan pada fase recovery pertama kali sukses.
- `events` memuat JSONL LAPIS asli. Baseline eksternal menyertakan `engine_status` dengan `engine`, `mode`, dan `confirmed`, disertai log yang mendukung konfirmasi. `labels` memuat interval ARP yang telah divalidasi dengan `start_ns`, `end_ns` dan label 0 atau 1. FPR dan FNR hanya memakai window lengkap di dalam interval berlabel. Abstain v3 pada window positif dihitung sebagai miss. Waktu deteksi memakai akhir window alarm dan menandai interval yang terpotong atau sudah berstatus alarm saat onset.

Berikan manifest percobaan dalam urutan koleksi dan simpan semua percobaan, termasuk yang gagal. Pemeriksa memilih referensi pertama yang valid dan percobaan arm pertama yang memenuhi toleransi laju paket dan byte per kelas. Ia melaporkan selisih setiap pasangan, jumlah pasangan, rerata, dan simpangan baku. Laporan berstatus lengkap setelah semua pasangan lolos. [Pemeriksa kampanye](../eval_suite/v3_campaign_evidence.py).

```sh
python3 eval_suite/audit_multi_attack_archive.py demo_dosen/03_multi_attack_10m
python3 ml_lapis/v3/shadow_arp.py audit train-plan.json
python3 -m unittest discover -s tests -p test_v3_evidence.py -v
python3 eval_suite/v3_campaign_evidence.py campaign-plan.json attempt-*.json
```

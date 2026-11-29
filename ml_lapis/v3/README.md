# LAPIS v3. Evaluasi 14 fitur dari PCAP

Dua jalur eksperimen menjawab pertanyaan berbeda. `train_and_eval_v3.py` memakai counter sintetis untuk menguji rumus dan perilaku pada skenario terkontrol. `evaluate_pcap_v3.py` memakai tangkapan dua arah dari testbed untuk mengukur perilaku model pada paket yang benar-benar melintasi jaringan. Rentang pada generator merupakan asumsi simulasi. Nama workload seperti `tcp_bulk_10g` menyatakan skenario yang dimaksud. Nama tersebut tidak menetapkan distribusi empiris atau kapasitas perangkat.

## Acuan pengukuran dan keputusan desain

| Fitur | Dasar rancangan | Bukti yang diperlukan dari testbed |
| --- | --- | --- |
| `BASE_EXC`, `UBASE_EXC`, `OPEN_EXC` | Penyimpangan dari baseline lokal. Palo Alto mendokumentasikan ambang agregat dan per perangkat. FortiGate mendokumentasikan anomali dan ambang per tipe trafik. Cloudflare membangun profil dari trafik teramati. | Baseline per protokol, laju paket dan koneksi yang terukur, serta benign burst pada beberapa sesi. |
| `POOL_PRESS` | Rasio beban non-established terhadap anggaran L3 nominal. Anggaran adalah parameter LAPIS. | Konfigurasi `l3_rate` yang terekam. Ukur utilisasi map dan kehilangan paket secara terpisah. |
| `MALFORM`, `UNVR_EXC`, `HS_FAIL` | Bukti struktur atau progres protokol. TCP, DNS, ICMP dan ARP punya aturan yang berbeda. Progres UDP bergantung pada layanan dan observasi arah balik. | PCAP dua arah, validasi transaksi yang cocok dan paket yang tak bisa dipastikan konteksnya. Ukur perbedaan antara replay dan observer kernel. |
| `SZ_TVD`, `PORT_ANOM` | Perubahan campuran ukuran frame dan sebaran port. Keduanya hipotesis statistik. | Uji trafik normal dengan MTU, aplikasi dan penggunaan port yang beragam. Laporkan ablasi per fitur. |
| `CHURN_EXC`, `SPRAY_EXC`, `UNV_CONC` | Perubahan sumber dan konsentrasi trafik. Penghitungan berbasis sketch membutuhkan pembanding eksak. | Bandingkan estimasi dengan hitungan sumber dan top-8 eksak. Sertakan NAT bersama dan pergantian klien sah. |
| `SUB_BURST`, `ACCEL` | Perubahan distribusi waktu dalam dan antarjendela. Durasi satu detik dan pembagian 16 interval adalah pilihan LAPIS. | Timestamp capture, galat jam dan kehilangan capture. Uji sensitivitas ukuran jendela terhadap waktu deteksi dan alarm salah. |

Spesifikasi protokol menetapkan arti bukti, misalnya pembentukan koneksi TCP dan atribut pencocokan respons DNS. Ukur frekuensi kegagalan, churn, burst dan rasio dalam workload yang menjadi sasaran. Panduan UDP NAT memberi konteks pemetaan dan filtering. Ia tidak menetapkan kapan aplikasi UDP dianggap terverifikasi oleh LAPIS. [TCP RFC 9293 §3.5](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.5), [DNS RFC 5452 §9.1](https://www.rfc-editor.org/rfc/rfc5452.html#section-9.1), [ICMP RFC 792](https://www.rfc-editor.org/rfc/rfc792.html), [ARP RFC 826](https://www.rfc-editor.org/rfc/rfc826.html), [UDP NAT RFC 4787 §4–5](https://www.rfc-editor.org/rfc/rfc4787.html#section-4).

Dokumentasi vendor mendukung pemisahan baseline trafik, ruang lingkup layanan dan ambang tindakan. Nilai ambang vendor berlaku untuk produk dan konfigurasi masing-masing. LAPIS perlu mengukur ambangnya sendiri pada capture kalibrasi. [Palo Alto Classified Versus Aggregate DoS Protection](https://docs.paloaltonetworks.com/ngfw/administration/zone-protection-and-dos-protection/zone-defense/dos-protection-profiles-and-policy-rules/classified-versus-aggregate-protection), [FortiOS DoS Policy](https://docs.fortinet.com/document/fortigate/7.6.7/administration-guide/771644/dos-policy), [Cloudflare Adaptive DDoS Protection](https://developers.cloudflare.com/ddos-protection/managed-rulesets/adaptive-protection/).

Linux memeriksa akses paket dan map melalui verifier. C yang berjalan di host menguji aritmetika. Verifikasi kernel membutuhkan objek LAPIS yang berhasil dimuat, uji program melalui libbpf dan setidaknya satu uji attachment dan observasi pada driver yang ditargetkan. Untuk state per CPU, verifikasi kepemilikan bank, penggabungan antar-CPU, serta snapshot yang konsisten saat epoch berganti. [Verifier Linux 6.8](https://docs.kernel.org/6.8/bpf/verifier.html), [BPF per-CPU hash maps](https://docs.kernel.org/6.8/bpf/map_hash.html), [XDP RX metadata](https://docs.kernel.org/networking/xdp-rx-metadata.html).

## Reproduksi evaluasi offline

Jalankan dari akar repo. Pilihan arm berikut memakai capture yang tersedia dan memisahkan kampanye menurut seed. Pipeline menilai enam keluarga v3 dan bank Mono-GBDT sintetis yang sudah dibekukan pada jendela holdout yang sama.

```bash
cc -O2 -Wall -Wextra -Werror -shared -fPIC ml_lapis/v3/v3_ref.c -o /tmp/lapis-v3-reference.so
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 python3 ml_lapis/v3/evaluate_pcap_v3.py \
  --train runs-new-1001 runs-supp-1001 \
  --calibration runs-new-2002 runs-supp-2002 \
  --holdout eval_results_v2/compare_v2 runs-challenge-3003 \
  --arms control flash benign_crowd benign_imperfect arp icmp syn udp dns \
         udpslow single_arp single_icmp single_syn chal_dns_ramp \
  --bank models/models_v3.json \
  --host-reference /tmp/lapis-v3-reference.so \
  --out ml_lapis/v3/results_pcap_v3.json
```

Pipeline memeriksa manifest capture pasif, SHA-256 untuk kedua arah, capture drops, bukti paket stimulus tiba, dan galat jam. Pemisahan kampanye terjadi sebelum pelatihan. Seed dan hash PCAP yang muncul pada lebih dari satu split ditolak. Label positif mensyaratkan irisan dengan bagian jadwal stimulus yang masih pasti setelah memperhitungkan galat jam. Label negatif mensyaratkan jendela tanpa kemungkinan stimulus. Jendela ambigu tetap memajukan state replay dan tidak ikut dihitung dalam metrik.

Hasil berlaku pada arm dan lingkungan yang direkam. Detektor membaca kelas protokol yang tidak kosong. Skor waktu transisi diukur sejak jendela positif pertama yang dapat dinilai. Jendela dalam satu run berkorelasi, sehingga laporkan juga hasil per run. Perbedaan distribusi dan sesi merupakan bagian dari validasi eksternal. [Arp dkk., USENIX Security 2022](https://www.usenix.org/conference/usenixsecurity22/presentation/arp).

### Hasil pertama

Tiga belas sesi lolos di masing-masing split. Holdout berisi 411 jendela waktu, dengan 221 jendela kelas berlabel positif dan 735 negatif. Sesi DNS 4004 tidak memiliki bukti kedatangan stimulus, sehingga dikeluarkan. Holdout DNS yang masuk berasal dari sesi 3003.

| Pembanding | Positif dalam mode ATTACK | Negatif dalam mode ATTACK |
| --- | ---: | ---: |
| Referensi aturan Python v3 | 172/221 | 27/735 |
| Mono-GBDT dilatih dengan counter sintetis | 172/221 | 29/735 |
| Mono-GBDT dilatih dengan PCAP | 172/221 | 29/735 |
| Monotone-MLP dilatih dengan PCAP | 169/221 | 29/735 |

Pada Mono-GBDT dari PCAP, 27 dari 29 negatif dalam mode ATTACK terjadi setelah stimulus dan dua berada di sela stimulus. Empat sesi kontrol menyumbang 561 jendela kelas negatif dengan nol mode ATTACK. Semua 25 jendela positif `udpslow` tetap NORMAL. Perbandingan dengan aturan Python belum menunjukkan tambahan deteksi pada titik operasi ini. Pada Mono-GBDT dari PCAP, Python dan C host cocok pada 2.055 jendela kelas, termasuk yang tidak diberi label. [Laporan terperinci](results_pcap_v3.json).

`PcapV3Extractor` masih merupakan observer referensi offline. Ia memakai konfigurasi kapasitas dan port bawaan, TTL dan state yang disederhanakan, serta hanya memproses paket yang didukung parser. Hasil ini belum menguji batas map, eviction, sampling kernel, perubahan kebijakan, atau apakah verdict LAPIS melindungi transaksi server. Perlu uji paritas observasi antara PCAP, counter kernel dan fitur pada timestamp yang selaras sebelum menafsirkan skor sebagai performa dataplane.

## Benchmark campuran 600 detik

Arsip `demo_dosen/03_multi_attack_10m` menyimpan ringkasan, event LAPIS dan statistik layanan. Contoh arm RF berjalan 600 detik dan event start memakai ABI 8. Tidak ada pasangan PCAP di direktori benchmark 10 menit yang tersedia. Pemeriksaan 768 manifest dengan pasangan tangkapan menemukan durasi ingress terpanjang 37,60 detik. Event ABI 8 juga tidak menyediakan observasi mentah 14 fitur v3. Hasil tersebut dapat dipakai sebagai arsip perilaku arm historis.

Percobaan build ABI 12 pada Linux 6.8.0-151 dengan Clang 18 berhenti karena jalur pengumpul dan penggabung heavy hitter mengakses `SS_SETS`, `SS_WAYS`, dan `ss_bank.e` yang hanya tersedia untuk layout lama. Struktur ABI 12 menyediakan `ways` dan `neg`. Inference `v3_mode_step_ws()` belum dipanggil oleh dataplane. Selector runtime v3 ditolak agar hasil arm tidak teratribusi keliru. Build yang menguji v3 memerlukan observer ingress dan egress, publikasi snapshot pada batas epoch, validasi cakupan, dan inferensi yang dapat dibuktikan melalui log kelas.

Untuk menguji kualitas setara E13 di testbed, gunakan sesi berpasangan dengan durasi 600 detik, profil trafik identik per pasangan dan beberapa seed independen. Bekukan versi model, konfigurasi, dan batas lulus sebelum melihat hasil. Rekam warmup, sustain, recovery, beban yang benar-benar tiba, mode deteksi, verdict, CPU, drop di NIC, serta keberhasilan dan latensi transaksi per layanan di node 3. Jalankan E13 dan v3 dengan mode yang benar-benar tercatat. E13 format 5 yang bekerja di shadow tidak bisa dibandingkan sebagai arm penegakan. Audit dulu mode aktual kedua arm. Metode ini mengadaptasi definisi profil beban dan pelaporan RFC 9411 untuk LAPIS. [RFC 9411 §4.3.4 dan §6](https://www.rfc-editor.org/rfc/rfc9411.html#section-4.3.4).

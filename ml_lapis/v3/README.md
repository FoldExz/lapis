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

ABI 12 mempertahankan Space-Saving untuk LAPIS-R dan menyediakan observer awal untuk testbed inline. Bangun dengan `make ABI=12 PROFILE=demo all`, lalu tambahkan `--v3-observe --window-ms 1000 --model r` pada invokasi `lapis_run` di node 2. Opsi ini disimpan sebagai `v3_observe=1` pada konfigurasi ABI 12. Untuk menonaktifkannya, pakai konfigurasi ABI 12 dengan `v3_observe=0` pada peluncuran tanpa opsi tersebut. [Rancangan integrasi](../../docs/LAPIS-V3-INTEGRATION-DESIGN.md).

Event `v3_capture` skema 5 mencatat counter sebelum admission pada kedua arah, per kelas dan epoch. Event memakai ring buffer kernel tersendiri. `capture_drops` menghitung kegagalan reservasi ring v3. `quality` adalah bitmask (`1` loss atau riwayat belum lengkap, `2` writer masih aktif, `4` generasi bercampur, `8` batas jendela tidak sah, `16` lookup bank gagal, `32` bukti sumber tidak lengkap). Jendela yang ditolak oleh timer LAPIS-R dapat tidak menghasilkan event. Kumpulkan kelima kelas per epoch dan catat gap. `quality=0` berarti tidak ditemukan kegagalan pada akuntansi ini. Kelengkapan transaksi dan visibilitas capture eksternal tetap perlu diperiksa.

Observer DNS mencocokkan tuple, ID, dan pertanyaan lengkap. Observer TCP mencocokkan tuple dan kedua nomor sequence dari SYN-ACK server dan ACK klien. Observer echo ICMP mencocokkan alamat, ID, dan sequence. Ketiganya menerima satu penyelesaian per token yang tersimpan, hanya pada generasi yang sama dan dalam lima detik. Lookup miss, termasuk akibat eviction, tetap `unknown`. ACK yang berhasil dicocokkan belum membuktikan klasifikasi seluruh aliran TCP. SYN-ACK dengan payload dan error ICMP belum tercakup. [RFC 5452 §9.1](https://www.rfc-editor.org/rfc/rfc5452.html#section-9.1), [RFC 9293 §3.5](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.5), [RFC 792](https://www.rfc-editor.org/rfc/rfc792.html).

ARP pada sisi luar berhenti di segmen lokal. `--v3-arp-peer IPV4 MAC` memasang satu binding eksplisit pada konfigurasi generasi. Pakai hanya pada interface luar yang dikhususkan untuk satu segmen tanpa VLAN. Reply yang diarahkan ke gateway dicatat `verified` bila sender IP, sender hardware address dan Ethernet source cocok dengan binding serta frame tampak tanpa tag. Hasil menunjukkan kesesuaian alamat yang teramati. Probe dan announcement dicatat terpisah sebagai `arp_acd`; reply tanpa bukti dicatat `arp_unbound_reply`. `--v3-arp-peer off` menonaktifkan binding. [RFC 826](https://www.rfc-editor.org/rfc/rfc826.html), [RFC 5227 §2](https://www.rfc-editor.org/rfc/rfc5227.html#section-2), [Cisco Dynamic ARP Inspection](https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/sec-crypto/fhs-sisf/fhs-and-sisf-configuration-guide/dynamic-arp-inspection.html), [FortiOS static ARP](https://docs.fortinet.com/document/fortigate/7.6.4/administration-guide/473534).

`--v3-udp-echo-port PORT` memilih satu port yang benar-benar menjalankan echo pada node 3. Port `0` menonaktifkannya. Observer memasangkan alamat, port dan seluruh payload 1–1200 byte pada generasi yang sama. Satu reply memakai satu token dalam lima detik. Request berulang dengan tuple dan payload identik selama TTL tetap berbagi satu token. Paket di luar cakupan dicatat di `udp_echo_outside_scope`. Eviction dari map LRU 1.024 entri menurunkan cakupan pencocokan. Nilai port, TTL, panjang dan kapasitas adalah pilihan LAPIS untuk testbed. [RFC 862](https://www.rfc-editor.org/rfc/rfc862.html), [Layanan echo node 3](../../testbed/node3/node3_service.py), [Linux 6.8 BPF LRU hash](https://docs.kernel.org/6.8/bpf/map_hash.html).

Observer menghitung sumber dan pangsa delapan sumber teratas secara eksak bila tabel sumber lengkap. Batasnya 64 slot dan empat probe per sumber pada tiap penggabungan. Tabrakan atau kapasitas yang terlampaui membuat bit `32` aktif. `new_sources_valid` mensyaratkan dua jendela lengkap yang berurutan pada generasi sama. `port_mask` mencatat sebaran port tujuan. `sub_nonverified` memuat 16 slot nominal 62,5 ms yang dimulai dari waktu awal epoch. Simpan durasi aktual untuk audit timing.

`--require-live-support` memeriksa dukungan data sebelum training. Tiap kelas memerlukan jendela benign dan stimulus pada train serta jendela benign pada kalibrasi, semuanya dengan minimal 32 paket. Nilai 32 adalah titik awal dari rancangan v3 dan ambang pembaruan distribusi pada prototipe. RFC protokol tidak menetapkan angka ini. Dari 41 sesi training (`runs-new-1001`, `runs-supp-1001`) dan 41 sesi kalibrasi (`runs-new-2002`, `runs-supp-2002`), ARP, ICMP, dan DNS masing-masing punya nol jendela benign pada ambang itu. Maksimum benign ARP dan ICMP adalah 17 paket per jendela. Maksimum DNS adalah 16 pada training dan 12 pada kalibrasi. Pengukuran benign berikutnya perlu mewakili penggunaan sah di lingkungan sasaran. Jika laju normal memang rendah, uji ambang atau durasi jendela berbeda sebagai versi model baru dan validasi ulang pada holdout independen.

Gerbang mencatat cakupan jendela dan sesi independen untuk kandidat ambang 1, 2, 4, 8, 16, dan 32. Dengan ambang 8, trafik benign ARP berasal dari tiga sesi per split, ICMP dari satu sesi per split, dan DNS dari 41 sesi per split. Cakupan itu menunjukkan perlunya variasi sesi ARP dan ICMP sebelum memilih ambang. Sebelum training untuk runtime, paritas perlu mencakup seluruh definisi input model. Observer skema 4 menyediakan binding ARP dan korelasi UDP echo dalam scope yang ditetapkan. Model masih memerlukan definisi dan validasi lengkap untuk state UDP generik, hasil transaksi yang menunggu tenggat, dan estimasi sumber di atas kapasitas tabel eksak.

`compare_capture_v3.py` memeriksa jumlah paket, byte dan histogram ukuran untuk kedua arah tiap kelas serta status binding ARP dan pasangan UDP echo. Gunakan dua PCAP sebelum verdict dari sesi yang sama dengan event kernel, tanpa loss, dengan cakupan minimal lima detik sebelum epoch pertama. Pilih epoch berurutan yang seluruhnya berada dalam cakupan itu, setelah fase pemanasan. Ukur `--pcap-minus-mono-ns` dari timestamp PCAP dikurangi clock monotonic kernel dan berikan batas galat pembacaan di `--clock-bound-ns`. Window di sekitar batas ambigu dilaporkan. Cocokkan argumen IP, binding, dan port dengan konfigurasi LAPIS pada generasi yang dibandingkan. Hasil menampilkan jumlah transaksi yang benar-benar teruji. Perbandingan fixture berikut memakai clock sintetis yang sama pada kedua input.

```bash
mkdir -p /tmp/lapis-v3-pcap-fixture
sudo -n build-abi12/kern_test build-abi12/lapis.test.bpf.o --v3-capture-only /tmp/lapis-v3-pcap-fixture
python3 ml_lapis/v3/compare_capture_v3.py \
  --events /tmp/lapis-v3-pcap-fixture/events.jsonl \
  --ingress /tmp/lapis-v3-pcap-fixture/ingress.pcap \
  --reverse /tmp/lapis-v3-pcap-fixture/reverse.pcap \
  --protected-ip 192.168.20.3 --gateway-ip 192.168.10.2 \
  --arp-peer 192.168.10.100 02:00:00:00:01:01 --udp-echo-port 9000 \
  --pcap-minus-mono-ns 0 --clock-bound-ns 0
```

Pilot 24 detik pada tiga node dengan XDP generic dan mode observe menghasilkan 199/199 respons DNS dan 191/191 balasan UDP dari node 3. Kedua capture arah masuk mencatat nol drop kernel. Dalam 17 epoch yang tercakup penuh, pembanding mencatat 317 paket ingress, 318 paket arah balik, serta 135 pasangan echo dengan nol selisih pada counter yang diuji. Binding ARP cocok di fixture kernel. Pilot tidak memiliki reply yang cocok untuk mengulang bukti tersebut di jaringan live.

ABI 12 menyediakan opsi `--v3-shadow` untuk bank ARP gateway dengan skema fitur baru. Uji `kern_test OBJ --v3-capture-only` mencakup observer dua arah, inferensi prototipe dan scorer shadow pada jalur timer.

Untuk menguji kualitas setara E13 di testbed, gunakan sesi berpasangan dengan durasi 600 detik, profil trafik identik per pasangan dan beberapa seed independen. Bekukan versi model, konfigurasi, dan batas lulus sebelum melihat hasil. Rekam warmup, sustain, recovery, beban yang benar-benar tiba, mode deteksi, verdict, CPU, drop di NIC, serta keberhasilan dan latensi transaksi per layanan di node 3. Jalankan E13 dan v3 dengan mode yang benar-benar tercatat. E13 format 5 yang bekerja di shadow tidak bisa dibandingkan sebagai arm penegakan. Audit dulu mode aktual kedua arm. Metode ini mengadaptasi definisi profil beban dan pelaporan RFC 9411 untuk LAPIS. [RFC 9411 §4.3.4 dan §6](https://www.rfc-editor.org/rfc/rfc9411.html#section-4.3.4).

## Shadow ARP gateway pada ABI 12

Observer skema 5 dan feature schema 2 menyediakan satu peran shadow, yaitu ARP gateway IPv4 pada segmen luar tanpa tag. Request dengan struktur lengkap masuk `O`, termasuk Probe yang ditandai sebagai ACD. Reply untuk IP peer terdaftar masuk `V` bila binding MAC cocok dan `U` bila binding gagal. Reply tanpa binding yang bisa dinilai masuk `X` dan memicu abstain. Reply yang dapat dinilai membentuk `T=V+U` dan `F=U`. Tag yang terlihat oleh parser dihitung sebagai di luar scope. Interface pilot perlu mengikuti pengaturan tag/offload yang dicatat di manifest.

LAPIS-R menentukan verdict dan mode efektif. `--v3-observe` mengaktifkan observer saja, `--v3-shadow` mengaktifkan observer dan scorer, dan `--v3-off` mematikan keduanya. Shadow memerlukan `--model r`, `--window-ms 1000` dan satu binding `--v3-arp-peer IPV4 MAC`. Identitas bank mengikat ifindex luar/dalam, IP gateway dan protected host, binding, L3 rate, baseline beku, cutoff serta struktur pohon. Log mencatat SHA-256 bank, coverage, alasan abstain, skor dan mode efektif. Bank prototipe lama tetap dapat dipakai untuk fixture riset. Peran TCP, DNS, ICMP dan UDP echo memerlukan kontrak transaksi dan validasi data masing-masing sebelum bisa diberi skor.

### Benchmark lokal

```sh
make ABI=12 bench-v3-shadow
make ABI=12 KERN_TEST_RUNNER='sudo -n' bench-v3-shadow-kernel
```

Benchmark host memeriksa vektor referensi dan mengukur encoder serta scorer dengan snapshot sintetis. Jika build menyertakan `V3_SHADOW_JSON`, pengukuran memakai bank yang dibangun. Benchmark kernel menjalankan verifikasi dataplane dan membandingkan tiga arm pada paket ARP fixture identik lewat `BPF_PROG_TEST_RUN`. Angka `mean_decide_ns` mengukur fase `PH_DECIDE` dengan satu CPU observer pada fixture tersebut. Test kernel memerlukan izin pemuatan BPF. Bank khusus untuk benchmark kernel perlu cocok dengan scope fixture pada `tests/kern_test.c` dan cutoff perlu menerima dua paket, satu paket non-established dan dua transaksi per epoch.

### Bank dari PCAP dan pilot

Gunakan manifest JSON untuk setiap eksperimen. `scope` memuat `outside_if` dan `inside_if` sebagai ifindex, `gateway_ip`, `protected_ip`, `peer_ip`, `peer_mac`, serta `l3_rate` ARP. Tetapkan `min_packets`, `min_burst_packets`, `min_transactions` dan `max_calibration_false_alarm` dengan batas numerik `suspect` dan `attack` sebelum kalibrasi. Setiap entri pada `sessions` memuat:

- `campaign`, `split` (`train` atau `calibration`), dan `events` yang merujuk log observer skema 5 dari satu generasi. Simpan epoch awal untuk memeriksa riwayat.
- `ingress` dan `reverse` yang berisi `pcap`, `sha256`, `kernel_drops`, `start_mono_ns` dan `end_mono_ns`. Isi `pre_verdict` dengan konfirmasi titik ukur untuk kedua arah, serta `pcap_minus_mono_ns` dan `clock_bound_ns` dari pengukuran jam.
- `labels` berisi interval monotonic `start_ns`, `end_ns`, dan `label` (0 benign, 1 stimulus ARP teramati). Label harus sudah divalidasi terhadap kedatangan stimulus dan log layanan. Window yang ambigu dikeluarkan dari pelatihan.

Manifest data testbed juga memerlukan `capture_evidence.directory` dan hash file mentah pada `capture_evidence.sha256`. Simpan `collection.json`, `commands.jsonl`, `links-active.json`, `lapis.conf`, `events.jsonl` penuh, ketiga log capture, dan `forwarded.pcap`. Validator membuka kembali bukti hook, clock, loss, scope dan observer. Untuk interval positif, `stimulus` merujuk file `path` dan `sha256` dengan identitas sesi, arah, scope, hash ingress, interval monotonic, serta fingerprint paket yang dicatat sebagai stimulus. Jendela positif tanpa kedatangan yang cocok tersisih. Sisakan satu epoch lengkap untuk riwayat sebelum label holdout. [Kontrak dan contoh manifest](../../docs/lapis-v3-evaluation/evidence-closure-20261129/DESIGN.md).

Manifest data testbed memakai `provenance: "testbed"`. Gunakan `split: "holdout"` pada sesi pilot dan catat `bank_sha256` di tingkat atas manifest sebelum menjalankan pilot. Pemeriksa membandingkan kedua hash PCAP dan ID kampanye dengan data train dan kalibrasi untuk mencegah pemakaian ulang. Event asli perlu menyertakan startup dan event window LAPIS-R untuk generasi yang sama.

```sh
python3 ml_lapis/v3/shadow_arp.py audit train-plan.json
python3 ml_lapis/v3/shadow_arp.py train train-plan.json arp-bank.json
make ABI=12 V3_SHADOW_JSON=arp-bank.json all
python3 ml_lapis/v3/shadow_arp.py verify pilot-plan.json arp-bank.json > pilot-parity.json
python3 eval_suite/v3_shadow_evidence.py lapis-events.jsonl --arm lapis-v3-shadow \
  --sustain-start-ns "$SUSTAIN_START_MONO_NS" --bank arp-bank.json --pilot-parity pilot-parity.json
```

Gunakan `--config` yang berbeda per arm dan simpan seluruh log. Subperintah `verify` membandingkan replay pilot dengan event kernel. Analisis benchmark menerima waktu sustain yang diukur pada node 2 dan memeriksa seluruh interval 600 detik secara default. Arm shadow harus punya skor dan hash bank yang cocok dengan bukti replay. Jalankan arm LAPIS-R, observer dan shadow pada konfigurasi serta seed yang sepadan. Label opsional pada analyzer menghitung FPR/FNR epoch ARP dan memperhitungkan abstain positif sebagai miss. Angka layanan, beban yang tiba dan variasi antarsesi tetap berasal dari bukti testbed.

Audit benchmark historis, format artefak kampanye, dan status data ARP tersedia pada [catatan evaluasi](../../docs/LAPIS-V3-EVALUATION.md).
Status koleksi live, dukungan train/kalibrasi/holdout dan validasi kampanye tersedia pada [laporan validitas](../../docs/lapis-v3-evaluation/evidence-closure-20261129/VALIDITY.md).

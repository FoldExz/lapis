# Validitas evaluasi LAPIS v3 per 29 November 2026

| Gerbang | Status |
| --- | --- |
| Fixture lokal | Lulus. Kernel observer dan scorer 57 pemeriksaan. E13 format 5 333 pemeriksaan. Benchmark biaya kernel 3 pemeriksaan. Regresi validator 12 pemeriksaan. Suite host, protokol, testbed, dan WebUI lulus. |
| Koleksi benign live | Lulus untuk LAPIS dengan observer, none, nftables, Suricata, dan Snort3 pada beban benign. |
| Pilot ARP shadow live | Tertahan di gerbang data. Train memiliki 3 jendela benign layak dan 0 positif. Kalibrasi dan holdout belum memiliki sampel layak. |
| Pasangan campuran 600 s | **0 valid**. Jadwal 39 slot valid secara struktural. Pembekuan kampanye belum lulus. |

## Capture dan layanan benign

Node 2 menjalankan kernel Ubuntu `6.8.0-151-generic` dengan `virtio_net` pada ens18 (ifindex 2, RX luar) dan ens20 (ifindex 4, RX dalam). Pada virtio, handler RX memanggil program XDP sebelum memilih aksi. Tracer xdpdump mengikuti ID program dan memfilter ifindex pada fentry. PCAP nano memakai timestamp BPF monotonic dengan guard 100 µs. Mirror atau TAP sebelum VM belum tersedia pada bukti inventaris topologi. Fentry native adalah titik ukur teruji. Dampak tracer pada laju tujuan belum diukur. [Kode virtio Linux v6.8](https://github.com/torvalds/linux/blob/v6.8/drivers/net/virtio_net.c#L977) · [Tracer xdpdump](https://github.com/xdp-project/xdp-tools/tree/db6858ff0b18c2b73e5c8c71cad2f92abaaf32ff/xdp-dump) · [Patch timestamp kolektor](../resume-20261129/xdpdump-monotonic.patch) · [Attachment LAPIS](benign-native/links-active.json) · [Inventaris interface](node2-links.json).

| Arm benign | Frame ingress / reverse / TX dalam pada PCAP penuh | Hasil |
| --- | ---: | --- |
| LAPIS-R + observer, mode observe | 526 / 782 / 820 | Replay tanpa selisih pada 320 pasangan kelas-arah. 24/24 transaksi sukses per layanan UDP, DNS, HTTP, dan ICMP selama sustain. |
| none, XDP_PASS | 80 / 8 / 8 | ICMP 8/8. |
| nftables, XDP_PASS | 86 / 43 / 14 | ICMP 8/8. Ruleset forward aktif. |
| Suricata, XDP_PASS | 75 / 42 / 13 | ICMP 8/8. NFQUEUE 0 terikat, sequence naik delapan, dan counter loss queue tetap nol. |
| Snort3, XDP_PASS | 77 / 42 / 13 | ICMP 8/8. NFQUEUE 0 terikat, sequence naik delapan, dan counter loss queue tetap nol. |

Semua PCAP pada tabel mencatat nol drop kolektor. Sampel NIC dan softnet sesi LAPIS juga mencatat nol drop atau reset. Selama sustain LAPIS terdapat 222 paket IPv4 datang dan 222 diteruskan, masing-masing 17.532 byte L2. Satu frame ARP tiba pada gateway. Dari tiga fase total, filter TX mengeluarkan 360 paket dengan sumber alamat lokal node 2. Penerusan diukur pada TX ens20 dan hasil layanan dikonfirmasi dari transaksi klien. Capture none pertama ditolak karena proses tetap menulis PCAP melewati batas akhir yang diasumsikan. Retry mencatat waktu proses berhenti dan menyimpan bracket clock SSH persisten. Uji eksternal memakai profil benign singkat dan scope ICMP. [Audit capture dan transaksi LAPIS](benign-capture-audit.json) · [Percobaan pertama none](benign-none.log) · [Retry none](benign-none-retry/native-pass-validity.json) · [nftables](benign-nftables/capture/native-pass-validity.json) · [Suricata](benign-suricata/nfqueue-after.log) · [Snort3](benign-snort3/nfqueue-after.log).

## Dukungan dataset ARP

Audit awal direproduksi pada cutoff satu paket. Dari 97 epoch benign, dua layak. Audit empat sesi setelah penambahan koleksi benign menemukan tiga dari 129 layak. Semua sesi tercatat pada train.

| Sesi | Benign | Layak | Alasan gugur |
| --- | ---: | ---: | --- |
| benign-bpf-clock | 33 | 1 | 32 tanpa ARP scoped |
| benign-effective-service | 32 | 0 | 31 tanpa ARP scoped, 1 memiliki reply unbound |
| benign-clock-paired | 32 | 1 | 30 tanpa ARP scoped, 1 tanpa riwayat replay |
| benign-native | 32 | 1 | 31 tanpa ARP scoped |

Ke-39 kalibrasi arsip diverifikasi ulang dari PCAP. Tercatat 249.792 frame stimulus tiba dalam 913 bucket detik, tanpa frame off-schedule. Kategori observer mencakup 234.432 opener, 9.600 malformed, dan 5.760 reply unbound. Capture arsip menunjukkan attachment XDP kosong saat kalibrasi. `egress.pcap` di sana adalah TX ke server. Tidak tersedia `reverse.pcap` pada RX dalam dan `events.jsonl` skema 5 dari sesi yang sama. Semua 913 bucket tersisih dari dataset skema 5. [Audit awal](arp-starting-audit.json) · [Manifest ARP](arp-support-plan.json) · [Audit terakhir per sesi dan label](arp-support-audit.json) · [Audit arsip per rekaman](arp-archive-arrivals.json).

| Split | Benign layak / masih perlu | Positif layak / masih perlu |
| --- | ---: | ---: |
| Train | 3 / **13** | 0 / **16** |
| Kalibrasi | 0 / **16** | 0 / **16** |
| Holdout | 0 / **≥1** | 0 / **≥1** |

Gerbang train dan kalibrasi memerlukan minimal 16 jendela layak setiap label pada cutoff yang sama. Holdout memerlukan kampanye atau sesi independen dan minimal satu jendela terkonfirmasi per label serta skor yang bisa direplay. Simpan PCAP luar dan dalam RX, PCAP penerusan, raw `events.jsonl` dengan startup, verdict dan satu epoch riwayat, `lapis.conf`, clock, attachment, dan bukti loss. Kaitkan interval positif dengan fingerprint stimulus yang tiba dalam scope. Bekukan scope, baseline, cutoff, ambang dan SHA-256 bank setelah pengembangan dan sebelum membaca hasil holdout. Trainer menolak data sekarang. Coverage, FPR, FNR, waktu deteksi dan verdict dari pilot holdout belum terukur. [Log gerbang training](arp-training-gate.log) · [Pemeriksa replay ARP](../../../ml_lapis/v3/shadow_arp.py).

## Kampanye campuran

Jadwal v2 tetap memakai 11 arm historis serta LAPIS-R + observer dan LAPIS-R + v3 shadow. Ketiga seed dipasangkan antar-arm. Warmup 30 s dan recovery 60 s berada di luar sustain 600 s. Urutan deterministik dan toleransi awal 5% paket/s serta byte L2/s per kelas dipertahankan. Validator mengikat mode efektif ke event. Selector E13 enforcement dan marker format 5 dengan keputusan LAPIS-R dibedakan oleh regresi dan fixture kernel. Kualifikasi pada laju target, profil kedatangan per seed, bank holdout, serta identitas efektif layanan dan arm masih menjadi syarat pembekuan. [Manifest kampanye](campaign-600-plan.json) · [39 slot](campaign-schedule.json) · [Gerbang pembekuan](campaign-freeze.json) · [Fixture E13](kernel-e13-shadow.log).

Kesebelas arm arsip memakai sebelas seed berbeda. Generator mencatat 600,0000–600,0896 s dengan `target_pps=0`. Probe layanan hanya 90,084–92,794 s, sekitar 15% dari sustain nominal. RX node 2 membentang 56.081–244.243 PPS agregat, faktor 4,35. Beban per kelas pre-verdict, fase bersama, dan konfigurasi efektif tidak dapat diverifikasi dari arsip tersebut. Rentang yang terlihat mencegah atribusi perbedaan layanan atau throughput kepada engine. Penyebab penyebaran laju belum dapat diatribusikan ke bug generator. Generator dan harness campuran memiliki diff kosong. Tidak ada delta layanan atau biaya per seed dari pasangan campuran. [Keputusan validator atas 11 run](historical-validity.json) · [Audit historis terdahulu](../historical-audit.json) · [Log asli](../../../demo_dosen/03_multi_attack_10m/bench.log) · [SHA-256 generator](binary-model-sha256.txt).

Pada fixture kernel 128 epoch ARP, rata-rata `PH_DECIDE` adalah 4,560 µs untuk LAPIS-R, 11,781 µs dengan observer dan 12,456 µs dengan scorer. Delta fixture adalah +7,220 µs untuk observer dan +0,676 µs untuk scorer. Bank fixture 32 pohon menghasilkan 128 skor. Angka ini mengukur fase keputusan menggunakan `BPF_PROG_TEST_RUN` pada satu CPU observer. [Log biaya fixture](kernel-cost.log).

[Rancangan dan rujukan](DESIGN.md) · [Perintah dan hasil percobaan](commands.txt) · [Log regresi](validator-tests.log) · [SHA-256 artefak](SHA256SUMS).

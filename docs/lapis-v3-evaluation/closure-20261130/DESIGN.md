# Rancangan Penutupan Bukti Evaluasi LAPIS v3 (2026-11-30)

Dokumen ini disusun pada **Tahap 0** sebelum mengubah kode apa pun. Ia memetakan jalur eksekusi penuh dari kolektor hingga keputusan validator, menetapkan kondisi lulus yang dapat diuji untuk setiap gerbang, mencatat baseline terverifikasi awal, mengikat setiap keputusan penting ke sumber primer dan uji penyanggahnya, serta mengunci urutan implementasi Tahap 1–3.

## 1. Baseline Terverifikasi Saat Mulai

Pemeriksaan awal pada `/home/fxz/lapis` (`HEAD = da145f230cbbafb0772f148b04306bdfb127de25`, worktree berisi integrasi ABI 12 dan artefak `evidence-closure-20261129`) mengonfirmasi baseline berikut:

| Komponen / Gerbang | Baseline Terverifikasi | Bukti Perintah |
| --- | --- | --- |
| Regresi validator lokal | 12/12 lulus | `python3 -m unittest discover -s tests -p test_v3_evidence.py -v` |
| Dukungan dataset ARP | **3/129 jendela benign layak**, **0 positif layak** (train: 3 benign / 0 positif; kalibrasi: 0/0; holdout: 0/0) | `python3 ml_lapis/v3/shadow_arp.py audit docs/lapis-v3-evaluation/evidence-closure-20261129/arp-support-plan.json` |
| Kampanye campuran 600 s | **0 pasangan campuran valid** (11/11 run arsip `demo_dosen/03_multi_attack_10m` invalid; `campaign-600-plan.json` belum beku, `ready: false`) | `python3 eval_suite/v3_campaign_evidence.py --historical-archive demo_dosen/03_multi_attack_10m` & `--check-freeze` |
| Artefak `/tmp` sesi sebelumnya | Hilang pasca-reboot (`xdpdump` patched, `build-abi12`, bank sintetik) | `ls /tmp/lapis-v3-*` (hanya `tools/xdp-tools/xdp-dump/xdpdump` unpatched dan `build/` ABI 10 yang tersisa) |
| Topologi & layanan testbed | Node 1 (`192.168.10.100`, `ens21`), Node 2 (`ens18` ifindex 2 `virtio_net`, `ens20` ifindex 4 `virtio_net`, kernel `6.8.0-151-generic`), Node 3 (`192.168.20.3`, `/home/fxz/ddos-next-01/build/datagram` UDP/DNS + `server.py` HTTP/HTTPS + `sshd`) | `uname -r`, `ethtool -i`, `ip -j -d link show`, `ssh node1/node3` |

Batasan keras yang dipertahankan:
1. Pertahankan perubahan yang sudah ada, kontrak ABI 10/12, verdict LAPIS-R, dan generator trafik (`testbed/node1/multi_attack_gen.py`).
2. Jalankan **hanya trafik benign** di testbed; analisis rekaman positif dan campuran dilakukan **secara offline**.

---

## 2. Penelusuran End-to-End: Kolektor ke Keputusan Validator

Satu run testbed mengalir melalui lima tahap artefak dan validasi:

1. **Startup & Attachment (`lapis_run` / baseline + `ip -j -d link`)**:
   - Untuk arm LAPIS, `lapis_run` ABI 12 memasang XDP native (`mode=1`) pada `ens18` (luar) dan `ens20` (dalam) serta menulis `events.jsonl` (`start`, `verdict`, `window`, `v3_capture`, `health`, `stop`) dan `lapis.conf`.
   - Untuk baseline (`none`, `nftables`, `suricata`, `snort3`), program `xdp_pass.o` dipasang di mode native pada kedua interface agar `xdpdump` fentry bekerja identik di titik pre-verdict.
   - Kolektor merekam `links-before.json`, `links-active.json`, `links-end-active.json`, `links-after.json`, `node2-addresses-before.json`, `node2-addresses-after.json`, dan `commands.jsonl`.
2. **Capture Pre-Verdict & Forwarding (`xdpdump` fentry + `tcpdump -Q out`)**:
   - `ingress.pcap`: `xdpdump -i ens18 --rx-capture entry -p <prog_id> --use-pcap` memakai timestamp `bpf_ktime_get_ns()` (CLOCK_MONOTONIC, resolusi nanodetik, offset 0 terhadap observer).
   - `reverse.pcap`: `xdpdump -i ens20 --rx-capture entry -p <prog_id> --use-pcap` pada titik yang sama di sisi dalam.
   - `forwarded.pcap`: `tcpdump -i ens20 -p -Q out -n -s 0 --time-stamp-precision nano dst host 192.168.20.3` untuk mengukur paket terusan ke Node 3.
3. **Sinkronisasi Jam & Sampel Counter/Transaksi (`collection.json`, `node2-counters.jsonl`, `node3-cpu.jsonl`, `transactions-node1.jsonl`)**:
   - Kolektor mencatat `readiness_ns`, `last_confirmed_live_ns`, `completion_ns`, `statuses`, `mapping_before/after`, `wall_brackets`, dan `clock_groups` (triple `[sebelum, bacaan, sesudah]` berkala per <= 20 s untuk `node1`, `node3`, dan `wall`).
   - Node 2 mencatat `/proc/stat`, `/proc/net/softnet_stat`, dan `/sys/class/net/{ens18,ens20}/statistics/*` pada batas epoch aktual `[start_ns, end_ns]`. Node 3 mencatat `/proc/stat` berkala. Node 1 mencatat setiap transaksi terjadwal (`id`, `service`, `scheduled_ns`, `start_ns`, `end_ns`, `outcome`, `response_bytes`, `latency_ns`).
4. **Normalisasi ke Skema v2 (`samples.jsonl`, `transactions.jsonl`, `clock.json`, manifest run)**:
   - Normalizer menghitung delta NIC/softnet/CPU per interval `node2-counters.jsonl`, menyelaraskan CPU Node 3 terdekat dalam `max_cpu_alignment_ns`, menghitung ulang paket dan byte L2 per kelas dari `ingress.pcap` serta penerusan dari `forwarded.pcap` (membuang sumber lokal Node 2), dan menormalisasi waktu transaksi Node 1 ke clock Node 2.
5. **Keputusan Validator (`v3_capture_evidence.py`, `v3_campaign_evidence.py`, `v3_shadow_evidence.py`, `shadow_arp.py`)**:
   - Memeriksa integritas SHA-256, batas jam, absensi loss/reset, kecocokan bit-persis antara PCAP/counter mentah dan berkas ternormalisasi, kontinuitas epoch/mode efektif/hash bank, toleransi offered load per kelas per seed, serta dukungan dan paritas ARP.

### Matriks Gerbang (Penghasil Artefak, Input Validator, Bukti Tersedia, Kondisi Lulus)

| Gerbang | Komponen Penghasil Artefak | File yang Dibaca Validator | Bukti Tersedia Saat Ini | Kondisi Lulus yang Dapat Diuji |
| --- | --- | --- | --- | --- |
| **G0: Build, ABI & Fixture** | `Makefile`, `export_bundle_bank.py`, `kern_test.c`, `v3_shadow_bench.c` | `lapis.bpf.o`, `lapis.test.bpf.o`, `lapis_run`, `test_v3_evidence.py` | 12 tes validator lulus; kernel/host lulus pada 29 Nov (perlu rebuild di `/tmp` / `build-abi12`) | `make all`, `make PROFILE=production all`, `make ABI=12` host/kernel/bench/validator suites semuanya exit 0. |
| **G1: Capture Provenance (`v3_capture_evidence.py`)** | Kolektor v2 (`xdpdump` patched + `tcpdump` + sampler) | `collection.json`, `commands.jsonl`, `links-{active,end-active}.json`, `{ingress,reverse,forwarded}.{pcap,log}`, `node2-counters.jsonl`, `node2-addresses-{before,after}.json` | `benign-native` lulus `validate-benign.py`, namun **kurang** `links-end-active.json`, `completion_ns`, `clock_groups`, `node2-addresses-*` | `validate_native_bundle(..., qualification=True, clock_contract=...)` lulus; 0 drop/reset; `bound_ns <= max_clock_bound_ns`; uji negatif menolak hook `exit`, timestamp ambigu, observasi hilang, dan trafik lokal Node 2. |
| **G2: Profil Diagnostik Benign v2 (`v3_campaign_evidence.py`)** | Kolektor & normalizer v2 + skema diagnostik terpisah | `diagnostic-plan.json`, `attempt-*.json`, `samples.jsonl`, `transactions.jsonl`, `clock.json`, `events.jsonl`, `effective/{before,after}` | **Belum ada** run v2 yang langsung divalidasi `v3_campaign_evidence.py` | `v3_campaign_evidence.py` menerima profil diagnostik durasi pendek (`lapis-v3-diagnostic-v2`), mempertahankan syarat 600 s untuk `lapis-v3-campaign-v2`, memberi `status == "valid"`, plus hasil A/B overhead instrumen pada beban benign identik. |
| **G3: Dukungan & Paritas Dataset ARP (`shadow_arp.py`)** | Kolektor ARP benign (klien `192.168.10.100` + binding sah) & audit arsip positif offline | `arp-support-plan.json`, `events.jsonl` skema 5, `ingress.pcap`, `reverse.pcap`, `forwarded.pcap`, `lapis.conf`, `stimulus` JSON | **3/129 benign layak** (train), **0 kalibrasi**, **0 positif layak** (arsip positif tidak punya `reverse.pcap` & skema 5) | Train benign >= 16 (>= 2 sesi independen) & kalibrasi benign >= 16 + >= 1 holdout benign tercapai via resolusi tetangga sah; audit positif offline memeriksa semua arsip dan merinci kekurangan file & jendela; bank scope/counter/abstain/14 Q14/Q10/LAPIS-R terverifikasi. |
| **G4: Pembekuan & Kampanye 600 s (`v3_campaign_evidence.py`, `v3_shadow_evidence.py`)** | `prepare-campaign.py`, diagnostik E13 format 3 vs format 5, audit arsip campuran | `campaign-600-plan.json`, `effective_config`, `service_config`, `binary`/`ruleset`, `events.jsonl`, arsip `demo_dosen` & `eval_results_v2` | 0/11 run arsip valid; E13 format 5 live sebelumnya mencatat 0 prediksi shadow (`off_pkts < 128` & `windows < 32`) | E13 enforcement (`model-enforcement`) vs E13 format 5 shadow (`e13-format5-shadow` dengan `enc[15] > 0`) terbukti dari event live; seluruh identitas layanan & arm non-attack dibekukan; validator melaporkan status arsip campuran & analisis dugaan cacat generator (beserta usulan patch terpisah jika ada). |

---

## 3. Rujukan Sumber Primer & Uji Penyanggah

| Keputusan Penting | Bagian Sumber Relevan | Penerapan ke LAPIS | Uji Lokal yang Bisa Membantah Asumsi |
| --- | --- | --- | --- |
| **Fase warmup / sustain / recovery, titik ukur, & kriteria transaksi** | [RFC 9411 §4.3.4](https://www.rfc-editor.org/rfc/rfc9411.html#section-4.3.4), [§6](https://www.rfc-editor.org/rfc/rfc9411.html#section-6), [§7.1.4](https://www.rfc-editor.org/rfc/rfc9411.html#section-7.1.4) | Memisahkan `warmup` (Init/Ramp-Up), `sustain` (pengukuran KPI 600 s pada kampanye; pendek pada diagnostik), dan `recovery` di luar sustain; metrik delivery diukur di sisi TX keluar dan klien; kegagalan transaksi layanan dilaporkan eksplisit (target < 0,001% pada beban benign/validasi). | Uji bahwa pemendekan probe (mis. 90 s dari 600 s) atau pencampuran sampel lintas fase menyebabkan `v3_campaign_evidence.py` menolak run; cek `first_success_s` dan gap transaksi `missed`. |
| **Semantik ARP & pemisahan binding dari tipe protokol** | [RFC 826](https://www.rfc-editor.org/rfc/rfc826.html), [RFC 5227 §1.1](https://www.rfc-editor.org/rfc/rfc5227.html#section-1.1), [§2.1](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.1) | Opcode request (1) dan reply (2) dipisahkan dari ARP Probe (`SPA=0`) dan Announcement (`SPA=TPA`) pada subtipe ACD. Reply ke gateway dicocokkan terhadap binding segmen luar (`peer_ip`, `peer_mac`); ketidakcocokan memberi `U`, reply tanpa binding memberi `X` (abstain). | Uji unit `ArpGroundTruthTest` pada request, probe, announcement, reply cocok (`V`), spoof (`U`), dan unbound (`X`); verifikasi pada PCAP live bahwa resolusi tetangga klien `192.168.10.100` menghasilkan request (`O`) dan reply cocok (`V`). |
| **Ketidakpastian timestamp & clock berkala** | [RFC 7679 §3.7](https://www.rfc-editor.org/rfc/rfc7679.html#section-3.7) | Memodelkan ketidakpastian sinkronisasi/pengukuran jam antar-node (Node 1, Node 2, Node 3, wall) melalui bracket `[lo, stamp, hi]` awal, akhir, dan berkala (`max_gap_ns=20 s`, `drift_ppm=1000`), serta guard batas epoch/subwindow 100 µs. | Uji negatif pada `clock_mapping` terbalik, `periodic_clock_mapping` dengan gap > 20 s atau step > drift, serta pelemparan paket di dalam `±bound_ns` ke `max_boundary_error` / `clock_ambiguous`. |
| **Hook fentry native, batas driver `virtio_net`, & metadata RX** | [Linux XDP RX Metadata](https://docs.kernel.org/networking/xdp-rx-metadata.html), [libbpf overview](https://docs.kernel.org/bpf/libbpf/libbpf_overview.html), [`virtio_net.c#L977` Linux v6.8](https://github.com/torvalds/linux/blob/v6.8/drivers/net/virtio_net.c#L977), [xdpdump upstream](https://github.com/xdp-project/xdp-tools/tree/main/xdp-dump) | Node 2 memakai kernel `6.8.0-151-generic` dan driver `virtio_net` pada `ens18` (ifindex 2) & `ens20` (ifindex 4), yang memanggil program XDP sebelum `XDP_DROP`/`XDP_PASS` membangun `sk_buff`. `xdpdump` diikat pada `fentry` program aktif dengan `bpf_ktime_get_ns()` dan difilter per `ifindex`. | Uji penolakan `native_hook` jika mode `exit` (pasca-verdict), program ID atau `ifindex` salah, atau attachment berubah antara `links-active.json` dan `links-end-active.json`; ukur overhead instrumen A/B pada beban benign yang sama. |
| **Metodologi biaya dataplane, scope kebijakan, & telemetri pembanding** | [SmartCookie, USENIX Security 2024](https://www.usenix.org/conference/usenixsecurity24/presentation/yoo), [Palo Alto DoS Protection](https://docs.paloaltonetworks.com/ngfw/administration/zone-protection-and-dos-protection/zone-defense/dos-protection-profiles-and-policy-rules/classified-versus-aggregate-dos-protection), [FortiOS DoS Policy](https://docs.fortinet.com/document/fortigate/latest/administration-guide/771644/dos-policy), [Cloudflare L4Drop](https://blog.cloudflare.com/l4drop-xdp-ebpf-based-ddos-mitigations/) | Memisahkan klaim biaya/kapasitas kernel eBPF/XDP (`PH_DECIDE` dan A/B CPU/goodput benign) dari arsitektur switch+eBPF SmartCookie atau edge Cloudflare L4Drop (`xdpcap` pre-`sk_buff` drop visibility). Mengadopsi pemisahan scope agregat vs per-kelas/per-entitas ala Palo Alto/FortiOS untuk baseline beku LAPIS tanpa menyamakan ambang numerik vendor. | Uji A/B beban benign identik (instrumen mati vs hidup; LAPIS-R vs observer) untuk mengukur biaya nyata di testbed VM ini, bukan mengasumsikan angka paper/vendor. |

---

## 4. Urutan Implementasi

1. **Tahap 1 — Koleksi & Validasi Benign v2 End-to-End**:
   - Bangun ulang biner ABI 12 (ke direktori build terpisah agar `build/` ABI 10 tetap utuh) dan `xdpdump` patched (`xdpdump-monotonic.patch` di luar git worktree utama).
   - Tambah profil diagnostik pendek (`lapis-v3-diagnostic-v2`) di `eval_suite/v3_campaign_evidence.py` dengan gerbang durasinya sendiri sambil mempertahankan syarat ketat 600 s untuk `lapis-v3-campaign-v2`.
   - Buat kolektor & normalizer v2 terpadu (menghasilkan `links-end-active.json`, `completion_ns`, `clock_groups` berkala, `node2-addresses-{before,after}.json`, `samples.jsonl`, `transactions.jsonl`, `clock.json`, `effective/{before,after}`, manifest diagnostik).
   - Jalankan satu run benign baru + pengujian negatif (hook pasca-verdict, timestamp ambigu, observasi hilang, trafik lokal Node 2 tercampur) + pengukuran A/B biaya instrumen pada beban benign identik.
2. **Tahap 2 — Dukungan Dataset ARP & Verifikasi Shadow**:
   - Tetapkan split (`train`, `calibration`, `holdout`) berbasis sesi/kampanye independen **sebelum** koleksi.
   - Kumpulkan sesi benign ARP baru memakai resolusi tetangga sah dari klien (`192.168.10.100`) dan binding sah (`192.168.10.100` <-> `bc:24:11:81:19:8b`) untuk menutup target +13 jendela `train` (total >= 16) dan +16 jendela `calibration` (total >= 16), plus sesi `holdout` benign.
   - Audit ulang semua arsip positif secara offline (`reverse.pcap` + skema 5 + stimulus); laporkan hasil `shadow_arp.py audit` per split, label, dan alasan gugur, serta verifikasi end-to-end counter/abstain/14 Q14/margin Q10/mode/verdict LAPIS-R (termasuk penghitungan abstain positif sebagai miss pada jalur uji yang tersedia).
3. **Tahap 3 — Penutupan Gerbang Kampanye yang Dapat Dibuktikan**:
   - Bekukan identitas layanan efektif aktual Node 3 (`ddos-next-01` UDP/DNS + `server.py` HTTP/HTTPS + `sshd`), ruleset/binary `none`/`nftables`/`suricata`/`snort3`, serta artefak LAPIS (13 arm, 3 seed berpasangan, jadwal 39 slot, fase 30/600/60 s, toleransi 5% pps & byte L2/s per kelas).
   - Buktikan dari event benign live (`>= 32` window & `>= 128` paket/window pada kelas target) bahwa E13 enforcement (`model-enforcement`) dan E13 format 5 shadow (`e13-format5-shadow` dengan `enc[15] > 0`) menghasilkan mode efektif berbeda.
   - Jalankan `v3_campaign_evidence.py` pada rekaman campuran offline yang tersedia; analisis arsip `multi_attack_10m` untuk dugaan cacat generator/pacing/drop, kuantifikasi dampaknya, dan buat usulan patch terpisah untuk review tanpa memodifikasi `multi_attack_gen.py`.

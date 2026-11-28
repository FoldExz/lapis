# LAPIS Comparative & Stress Evaluation Suite

Suite evaluasi di `eval_suite/` menguji seluruh 7 selector LAPIS (`lapis-r`, `lapis-dt`, `lapis-rf`, `lapis-mlp`, `lapis-prop-dt`, `lapis-prop-rf`, `lapis-prop-mlp`) bersama baseline inline (`observe`, `none`, `nftables`, `suricata`, `snort3`) pada 6 tahapan eksperimen:

| Modul | Fungsi |
| :--- | :--- |
| `compare_baselines.py` & `baselines.py` | **Step 1:** Perbandingan 13 skenario serangan × 12 engine (`--with-benign`, mode IPS NFQ untuk router L3 `ens18 <-> ens20` atau AF_PACKET untuk bridge L2) |
| `sweep_runner.py` | **Step 2–4:** Sweep laju `pps` (`1k..64k`), sweep `window` (`500/1000/2000 ms` × 7 selector), dan sweep WAN `netem` (`baseline`, `regional`, `cross_continent`, `severe_wan`) dengan jaminan cleanup `tc qdisc del` |
| `breaking_point.py` | **Step 5 & Soak 600s:** Uji saturasi *breaking point* hingga wire-max (`64k..max` PPS) dan soak test stabilitas 600 detik |
| `multi_attack_bench.py` & `run_multi_attack_10m.sh` | **Step 6:** Uji *multi-attack* 5 vektor (ARP, ICMP, TCP SYN, UDP, DNS) secara acak serentak selama 600 detik melintasi 11 engine |
| `summarize_enforce.py` | Agregasi hasil ke JSON/Markdown (Mitigation Ratio, TTM ms, RFC 9411 Benign Min SR & Δp95, CPU%, RSS MB, `cb_ns` P95) |
| `install_snort3.sh` | Helper kompilasi & instalasi Snort 3 dari source di Node 2 |

## Kriteria rilis

`release_gates` mengevaluasi bukti untuk satu profil A–E dari
[matriks gate arsitektur](../docs/ARSITEKTUR-DUAL-MODE-DAN-ADAPTIVE-ML.md#02-kebijakan-gate-rilis-per-profil-profile-scoped-release-gate-r).
Tetapkan kernel, perangkat, hook, generasi, konfigurasi, serta semua ambang
sebelum pengambilan data. Cocokkan fase *sustain*, titik ukur, dan beban layanan
antara run pembanding. Ambang kelulusan mengikuti kontrak LAPIS.
[RFC 9411 §4](https://www.rfc-editor.org/rfc/rfc9411.html#section-4)

```sh
python3 -m eval_suite.release_gates plan.json --evidence evidence.json > assessment.json
```

Tanpa `--evidence`, keluaran menunjukkan gate dan skenario yang masih perlu
bukti. Kode keluar `0` berarti semua gate profil lulus, `1` berarti ada gate
gagal, dan `2` berarti bukti belum lengkap atau input tidak valid. Evaluator
menghasilkan laporan JSON untuk ditinjau sebelum operator memilih profil.

Durasi soak minimum untuk semua profil rilis adalah 600 detik. Untuk profil E
(Inline IPv4 dua NIC), gunakan `topology: "inline"`, `hook: "xdp-native"`, dan
`ipv6_guard: false` pada objek `deployment`. Sertakan bukti lifecycle pasangan
native pada V5 dan keberhasilan transaksi endpoint lewat kedua NIC pada V12.

Contoh struktur `plan.json` untuk Host IPv4 TCX. Angka dan hash di bawah ini
hanya ilustrasi format. Tetapkan nilainya dari ambang layanan dan artefak build
yang benar-benar digunakan.

```json
{
  "profile": "A",
  "gen_id": 12345,
  "deployment": {
    "abi": 10, "kernel": "6.8.0-149-generic", "hardware": "host dan NIC uji",
    "hook": "tcx", "topology": "host", "feature_set": "set fitur yang diuji",
    "ipv6_guard": false, "dnat": false,
    "object_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
    "config_sha256": "0000000000000000000000000000000000000000000000000000000000000000"
  },
  "development_sessions": ["dev-001"],
  "slo": {
    "services": {
      "http": {"min_requests": 1000, "max_p99_ms": 100},
      "dns": {"min_requests": 1000, "max_p99_ms": 30}
    },
    "pps": 20000, "bps": 20000000, "cps": 100, "sessions": 1000,
    "soak_seconds": 600, "measurement_max_seconds": 5, "timer_jitter_ns": 5000000,
    "min_benign_sessions": 60, "min_attack_sessions": 60,
    "max_fpr_upper95": 0.05, "max_fnr_upper95": 0.05
  }
}
```

Isi `evidence.json` dengan `plan_sha256` dari berkas rencana, `gen_id` dan
`deployment` yang sama, serta referensi berikut. Setiap referensi berisi
`path` relatif terhadap direktori bukti dan `sha256` dari berkas yang dirujuk.

- `gates` memuat hasil per skenario. Contohnya
  `gates.V6.frozen_maps` berisi `status` (`pass` atau `fail`), `path`, dan
  `sha256`. Catat perintah, lingkungan, dan hasil pengujian di artefaknya.
  Evaluator memeriksa kecocokan berkas dan kelengkapan skenario. Pemeriksa
  uji menentukan `status` untuk skenario V1–V12 sesuai kontrak.
- `flash` memuat satu entri per sesi independen dengan `session_id`,
  `attack`, `predicted_attack`, `path`, dan `sha256`. Gunakan `shape`
  `flash_crowd` atau `shared_source` untuk sesi sah. Rujuk laporan probe
  untuk sesi sah dan hasil deteksi terdokumentasi untuk sesi positif.
  Masing-masing laporan menyertakan `capture_id` asli dari run, `clock_id`,
  `mono_start_ns`, dan `mono_sustain_end_ns`. Generator probe benign menulis
  metadata ini. Pertahankan identitas asli jika laporan diproses ulang.
  Catat ID capture yang dipakai untuk pengembangan di `development_sessions`.
  Evaluator menolak ID capture berulang dan interval yang tumpang tindih pada
  clock yang sama. Sertakan operasi probe mentah untuk sesi benign. Pilih
  run independen dan catat kondisi pengulangannya.
  V13 menilai SLO per sesi sah dan batas atas 95% FPR/FNR menggunakan
  Clopper–Pearson. Rekaman berulang dari satu sesi tetap satu unit analisis.
  Pisahkan sesi evaluasi dari data pengembangan. [Arp dkk., USENIX Security 2022](https://www.usenix.org/conference/usenixsecurity22/presentation/arp)
- `soak` berisi referensi `quiet`, `services`, dan `measurements`. Dua yang
  pertama memakai laporan probe `protocols.<nama>.during`, termasuk jumlah
  permintaan, outcome, validitas generator, dan P99. Evaluator menghitung
  ulang P99 dan memeriksa jumlah outcome jika operasi mentah tersedia.
  `measurements` memuat `clock_id`,
  `lru_full`, `rss_single_queue`, `conntrack_active` dan array `intervals`.
  Setiap interval memuat `start_ns`, `end_ns`, `offered_packets`,
  `offered_bits`, `new_connections`, `min_active_sessions`, `offered_valid`,
  `management_requests`, `management_success`, `oom`, `softlockup`,
  `event_drops`, `timer_jitter_ns`, `sketch_factor`, dan
  `mgmt_reserved_passes`. Gunakan faktor sampling maksimum dari record
  `window` di interval dan selisih penghitung kumulatif `mgmt_pass`.
  V14 memerlukan bukti bahwa sampling dan kuota manajemen sempat terpakai.
  Gunakan durasi interval di titik ukur
  yang sama untuk PPS dan BPS. Catat konvensi overhead BPS pada artefak ukur.
  Probe layanan harus mencakup interval *sustain*. Gunakan operasi mentah
  `operations` untuk menghitung ulang SLO pada interval tersebut. Ketika
  pengukur beban dan probe memakai clock berbeda, `probe_clock_alignment`
  pada `measurements` merujuk artefak kalibrasi dengan `path` dan `sha256`.
  Artefak berisi `probe_clock_id`, `load_clock_id`, `offset_ns` bertanda
  sehingga `waktu_beban = waktu_probe + offset_ns`, `uncertainty_ns`, serta
  `valid_from_ns` dan `valid_until_ns` pada clock beban. Catat asal dan batas
  galat offset selama run. Evaluator memakai rentang yang masih berada dalam
  *sustain* setelah memperhitungkan galat.
  Jarak antarpengamatan per layanan mengikuti `measurement_max_seconds`.
  V14 memakai laju minimum dari semua interval dan memeriksa keberhasilan
  ≥99,5% serta P99 ≤2× baseline pada setiap layanan pendamping.

Profil B mensyaratkan IPv6 guard dan V11. Profil C memakai Linux 6.1, `clsact`,
dan bukti transaksi melalui backend DNAT. Profil D memasukkan bukti rollback
promosi bersama paritas Q14. Jalankan regresi biasa pada build yang sama.

```sh
make all
make protocol-host test-host webui-check test-testbed
make test 'KERN_TEST_RUNNER=sudo -n'
```

Uji live berikut memakai koneksi TCP lokal di pasangan veth pada namespace
privat. Ambang sampling sengaja rendah agar satu transaksi cukup untuk
memeriksa kedua fitur. Gunakan soak terpisah untuk mengukur kapasitas.

```sh
sudo /usr/bin/unshare --mount --net --propagation private \
  /usr/bin/python3 tests/overload_mgmt_live.py
```

### Shadow profiler

Analisis interval trafik sah dengan bukti bahwa pengamatan egress lengkap.
Pilih batas `start_ns` dan `end_ns` dari window utuh di log daemon ABI 10.
Gunakan generasi dari `confirmed_gen_id` pada record `health` yang mengapit
interval. Data window mencatat `window_gen_id` dan penghitung `event_drops`
dari kernel. `shadow-plan.json` memuat `gen_id`, kedua batas waktu,
`min_windows`, `benign_label_verified`, `egress_observation_complete`, dan
`classes`. Isi `classes` untuk `arp`, `icmp`, `tcp`, `udp`, dan `dns`,
masing-masing dengan `floor_min_abs`, `ceil_max_abs`, dan `previous_pps`.

```sh
python3 -m eval_suite.shadow_profile shadow-plan.json lapis-events.jsonl > recommendation.json
```

Profiler baca-saja memakai P95 laju `off_ver` per kelas dengan batas absolut
yang ditetapkan operator. Ia mempertahankan rekomendasi lama saat bukti
belum cukup, kesehatan memburuk, generasi berubah, event hilang, atau
sketch tersampel. Kernel
LAPIS-R tetap memakai kebijakan generasi yang sedang aktif. Pengukuran
baseline PAN-OS dan profiling protokol Cloudflare menjadi pembanding cara
operator menentukan lingkup pengamatan. [Linux BPF ring buffer](https://docs.kernel.org/6.8/bpf/ringbuf.html) ·
[PAN-OS CPS baseline](https://docs.paloaltonetworks.com/ngfw/administration/zone-protection-and-dos-protection/zone-defense/take-baseline-cps-measurements-for-setting-flood-thresholds/how-to-measure-cps) ·
[Cloudflare Adaptive DDoS Protection](https://developers.cloudflare.com/ddos-protection/managed-rulesets/adaptive-protection/)

## Contoh Pemakaian di Node 2

```bash
# Cek kesiapan tool baseline (nftables, suricata, snort3)
python3 eval_suite/compare_baselines.py --check-tools

# Jalankan seluruh evaluasi v2 (Step 1..5)
bash run_eval_suite_v2.sh

# Jalankan skenario multi-attack 10 menit beban setara + 3 ulangan independen (atau wire-max dengan PPS=0)
PPS=80000 REPEATS=3 bash eval_suite/run_multi_attack_10m.sh

# Ringkas hasil eksperimen ke JSON + Markdown
python3 eval_suite/summarize_enforce.py --runs-dir eval_results_v2/compare_v2 \
  --out-json eval_results_v2/compare_v2/comparison_summary.json \
  --out-md eval_results_v2/compare_v2/comparison_summary.md
```

## Benchmark Lokal Berkelanjutan & Perbandingan Profil (`demo` vs `production`)

Untuk menguji validasi grant `ttl_ver_s` (kedaluwarsa & *re-challenge*), trafik multi-sumber independen di berbagai subnet `/24`, pemisahan metrik ketat (paket generator vs RX XDP vs breakdown verdict vs trafik sah/non-sah), serta perbandingan multi-run dengan ambang batas `LULUS`/`GAGAL` otomatis:

```bash
# 1. Uji satu run lokal berkelanjutan (default 120s, grant TTL 30s, 24 verified peers + 64 challenge peers)
sudo unshare --mount --net --propagation private \
  python3 tests/target_bench_live.py --profile demo --mode sustained --artifacts-dir /tmp/bench-demo-r1

# 2. Perbandingan multi-run terkontrol demo vs production (lokal namespace, 1-NIC Host)
python3 eval_suite/compare_profiles_bench.py --mode sustained --runs 3

# 3. Perbandingan multi-run 2-VM Host-based nyata (Node 1 generator eksternal -> Node 2 --host ens18, minimal 10 menit)
python3 eval_suite/compare_host_2vm.py --seconds 600 --runs 3 --grant-ttl 30 --pps 20000 --detach-existing --isolated-confirmed
```

Setiap run menyimpan artefak lengkap (`raw_transactions.csv`, `bpf_snapshots.json`, `rechallenge_events.json`, `run_summary.json`, `events.jsonl`, `daemon.stderr`), dan pembanding multi-run menghasilkan `comparison_report.json`, `comparison_report.md`, serta `all_runs_summary.csv`.

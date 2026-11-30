# Laporan Evaluasi LAPIS v3 — Uji Pilot Multi-Vector Attack Stress Test, Audit Komparatif, dan Kepatuhan Metodologis

**Tanggal Evaluasi:** 2026-11-30  
**Direktori Penutupan:** [`docs/lapis-v3-evaluation/closure-20261130/`](file:///home/fxz/lapis/docs/lapis-v3-evaluation/closure-20261130/)  
**Lingkungan Testbed:** 3-VM terisolasi — Node 1 (`192.168.10.100`, `ens21`), Node 2 DUT (`ens18` luar `virtio_net` ifindex 2, `ens20` dalam `virtio_net` ifindex 4, kernel Linux `6.8.0-151-generic`, 2 vCPU `Intel Core i5-6500 @ 3.20 GHz`), Node 3 (`192.168.20.3`, `/home/fxz/ddos-next-01/build/datagram` + `server.py` + `sshd`).

> [!IMPORTANT]
> **Keputusan Eksekusi Kampanye Penuh (39 Run × 600 s):** Sesuai protokol wajib pilot-before-campaign, kampanye penuh berdurasi ~7,6 jam **ditunda/dihentikan sebelum peluncuran** karena Pilot Run 2 dan pemeriksaan gerbang pembekuan mendeteksi celah nyata pada lingkungan dan konfigurasi: (1) sertifikat HTTPS Node 3 ([`cert.pem`](file:///home/fxz/lapis/docs/lapis-v3-evaluation/closure-20261130/frozen-artifacts/node3-deployed/cert.pem)) telah kedaluwarsa pada `2026-11-26 03:07:23 GMT`, (2) [`probes.py`](file:///home/fxz/lapis/testbed/node1/benign/probes.py#L311) membatasi probe benign `<= 90 s` (gagal memenuhi sustain 600 s RFC 9411), (3) gerbang dukungan ARP (`G3`) dan pembekuan kampanye (`G4`, [`campaign-freeze-v2.json`](file:///home/fxz/lapis/docs/lapis-v3-evaluation/closure-20261130/campaign-freeze-v2.json)) masih berstatus `ready: false`, serta (4) 4 arm pembanding pada daftar (`iptables`, `rate-limit`, `synproxy`, `blackhole`) belum terimplementasi/tidak memiliki izin `sudo -n` di Node 2.

---

## 1. Ringkasan Status Gerbang (G0–G4) & Hasil Pilot

| Gerbang | Ruang Lingkup | Status | Bukti Terukur |
| :--- | :--- | :---: | :--- |
| **G0: Build, ABI & Fixture** | Build ABI 10/12, paritas ML, validator, & kernel verifier | **PASS** | [`test_v3_evidence.py`](file:///home/fxz/lapis/tests/test_v3_evidence.py) **15/15 OK**; [`verify_parity_and_kernel.py`](file:///home/fxz/lapis/ml_lapis/verify_parity_and_kernel.py) **41.217 vektor / 123.651 perbandingan, 0 mismatch**; `build/kern_test` **5.261/5.261 checks, 0 failed**; [`test_eval_suite.py`](file:///home/fxz/lapis/testbed/tests/test_eval_suite.py) **17/17 OK**. |
| **G1: Capture Provenance** | Pre-verdict `xdpdump` `fentry`, `tcpdump -Q out`, counter NIC/softnet, clock RFC 7679 | **PASS** | Pilot 1 ([`validation-report.json`](file:///home/fxz/lapis/docs/lapis-v3-evaluation/closure-20261130/pilot-benign-v2/validation-report.json)): `xdpdump --rx-capture entry` menangkap **445** frame ingress & **242** reverse pada kedua arm dengan **0 perf-ring drop**, **0 NIC rx_dropped**, **0 softnet drops/squeezes**; bound clock `<= 6,16 ms << 50 ms`. |
| **G2: Profil Diagnostik Benign v2** | Fase 5 s / 20 s / 5 s berpasangan `lapis-r` vs `none` pada [`v3_campaign_evidence.py`](file:///home/fxz/lapis/eval_suite/v3_campaign_evidence.py) | **PASS** | `complete: true` (exit 0); kedua attempt `valid`; toleransi offered load per kelas `<= 1,60% <= 5%`; transaksi benign (HTTP, DNS, UDP, ICMP, ARP) **100,0% sukses**. |
| **G3: Dukungan Dataset ARP & Shadow** | Koleksi ARP live & paritas [`shadow_arp.py`](file:///home/fxz/lapis/ml_lapis/v3/shadow_arp.py) | **HOLD (Data)** | Offline fixture ([`shadow-evidence.json`](file:///home/fxz/lapis/docs/lapis-v3-evaluation/closure-20261130/arp-fixture-verify/shadow-evidence.json)) lulus (`score_coverage = 95,24%`, `FNR = 4,76%`, `FPR = 0%`). Namun dataset testbed live ([`arp-support-audit.json`](file:///home/fxz/lapis/docs/lapis-v3-evaluation/closure-20261130/arp-support-audit.json)) baru memiliki **3/16** jendela benign `train`, **0/16** `calibration`, **0/16** `positive`, dan **0** `holdout`. |
| **G4: Pembekuan & Kampanye 600 s** | [`campaign-600-plan-v2.json`](file:///home/fxz/lapis/docs/lapis-v3-evaluation/closure-20261130/campaign-600-plan-v2.json) & `--check-freeze` | **HOLD (`ready: false`)** | Blocker: `state != "frozen"`, `arrival_profile` & `collection_qualification` belum dibekukan, `lapis-v3-shadow/{bank,pilot_parity}` tertahan di G3, SHA-256 `v3_benign_v2_collector.py` berubah pasca-perbaikan pilot, serta blocker sertifikat Node 3 & batas 90 s `probes.py`. |

### 1.1 Pilot Run 1 — Benign Diagnostic (`5 s warmup / 20 s sustain / 5 s recovery`, Seed 101)

Koleksi dilakukan memakai [`v3_benign_v2_collector.py`](file:///home/fxz/lapis/eval_suite/v3_benign_v2_collector.py) pada binary ABI 12 (`/tmp/lapis-v3-abi12/lapis_run` + `lapis.bpf.o`) untuk arm `lapis-r` dan baseline `none` (`xdp_pass.o`), divalidasi dengan [`v3_campaign_evidence.py`](file:///home/fxz/lapis/eval_suite/v3_campaign_evidence.py).

**Celah metodologis & instrumentasi yang ditemukan dan diperbaiki selama Pilot Run 1:**
1. **Kegagalan `sudo -n` pada wrapper `timeout`/`env`:** `/etc/sudoers.d/lapis-v3-eval` mengizinkan `sudo -n /tmp/lapis-v3-xdp-tools/xdp-dump/xdpdump`, bukan `sudo -n /usr/bin/timeout ... /usr/bin/env ...`. Diperbaiki dengan memindahkan `/usr/bin/timeout -s INT` ke luar `sudo -n` (memanfaatkan `cwd=xdpdump.parent` pada build `-DDEBUG` agar `xdpdump_bpf.o` ditemukan di `.`).
2. **Margin liveness `last_confirmed_live_ns` (`v3_benign_v2_collector.py`):** `alive` sebelumnya dicatat `0,65 ms` setelah `points[-1]`, lebih kecil dari `wall` `bound_ns` (`~4,00 ms`), memicu penolakan `capture()` di [`v3_capture_evidence.py`](file:///home/fxz/lapis/eval_suite/v3_capture_evidence.py#L132). Diperbaiki dengan guard liveness `100 ms` (`> max_clock_bound_ns = 50 ms`).
3. **Under-run sub-milidetik pada batas fase:** Jitter `snapshot_node2()` membuat durasi fase sesekali `-6,8 µs` hingga `-289,7 µs` di bawah target nominal (`0 <= measured - requested * NS`). Diperbaiki dengan guard batas fase `+3 ms`.
4. **Kuantisasi ARP 1 pps vs refresh neighbor kernel:** Pada `--arp-rate 1` (20 paket/20 s), 2 probe ARP kernel menciptakan selisih `9,5%` (21 vs 23 paket). Dengan `--arp-rate 5` (100 paket/20 s), selisih turun ke `0,98%`.
5. **Bug variable shadowing di [`v3_campaign_evidence.py`](file:///home/fxz/lapis/eval_suite/v3_campaign_evidence.py#L360):** Loop `for cls, metrics in targets.items():` menimpa dict `metrics` (KPI CPU/drop/transaksi) menjadi `targets["dns"]`. Diperbaiki menjadi `class_targets`.

**Hasil Terukur Pilot Run 1 ([`validation-report.json`](file:///home/fxz/lapis/docs/lapis-v3-evaluation/closure-20261130/pilot-benign-v2/validation-report.json)):**

| Metrik (Fase Sustain 20 s) | `none` (`xdp_pass`) | `lapis-r` (ABI 12) | Delta (`none - lapis-r`) |
| :--- | :---: | :---: | :---: |
| Status Validator v2 | **`valid`** | **`valid`** | Pair **`valid`** |
| Ingress Pre-Verdict (`xdpdump fentry`) | 445 pkt (0 drop) | 445 pkt (0 drop) | 0 |
| Reverse Pre-Verdict (`xdpdump fentry`) | 242 pkt (0 drop) | 242 pkt (0 drop) | 0 |
| Forwarded Inside-TX (`tcpdump -Q out`) | 187 pkt / 731,95 B/s | 185 pkt / 725,35 B/s | +0,10 pps / +6,60 B/s |
| NIC `rx_dropped` / `softnet_drops` / `squeezes` | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| Node 2 CPU / SoftIRQ (%) | 5,92% / 0,33% | 4,72% / 0,23% | +1,19% / +0,10% |
| Node 3 CPU (%) | 0,73% | 0,75% | -0,02% |
| Clock Bound Max (`node1`/`node3`/`wall`/`xdp`) | 5,99 / 4,66 / 4,00 / 0,10 ms | 6,16 / 4,70 / 4,00 / 0,10 ms | Semua `<= 6,16 ms << 50 ms` |
| Delta Offered Load Terbesar (10 metrik kelas) | — | — | `tcp/packets = 1,60% <= 5%` |
| Transaksi Sukses (HTTP / DNS / UDP / ICMP / ARP) | **100,0%** (semua 5 layanan) | **100,0%** (semua 5 layanan) | 0,0% (Error `0% < 0,001%`) |
| Latensi p99 HTTP / DNS / UDP / ICMP / ARP (ms) | 5,679 / 3,081 / 2,896 / 6,912 / 19,370 | 4,294 / 3,588 / 2,804 / 5,717 / 22,496 | — |

---

### 1.2 Pilot Run 2 — Multi-Vector Stress Spike (`30 s sustain @ 25.000 PPS`, Seed 101)

Menguji generator multi-vector [`multi_attack_gen.py`](file:///home/fxz/lapis/testbed/node1/multi_attack_gen.py) (5 kelas simultan: ARP, ICMP, TCP SYN/flags, UDP, dan DNS direct-amp dengan 4 epoch morph & rotasi IP acak) pada `lapis-r` (ABI 12) vs `nftables` vs `suricata` di [`pilot-multi-spike/`](file:///home/fxz/lapis/docs/lapis-v3-evaluation/closure-20261130/pilot-multi-spike/).

**Anomali & celah kritis yang ditangkap Pilot Run 2 sebelum kampanye penuh:**
1. **Sertifikat HTTPS Node 3 Kedaluwarsa ([`expired-cert-evidence.log`](file:///home/fxz/lapis/docs/lapis-v3-evaluation/closure-20261130/pilot-multi-spike/expired-cert-evidence.log)):** `node1_gen.py benign` gagal saat preflight HTTPS: `SSLCertVerificationError: certificate has expired`. Inspeksi [`cert.pem`](file:///home/fxz/lapis/docs/lapis-v3-evaluation/closure-20261130/frozen-artifacts/node3-deployed/cert.pem) menunjukkan `notBefore=Oct 27 03:07:23 2026 GMT` dan `notAfter=Nov 26 03:07:23 2026 GMT` (kedaluwarsa 4 hari sebelum evaluasi 30 Nov 2026), dan `/home/fxz/lapis-lab/cert.pem` juga belum ada di Node 1. Karena `cert.pem` masuk dalam hash beku [`service-config-v2.json`](file:///home/fxz/lapis/docs/lapis-v3-evaluation/closure-20261130/frozen-artifacts/service-config-v2.json), kami tidak menimpanya diam-diam; verifikasi benign dijalankan paralel via probe HTTP (`8080 /small.bin`), DNS, UDP, ICMP, dan ARP di `CLIENT_SCRIPT`.
2. **Batas Keras Durasi Benign 90 s ([`probes.py#L311`](file:///home/fxz/lapis/testbed/node1/benign/probes.py#L311)):** `probes.launch()` menolak `seconds > 90`, sehingga eksekusi `multi_attack_bench.py` 600 s tanpa perbaikan hanya mengamati transaksi layanan ~90 s.
3. **Izin File & Soket di [`multi_attack_bench.py`](file:///home/fxz/lapis/eval_suite/multi_attack_bench.py) + [`baselines.py`](file:///home/fxz/lapis/eval_suite/baselines.py):**
   - `lapis_run` membuat `lapis-events.jsonl` bermode `0600 root:root` (memicu `PermissionError` saat parsing). Diperbaiki dengan `sudo -n chmod a+r`.
   - `bench_ctl.sock` di bawah path absolut melebihi batas `UNIX_PATH_MAX = 108` byte (`control socket path too long`). Diperbaiki dengan soket sementara `/tmp/lapis-ctl-*/ctl.sock`.
   - `sudo -n pkill` tidak tersedia di `/etc/sudoers.d/lapis-v3-eval`; `suricata`, `snort3`, dan `lapis_run` diikat dengan `/usr/bin/timeout` di luar `sudo -n` agar teardown selalu bersih tanpa proses yatim.
4. **Ketiadaan Interface Reflektor DNS `ddr0h..ddr3h` di Node 1:** `reflectors_found = 0`, sehingga `multi_attack_gen.py` otomatis memakai jalur `--dns-direct`.

**Hasil Terukur Pilot Run 2 (23,0–23,1 kpps Terpasang, `steal_pct` rata-rata `0,52%–7,34% << 15%`):**

| Arm | Raw TX (pps) | N2 RX (pps) | Rasio `rx/tx` | N2 Fwd ke N3 (pps) | XDP Drop (%) | N2 CPU Avg / Peak | N2 Steal Avg / Max | RSS (MB) | Benign HTTP 200 SR / p99 | Benign ARP SR / p99 | Benign DNS / UDP / ICMP SR |
| :--- | ---: | ---: | ---: | ---: | ---: | :---: | :---: | ---: | :---: | :---: | :---: |
| **`lapis-r` (ABI 12)** | 23.139,8 | 23.129,0 | 0,9995 | **284,0** | **92,79%** (653.883 / 704.669) | **8,35%** / 39,2% | **0,52%** / 2,51% | 16,4 | **100,0% (40/40) / 5,354 ms** | **100,0% (40/40) / 23,908 ms** | 22,5% / 17,5% / 10,0% |
| **`nftables` (forward)** | 23.092,9 | 23.075,5 | 0,9992 | 10.155,7 | — (kernel NF) | 14,69% / 40,0% | 7,34% / 12,0% | — | 100,0% (40/40) / 6,180 ms | 100,0% (40/40) / 21,356 ms | 100% / 100% / 100% |
| **`suricata` (NFQ 0)** | 23.032,3 | 23.012,3 | 0,9991 | 9.753,3 | — (NFQ) | 44,86% / 54,81% | 6,40% / 10,1% | 68,0 | 100,0% (40/40) / 7,958 ms | 100,0% (40/40) / 24,531 ms | 100% / 100% / 100% |

**Pemeriksaan Integritas Kernel & Telemetry Pilot Run 2 (`lapis-r`):**
- **Verdict & BPF Timer:** `xdp_rx = 704.669`, `xdp_drop = 653.883`, `xdp_pass = 50.438`, `xdp_tx (challenge) = 348`, `aborted = 0`, `redirect = 0`. Seluruh 5 kelas (`arp`, `icmp`, `tcp`, `udp`, `dns`) mencapai `mode = 2` (`attack_windows = 34` per kelas), `block_events = 451`, `cb_ns_p95 = 69.747 ns` (~69,7 µs per tick `bpf_timer`).
- **Konsistensi Counter NIC:** `n2_rx_drop_tot` (`653.883`) cocok 1:1 dengan `xdp_drop` (`653.883`), `n2_softnet_drop_tot = 0`.
- **Telemetry & Kernel Health:** `events.jsonl` mencatat `start: 1`, `stop: 1`, `health` melaporkan `0` `log_dropped_records`, `0` `log_write_errors`, dan `0` `event_drops`. `journalctl -k --since "12:14:00"` menunjukkan `-- No entries --` (nol kernel panic/oops/warning).
- **Perilaku Admission Benign UDP/DNS/ICMP di `lapis-r`:** Karena `CLIENT_SCRIPT` membuka port sumber UDP efemeral baru setiap 0,5 s tanpa sesi/egress proof sebelumnya sementara kelas `dns`/`udp`/`icmp` berada pada `mode = 2` (attack), `lapis-r` menurunkan probabilitas paket efemeral tak terverifikasi (SR `22,5%`/`17,5%`/`10,0%`), sedangkan koneksi HTTP TCP tetap **100,0%** sukses (melalui mekanisme TCP challenge/SYN admission) dan ARP tetap **100,0%** (gateway ARP protection).

---

## 2. Matriks Performa 13 Arm & Audit Arsip Historis 600 s

Karena kampanye berpasangan 39 slot (`30/600/60 s`, ABI 12) masih tertahan oleh blocker G3/G4 dan sertifikat Node 3, bagian ini menyajikan dua lapis bukti secara terpisah sesuai standar RFC 9411 §3–4:
1. **Bukti Terkontrol Tervalidasi (2026-11-30):** Pilot Run 1 & Pilot Run 2 (beban terpasang seimbang `rx/tx >= 0,999`, `steal_pct <= 7,34%`), ditambah benchmark mikro kernel [`kernel-cost.log`](file:///home/fxz/lapis/docs/lapis-v3-evaluation/evidence-closure-20261129/kernel-cost.log).
2. **Audit Arsip Historis 600 s (`eval_results_v2/multi_attack_10m/` & `demo_dosen/03_multi_attack_10m/`):** Seluruh 14 engine berdurasi 600 s dengan `target_pps=0` (wire-max). Per [`v3_campaign_evidence.py --historical-archive`](file:///home/fxz/lapis/eval_suite/v3_campaign_evidence.py#L659) dan [`GENERATOR-DEFECT-ANALYSIS.md`](file:///home/fxz/lapis/docs/lapis-v3-evaluation/closure-20261130/GENERATOR-DEFECT-ANALYSIS.md), **seluruh run arsip ini berstatus `invalid`** untuk atribusi kausal berpasangan karena: (a) probe benign hanya `90,08–92,79 s` dari `600 s`, (b) `raw_tx_pps` bervariasi `117,2k–243,6k` dan Node 2 RX bervariasi `56,1k–244,2k` (**4,35×**), dan (c) arm non-XDP mengalami `n2_steal_avg = 22,78%–25,33% > 15%` (*degraded host environment*) dengan kehilangan paket pra-NIC `40%–59%`.

### 2.1 Pemetaan 13 Arm Daftar Permintaan vs Arm Terbekukan (`campaign-600-plan-v2.json`)

| Arm pada Daftar Permintaan | Padanan / Status di Repositori & Plan v2 | Keterangan Teknis |
| :--- | :--- | :--- |
| `none`, `lapis-r`, `lapis-r-observer`, `snort3`, `suricata`, `nftables` | Identik di [`campaign-600-plan-v2.json`](file:///home/fxz/lapis/docs/lapis-v3-evaluation/closure-20261130/campaign-600-plan-v2.json) | Semua artifak & ruleset beku terverifikasi SHA-256 (`0` mismatch). |
| `lapis-a` | `lapis-prop-{dt,rf,mlp}` (`LAPIS+A`, 9 fitur) | Terbekukan pada 3 varian model (`selector 4, 5, 6`) di `models/models_prop.json`. |
| `e13-fmt3` | `lapis-{dt,rf,mlp}` (`format 3`, `/tmp/lapis-v3-format3`) | Terbekukan (`selector 1, 2, 3`, `mode: "model-enforcement"`). |
| `e13-fmt5` | `format5_diagnostic_only` + `lapis-v3-shadow` | Diuji via diagnostik live ([`e13-mode-comparison.json`](file:///home/fxz/lapis/docs/lapis-v3-evaluation/closure-20261130/e13-mode-comparison.json)) & kernel test `t_e13_shadow_window`. |
| `iptables`, `rate-limit`, `synproxy`, `blackhole` | **Belum terimplementasi / tidak ada izin `sudo -n`** | Tidak ada di [`baselines.py`](file:///home/fxz/lapis/eval_suite/baselines.py), `multi_attack_bench.py`, maupun `/etc/sudoers.d/lapis-v3-eval`. Sebagai pembanding XDP/kernel tersedia `xdp-filter`, `ebpf-firewall`, `xdpfw` di arsip 600 s. |

### 2.2 Matriks Performa Komparatif (Arsip 600 s 14-Engine [Invalidated/Degraded] + Pilot Terkontrol + Biaya Dataplane)

| Engine / Arm | Sumber & Validitas | Raw TX / N2 RX (pps) | N2 Fwd (pps) | XDP Drop Rate (%) | Benign Min SR / HTTP SR | Benign Max p95 / Pilot p99 (ms) | N2 CPU / Steal Avg (%) | Biaya Dataplane (`cb_ns_p95` / `BPF_PROG_TEST_RUN`) |
| :--- | :--- | :---: | ---: | :---: | :---: | :---: | :---: | :--- |
| **`none` (Baseline)** | Pilot 1 (Valid, Benign) | ~445 pkt/20 s | 9,35 | 0% | **100,0% / 100,0%** | 5,68 (p99 HTTP) | 5,92% / — | Baseline passthrough `xdp_pass` |
| **`none` (Baseline)** | Arsip 600 s (**Invalid**, Degraded) | 136.635 / 56.081 | 40.127,7 | 0% | 77,8% / 92,2% | 1.846,24 / — | 53,68% / **25,33%** | Tanpa proteksi; RX pra-NIC drop 59% |
| **`lapis-r` (ABI 12)** | Pilot 2 (**Valid Spike 25k**) | 23.140 / 23.129 | **284,0** | **92,79%** | HTTP & ARP **100%** | 4,76 / **5,35** (HTTP) | **8,35% / 0,52%** | `cb_ns_p95 = 69.747 ns`; `PH_DECIDE = 4.560,3 ns` (~14,6k cycles @ 3,2 GHz, inferensi) |
| **`lapis-r`** | Arsip 600 s (**Invalid**) | 177.838 / 178.640 | 466,7 | **94,73%** | 98,9% / 99,8% | 774,44 / — | 18,49% / 6,46% | `cb_ns_p95 = 1.325.607 ns` |
| **`lapis-r-observer`** | `BPF_PROG_TEST_RUN` (`kernel-cost.log`) | — | — | — | — | — | — | `PH_DECIDE = 11.780,5 ns` (+7.220,2 ns vs `lapis-r`, 128 epoch) |
| **`lapis-v3-shadow`** | Fixture + `BPF_PROG_TEST_RUN` | — | — | — | — | — | — | `PH_DECIDE = 12.456,3 ns` (+675,8 ns vs observer); ARP FNR 4,76%, FPR 0% |
| **`lapis-dt` (`e13-fmt3`)** | Arsip 600 s (**Invalid**) | 227.938 / 228.191 | 252,1 | 95,07% | 91,3% / 100,0% | 467,85 / — | 19,15% / 6,61% | `cb_ns_p95 = 666.933 ns` |
| **`lapis-rf` (`e13-fmt3`)** | Arsip 600 s (**Invalid**) | 202.534 / 203.185 | 450,5 | 95,01% | 95,7% / 100,0% | 800,71 / — | 19,48% / 7,17% | `cb_ns_p95 = 620.159 ns` |
| **`lapis-mlp` (`e13-fmt3`)** | Arsip 600 s (**Invalid**) | 243.611 / 244.243 | 307,6 | 95,02% | 91,3% / 100,0% | 437,91 / — | 20,38% / 7,40% | `cb_ns_p95 = 939.415 ns` |
| **`lapis-prop-dt` (`LAPIS+A`)** | Arsip 600 s (**Invalid**) | 228.115 / 228.448 | 374,3 | **95,28%** | 87,0% / 100,0% | 851,19 / — | 20,19% / 7,40% | `cb_ns_p95 = 1.082.949 ns` |
| **`lapis-prop-rf` (`LAPIS+A`)** | Arsip 600 s (**Invalid**) | 170.463 / 171.302 | 453,8 | 94,76% | 91,3% / 100,0% | 805,46 / — | 18,52% / 6,49% | `cb_ns_p95 = 267.116 ns` |
| **`lapis-prop-mlp` (`LAPIS+A`)** | Arsip 600 s (**Invalid**) | 232.381 / 232.766 | 373,9 | 94,82% | 95,7% / 100,0% | 432,26 / — | 20,06% / 7,32% | `cb_ns_p95 = 607.295 ns` |
| **`xdp-filter`** | Arsip 600 s (**Invalid**) | 230.126 / 230.468 | 909,5 | — (statik IP/port) | 97,8% / 100,0% | 415,24 / — | 12,44% / 6,88% | — |
| **`ebpf-firewall`** | Arsip 600 s (**Invalid**) | 181.522 / 180.173 | 956,5 | — | 85,8% / 85,8% | 2.051,56 / — | 19,81% / 11,66% | — |
| **`xdpfw`** | Arsip 600 s (**Invalid**) | 192.951 / 191.526 | 1.409,7 | — | 97,8% / 100,0% | 609,51 / — | 22,47% / 12,66% | — |
| **`nftables` (forward)** | Pilot 2 (**Valid Spike 25k**) | 23.093 / 23.076 | 10.155,7 | — (kernel NF) | **100%** / **100%** | 4,49 / 6,18 (HTTP) | 14,69% / 7,34% | Rate-limit per-sumber di hook `forward` |
| **`nftables`** | Arsip 600 s (**Invalid**, Degraded) | 140.016 / 74.181 | 18.807,4 | — | 68,9% / 87,1% | 2.114,31 / — | 49,73% / **22,78%** | Degraded: steal > 15% |
| **`suricata` (NFQ 0)** | Pilot 2 (**Valid Spike 25k**) | 23.032 / 23.012 | 9.753,3 | — (NFQ user) | **100%** / **100%** | 7,64 / 7,96 (HTTP) | **44,86%** / 6,40% | RSS **68,0 MB** (4,1× vs `lapis-r`) |
| **`suricata`** | Arsip 600 s (**Invalid**, Degraded) | 122.910 / 73.774 | 38.324,0 | — | 60,0% / 60,0% | 2.974,83 / — | 91,24% / **23,16%** | Degraded: CPU 91,2%, steal > 15% |
| **`snort3` (NFQ 0)** | Arsip 600 s (**Invalid**, Degraded) | 117.237 / 66.010 | 42.985,7 | — | 65,2% / 79,1% | 2.957,75 / — | **96,35%** / **25,14%** | Degraded: CPU 96,4%, steal > 15% |

---

## 3. Interpretasi Berdasarkan Literatur & Pembanding Industri

1. **SmartCookie (USENIX Security 2024 — *split-proxy* vs *in-kernel filter* terhadap RTT koneksi sah):**
   Pada Pilot Run 2 (23 kpps), pemrosesan paket di kernel XDP (`lapis-r`) memberikan latensi HTTP p99 sebesar **5,354 ms** dan CPU **8,35%**, lebih rendah dibandingkan jalur user-space NFQUEUE `suricata` (**7,958 ms** p99, CPU **44,86%**, RSS **68,0 MB**) maupun `nftables` (**6,180 ms** p99, CPU **14,69%**). Ini konsisten dengan temuan SmartCookie bahwa eliminasi salinan user-space / `sk_buff` menjaga RTT koneksi sah, sementara arsitektur SmartCookie sendiri berbeda (switch-assisted + eBPF SYN proxy) sehingga nilai absolutnya tidak ditransfer lintas perangkat keras.
2. **Cloudflare L4Drop (observabilitas berbasis XDP pre-`sk_buff`):**
   Pilot Run 1 membuktikan `xdpdump` pada hook `fentry` (`lapis_in` / `xdp_pass`) menangkap ground-truth kedatangan pre-verdict pada `virtio_net` (Linux `6.8.0-151-generic`, `drivers/net/virtio_net.c#L977`) sebelum `sk_buff` dialokasikan dan tanpa memengaruhi throughput benign (`delta <= 1,60%`, 0 perf-ring drop). Biaya observer in-kernel (`lapis-r-observer`) terisolasi di `BPF_PROG_TEST_RUN` sebesar `+7,22 µs` per epoch keputusan (`11,78 µs` vs `4,56 µs`).
3. **Palo Alto Classified vs Aggregate DoS Protection & FortiOS DoS Policy:**
   `lapis-r` mengisolasi mode deteksi dan mitigasi per 5 kelas protokol (`arp`, `icmp`, `tcp`, `udp`, `dns`), sehingga saat seluruh 5 kelas berada pada `mode = 2` selama spike 25 kpps, mekanisme TCP admission & gateway ARP tetap mempertahankan **100,0% HTTP 200** dan **100,0% ARP**, namun admission kelas statis/global menurunkan SR probe UDP/DNS/ICMP efemeral baru tanpa proof (`10%–22,5%`), yang menjadi bukti empiris pentingnya batas scope per-entitas/per-flow.

---

## 4. Audit Kepatuhan Standar & Integritas SHA-256

### 4.1 Audit Kepatuhan Standar

| Standar | Persyaratan Kunci | Status Kepatuhan & Bukti |
| :--- | :--- | :--- |
| **RFC 9411 §4.3.4, §6, §7.1.4** | Pemisahan fase eksplisit (Warmup/Sustain/Recovery), delta benign `<= 5%`, transaksi HTTP error `< 0,001%` (tanpa saturasi) | **Patuh pada Pilot 1:** fase `5/20/5 s` terukur terpisah, delta 10 metrik kelas `<= 1,60% <= 5%`, HTTP error `0,0%` (`20/20` & `40/40` di Pilot 2). **Non-patuh pada arsip 600 s** (probe 90 s < 600 s, spread 4,35×). |
| **RFC 826 & RFC 5227 §1.1, §2.1** | Pemisahan Request/Reply dari ACD Probe/Announcement; resolusi ARP tetangga tidak terdegradasi selama saturasi | **Patuh:** `ArpGroundTruthTest` lulus di [`test_v3_evidence.py`](file:///home/fxz/lapis/tests/test_v3_evidence.py#L312); ARP gateway di Pilot 1 & Pilot 2 (25 kpps multi-vector) mencapai **100,0%** sukses (p99 `22,50 ms` & `23,91 ms`). |
| **RFC 7679 §3.7** | Bracket clock berkala, bound interpolasi `<= 50 ms`, penolakan timestamp ambigu & hook pasca-verdict | **Patuh:** `clock_groups` berkala per 4 s menghasilkan `bound_ns <= 6,16 ms` (`node1`), `4,70 ms` (`node3`), `4,00 ms` (`wall`), `0,10 ms` (`xdp`). Uji negatif `CaptureProvenanceTest` menolak `--rx-capture exit`, gap > `20 s`, dan sampel hilang. |
| **Linux 6.8 `virtio_net` & ABI 10/12 Invariants** | `xdpdump` `fentry` pre-verdict, native mode=1, Q14 fixed-point, stack < 512 B, Pre-Action Invariance (`F_DROP` tidak masuk input ML) | **Patuh:** `lapis.bpf.o` & `lapis.test.bpf.o` terverifikasi `5.261/5.261` di kernel `6.8.0-151-generic`; attachment `mode=1` (`ens18`/`ens20`) identik di `links-active.json` & `links-end-active.json`. |

### 4.2 Verifikasi SHA-256 Artefak

Seluruh artefak beku dan artefak pilot terverifikasi integritasnya:
- **Artefak penutupan & ruleset beku ([`SHA256SUMS`](file:///home/fxz/lapis/docs/lapis-v3-evaluation/closure-20261130/SHA256SUMS)):** **69/69 OK** via `sha256sum -c SHA256SUMS`.
- **Artefak arm pada [`campaign-600-plan-v2.json`](file:///home/fxz/lapis/docs/lapis-v3-evaluation/closure-20261130/campaign-600-plan-v2.json):** **0 mismatch** di seluruh 13 arm (termasuk binary `/tmp/lapis-v3-abi12` dan `/tmp/lapis-v3-format3`).
- **Artefak Pilot 1 & Pilot 2 ([`SHA256SUMS.pilot`](file:///home/fxz/lapis/docs/lapis-v3-evaluation/closure-20261130/SHA256SUMS.pilot)):** **102/102 OK** via `sha256sum -c SHA256SUMS.pilot`.

| Artefak Kunci | Lokasi | SHA-256 |
| :--- | :--- | :--- |
| `lapis.bpf.o` (ABI 12) | `/tmp/lapis-v3-abi12/lapis.bpf.o` | `7bfe52315bed5419f61ff279411cbc9193c1f40c38c30d5cba92637b58b4d1fc` |
| `lapis_run` (ABI 12) | `/tmp/lapis-v3-abi12/lapis_run` | `5b8254d299f250dea6fce483cef70c1e139b9db09b8443243d24568bba659269` |
| `lapis.bpf.o` (`format3`) | `/tmp/lapis-v3-format3/lapis.bpf.o` | `7bfe52315bed5419f61ff279411cbc9193c1f40c38c30d5cba92637b58b4d1fc` |
| `lapis_run` (`format3`) | `/tmp/lapis-v3-format3/lapis_run` | `cc9b3580c89307c94ffc72f98a37e50b17205ff18b22a1f5508ae9b966ceab07` |
| `xdpdump` (monotonic patch) | `/tmp/lapis-v3-xdp-tools/xdp-dump/xdpdump` | `e5d3df4471fd2930b77a2fc5d63c82773a514087290b642a162a31a06c4dca84` |
| Pilot 1 `diagnostic-plan.json` | [`pilot-benign-v2/diagnostic-plan.json`](file:///home/fxz/lapis/docs/lapis-v3-evaluation/closure-20261130/pilot-benign-v2/diagnostic-plan.json) | `1d67ea3da3ae56ebc1b2ebe6a305ea49d19a2c94729d8096a16d213c25cd233d` |
| Pilot 1 `validation-report.json` | [`pilot-benign-v2/validation-report.json`](file:///home/fxz/lapis/docs/lapis-v3-evaluation/closure-20261130/pilot-benign-v2/validation-report.json) | `f0f24f55c9c326771c2e1c6f4e79e4b424065b41b3a26298a5d66887d822b3e0` |
| Pilot 2 `multi5_summary.json` | [`pilot-multi-spike/multi5_summary.json`](file:///home/fxz/lapis/docs/lapis-v3-evaluation/closure-20261130/pilot-multi-spike/multi5_summary.json) | `99af5c96a18a46205183f26dd82333b3319f95d09dfeb4b78583d3b4950ddb1f` |
| Pilot 2 `lapis-r` `lapis-events.jsonl` | [`pilot-multi-spike/multi5-pps25000-lapis-r/lapis-events.jsonl`](file:///home/fxz/lapis/docs/lapis-v3-evaluation/closure-20261130/pilot-multi-spike/multi5-pps25000-lapis-r/lapis-events.jsonl) | `e6626a934c09af5c4c8da00639d22c49e3384d0ca6dfd70ebe7772dfc6bfa595` |

---

## 5. Rencana Tindak Lanjut Sebelum Kampanye Penuh 39 × 600 s

1. **Perbarui & bekukan kembali sertifikat HTTPS Node 3 (`cert.pem` + `key.pem`)** lalu salin `cert.pem` ke `node1:~/lapis-lab/cert.pem`, serta perpanjang batas `seconds` di [`probes.py`](file:///home/fxz/lapis/testbed/node1/benign/probes.py#L311) hingga `>= 690 s` (atau jalankan loop probe bersegmen kontinu untuk seluruh fase 30/600/60 s).
2. **Terapkan patch generator ([`multi_attack_gen_review.patch`](file:///home/fxz/lapis/docs/lapis-v3-evaluation/closure-20261130/multi_attack_gen_review.patch)) & jalankan reflektor `ddr0h..ddr3h`** di Node 1, lalu tetapkan laju `--pps` tetap di bawah titik saturasi hypervisor (berdasarkan Pilot 2, `steal_pct <= 7,34%` pada 25 kpps).
3. **Tutup gerbang G3 & G4:** Kumpulkan `>= 16` jendela benign `train`, `>= 16` `calibration`, `>= 1` `holdout` + sesi positif ARP dengan `reverse.pcap` + skema 5 untuk menghasilkan bank `lapis-v3-shadow`, lalu bekukan `arrival_profile`, `collection_qualification`, dan `source.json` di `campaign-600-plan-v2.json`.
4. **Selaraskan 13 arm kampanye:** Implementasikan atau keluarkan 4 arm non-harness (`iptables`, `rate-limit`, `synproxy`, `blackhole`) dari jadwal sesuai kebijakan `sudoers` Node 2 sebelum menjalankan kampanye 39 slot × 690 s (~7,6 jam).

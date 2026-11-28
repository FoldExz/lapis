# LAPIS

LAPIS (Layered Admission and Protection In-kernel System) memitigasi trafik
DDoS ARP, ICMP, TCP, UDP, dan DNS di ingress Linux dengan eBPF/XDP. Operator
mengelola kebijakan melalui `lapisctl` atau WebUI.

LAPIS berjalan sebagai lapisan mitigasi ingress di edge Linux. Deteksi adaptif
mempunyai satu target IPv4 per instance. Aturan blokir sementara dan permanen bisa mencakup
host IPv4 tambahan yang trafik masuknya terlihat di interface Outside.
Rincian penempatan dan batas cakupan ada di [panduan operator](docs/CONTROL-PLANE.md#di-mana-lapis-dipasang).

Mode Inline memakai dua NIC. Mode Host memakai satu NIC dengan XDP ingress
dan pengamat egress TCX atau `clsact`. Daemon menerbitkan konfigurasi, layanan,
dan model sebagai satu bundel. Kernel memulihkan kebijakan sebelumnya jika
tenggat `confirmed commit` habis. [Panduan Host](docs/CONTROL-PLANE.md#host-topology)

---

## Panduan WebUI

Pilih **Operator guide** di sidebar setelah login. Panduan ini menjelaskan cara
memasang XDP, melihat trafik, dan menerapkan perubahan kebijakan dengan opsi
rollback. Baca langkah yang sama di [panduan operator](docs/CONTROL-PLANE.md#webui-operator-guide).
Untuk menyiapkan akun dan menjalankan server, ikuti [pemasangan WebUI](docs/CONTROL-PLANE.md#pemasangan-webui).
Untuk grafik dengan pemilih rentang waktu, hubungkan [Grafana ke History](docs/CONTROL-PLANE.md#connect-grafana-to-history).
Untuk perubahan tampilan, ikuti [acuan desain dan pengujian WebUI](docs/CONTROL-PLANE.md#webui-design-and-verification).
Untuk bimbingan, ikuti [demo live dan training PC](demo_dosen/README_DEMO_DOSEN.md#demo-live-dari-node-2).

## Struktur Direktori

| Direktori / File | Peran |
| :--- | :--- |
| `bpf/` | Program XDP, pemeriksaan paket, timer, dan definisi map |
| `include/` | Tipe data bersama, konfigurasi, parser, dan penghitung |
| `models/` | **In-Kernel ML Weights** — bobot model integer/Q14 bebas floating-point (`models.h` untuk PC-DT/RF/MLP, `models_prop.h` untuk WM-DT/RF/MLP) |
| `user/` | **Control Plane Daemon & CLI** — daemon termodularisasi (`lapis_run.c`, `daemon_state.*`, `cfg_store.*`, `acl_blocks.*`, `netif_xdp.*`, `ctl_server.*`, `telemetry.*`), `lapisctl.c`, dan `lapis_control.h` (XDP `bpf_link`, discovery NIC, standby mode, Unix socket RFC 6241 confirmed-commit, Commit Tree bercabang, JSONL logger) |
| `ui/` | **Web Management Console** — `lapis_webui.py` + paket `ui/lapis_ui/` (`server.py`, `daemon_client.py`, `telemetry_log.py`, `templates.py`, `auth.py`) dan ES modules di `ui/static/` (CSP3 nonce, Tailscale OOB, Commit Tree & Diff Inspector, mobile responsive) |
| `deploy/` | **Production Deployment** — systemd unit terhardening (`lapisd.service`, `lapis-webui.service` dengan isolasi cgroups v2) dan `logrotate/lapis` |
| `ml_lapis/` | Ekstraksi fitur E13, pelatihan model per kelas, dan uji paritas C dengan Python |
| `ml_proposal/` | Model multikelas untuk demo pengujian dosen |
| `testbed/` | **3-Node Testbed (Proxmox VE)** — konfigurasi terpusat (`config.env`), generator serangan & multi-attack (`node1/`), controller/recorder (`node2/`), layanan target (`node3/`), dan unit tests (`tests/`) |
| `eval_suite/` | **Suite Evaluasi & Benchmark** — perbandingan baseline (`nftables`, `Suricata`, `Snort 3`), sweep PPS/window/netem, breaking point saturasi, dan multi-attack 10 menit |
| `monitoring/` | **Observability** — Prometheus exporter zero-dependency (`lapis_exporter.py`), `prometheus.yml`, dan dashboard Grafana (`grafana-lapis-dashboard.json`) |
| `tests/` & `tools/` | **Self-Tests & Utilities** — host C/emulasi (`prim_test`, `security_host`, `protocol_state_host`, `control_plane_host`, `window_stress`), verifier kernel (`kern_test`, `e2e`), WebUI (`test_webui.py`), dan validasi live (`validate_node2.sh`, `test_control_plane.sh`) |
| `docs/` | [Panduan operator](docs/CONTROL-PLANE.md), [spesifikasi arsitektur & kontrak E13](docs/ARSITEKTUR-DUAL-MODE-DAN-ADAPTIVE-ML.md), dan [panduan produksi](docs/DEPLOYMENT-PRODUCTION.md) |

---

## Model deteksi

Pilih model yang tersedia di profil build melalui `--model`, `lapisctl`, atau WebUI.

| Selector | Kode | Tipe |
| :--- | :--- | :--- |
| `r` | `0` | **LAPIS-R** — deterministik berbasis aturan (fallback default) |
| `dt`, `rf`, `mlp` | `1..3` | **PC-DT / PC-RF / PC-MLP** — per-class Evidence Vector E13 (`ml_lapis/`) |
| `prop-dt`, `prop-rf`, `prop-mlp` | `4..6` | **WM-DT / WM-RF / WM-MLP** — window-multiclass 9 fitur (`ml_proposal/`) |

### Profil build

| Profil | Perintah | Keluaran | Selector |
| :--- | :--- | :--- | :--- |
| `demo` (default) | `make PROFILE=demo all` | `build/` | LAPIS-R, E13, dan Proposal untuk pengujian dosen |
| `production` | `make PROFILE=production all` | `build-production/` | LAPIS-R dan E13 |

Gunakan direktori keluaran berbeda jika mengatur `OUT` sendiri. Untuk membuat
paket staging produksi, jalankan `make PROFILE=production install DESTDIR=/path/to/stage`.
Proses rilis tetap mengikuti gate untuk topologi, model, dan kapasitas yang
dipakai. Lihat [profil instalasi](docs/CONTROL-PLANE.md#profil-instalasi).

Gunakan data yang dikumpulkan sendiri untuk pelatihan, tuning, dan evaluasi
model berikutnya. Dataset publik yang sudah ada menjadi arsip eksperimen terdahulu.

---

## Quick Start

### 1. Build & Uji Host (tanpa root / tanpa NIC)

Build memakai clang-18, libbpf, dan Python 3 untuk konversi bank model.

```bash
make all
make test-host protocol-host stress-host test-testbed
```

### 2. Jalankan daemon di Node 2

```bash
# Mode standby untuk memilih antarmuka setelah daemon berjalan
sudo ./build/lapis_run build/lapis.bpf.o --standby /tmp/lapis.jsonl

# Atau langsung attach ke pasangan NIC data-plane:
sudo ./build/lapis_run build/lapis.bpf.o ens18 ens20 /tmp/lapis.jsonl \
  --replace-log --require-native --enforce --model rf --pin-dir /sys/fs/bpf/lapis/abi10

```

Gunakan WebUI dan daemon dari build yang sama. Panduan pemasangan mencakup
akun administrator, layanan, dan akses HTTPS melalui Tailscale. [Pemasangan WebUI](docs/CONTROL-PLANE.md#pemasangan-webui)

### 3. Kontrol via CLI (`lapisctl`)

```bash
sudo ./build/lapisctl STATUS
sudo ./build/lapisctl GET interfaces
sudo ./build/lapisctl ATTACH ens18 ens20
sudo ./build/lapisctl SET mode enforce
sudo ./build/lapisctl VALIDATE
sudo ./build/lapisctl COMMIT 30
sudo ./build/lapisctl CONFIRM
```

### 4. Validasi Kernel, ML, & Evaluasi

```bash
# Validasi BPF verifier & native XDP di Node 2
bash tools/validate_node2.sh

# Uji live control plane (confirmed-commit, rollback, blocklist guard)
bash tools/test_control_plane.sh

# Training & ekspor ulang model ML
make ml-lapis
make PROFILE=demo ml-proposal

# Evaluasi lengkap & multi-attack 10 menit
bash run_eval_suite_v2.sh
bash eval_suite/run_multi_attack_10m.sh
```

---

## Panduan Lanjutan

- **Control Plane, CLI, WebUI & Systemd:** [`docs/CONTROL-PLANE.md`](docs/CONTROL-PLANE.md)
- **Topologi 3-VM Proxmox VE & Generator Testbed:** [`testbed/README.md`](testbed/README.md)
- **Evaluasi Baseline, Breaking Point & Multi-Attack:** [`eval_suite/README.md`](eval_suite/README.md)
- **Pipeline ML E13 & 9-Fitur:** [`ml_lapis/README.md`](ml_lapis/README.md) · [`ml_proposal/README.md`](ml_proposal/README.md)

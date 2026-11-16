# Panduan Terpadu Sistem LAPIS (ABI 8) & Testbed 3-VM Proxmox VE

Dokumen ini menjelaskan arsitektur **LAPIS (Layered Admission and Protection In-kernel System) ABI 8**, struktur direktori berbasis *best practice* eBPF/XDP ([`xdp-project/xdp-tools`](https://github.com/xdp-project/xdp-tools/blob/master/lib/libxdp/README.org), [`libbpf/libbpf-bootstrap`](https://github.com/libbpf/libbpf-bootstrap)) dan metodologi testbed [RFC 9411 §4](https://www.rfc-editor.org/rfc/rfc9411.html), tabel pemetaan path *Before vs. After*, konfigurasi terpusat `testbed/config.env`, serta prosedur pengujian dampak serangan dan mitigasi.

## 1. Spesifikasi Lingkungan Uji Virtual (Proxmox VE)

Pengujian dijalankan pada satu mesin fisik yang dibagi menjadi tiga Virtual Machine (VM) terisolasi di atas Proxmox VE sesuai prinsip *Isolated Test Environment* (ITE) pada [RFC 6815](https://www.rfc-editor.org/rfc/rfc6815.html) dan [RFC 9411](https://www.rfc-editor.org/rfc/rfc9411.html):

| Komponen | Spesifikasi Detail |
| :--- | :--- |
| **Hardware Fisik** | HP Z240 SFF Workstation |
| **Prosesor (CPU)** | Intel Core i5-6500 @ 3.20 GHz (4 Cores, 4 Threads) |
| **Memori Fisik (RAM)** | 16 GB DDR4 |
| **Hypervisor** | Proxmox VE 9.2.2 (Kernel `7.0.2-6-pve`) |
| **Sistem Operasi Guest** | Ubuntu Server 24.04 LTS (Kernel 6.8 pada Node 2) |
| **Alokasi RAM VM** | 4 GB per VM (Total 12 GB untuk 3 VM) |
| **Alokasi vCPU VM** | Node 1: `3 vCPU` · Node 2: `2 vCPU` · Node 3: `2 vCPU` |
| **NIC Virtual** | VirtIO (`single-queue`, MTU `1500` untuk mendukung `XDP_FLAGS_DRV_MODE` / native XDP) |
| **Perangkat Lunak Utama** | Python 3 (`testbed/`), Clang/LLVM 18, `libbpf`, `tcpdump` |

## 2. Pemetaan Topologi Jaringan & Peran Antarmuka

Ketiga VM memisahkan **jalur trafik eksperimen**, **jalur klien benign & reflektor DNS**, serta **jalur manajemen SSH** agar trafik kontrol tidak masuk ke dalam counter paket XDP (`counter_scope="attachment_all_ingress"`):

| Node / Peran | Antarmuka | Alamat IP / MAC | Fungsi di Dalam Sistem |
| :--- | :--- | :--- | :--- |
| **Node 1** (`testbed/node1/`) | `ens18` | `192.168.10.1/24` (MAC `bc:24:11:a5:19:b8`) | **Antarmuka Pengirim Stimulus (`node1_gen.py run`):** Mengirim frame *raw-Ethernet* bergrid waktu absolut langsung ke MAC `ens18` Node 2 (`bc:24:11:62:80:25`). |
| **Node 1** (`testbed/node1/`) | `ens21` | `192.168.10.100/24` s/d `192.168.10.107/24` | **Jalur Klien Benign & Egress Reflektor DNS:** Antarmuka kernel di subnet luar (`192.168.10.0/24`, rute ke `192.168.20.0/24 via 192.168.10.2`) yang dipakai `node1_gen.py benign` (`testbed/node1/benign/`) untuk mengirim 7 protokol aplikasi sah (HTTP, HTTPS, SSH, DNS, UDP, ICMP, ARP) sekaligus antarmuka keluar tabel routing `122` milik 4 namespace reflektor DNS (`ddos-ref-0..3`: `198.18.0.2, .6, .10, .14`). |
| **Node 1** (`testbed/node1/`) | `ens19` | `10.0.0.101/24` | **Jaringan Orkestrasi Internal:** Jalur SSH/SCP dari Node 2 (`lapis_controller.py`). |
| **Node 1** (`testbed/node1/`) | `tailscale0` | `100.74.72.53/32` | **Akses Manajemen Remote:** Koneksi VPN administrasi host. |
| **Node 2** (`bpf/`, `user/`, `testbed/node2/`) | `ens18` (`outside_if`) | `192.168.10.2/24` (MAC `bc:24:11:62:80:25`) | **Ingress Luar XDP & Perekam `ingress.pcap`:** Menerima seluruh trafik dari Node 1 (`ens18` & `ens21`). Pada pass `calibrate` (LAPIS mati), `ingress.pcap` menjadi bukti kedatangan (*arrival proof*); pada pass `lapis` (LAPIS aktif), `ingress.pcap` merekam trafik *post-XDP*. |
| **Node 2** (`bpf/`, `user/`, `testbed/node2/`) | `ens20` (`inside_if`) | `192.168.20.2/24` (MAC `bc:24:11:0d:a6:a6`) | **Ingress Dalam (Reverse Evidence) & Egress ke Server (`egress.pcap`):** Melihat paket balasan dari Node 3 (`192.168.20.3`) untuk mengisi bukti protokol (`tcp_hs`, `tcp_flow`, `dns_q`, `icmp_echo`, `udp_assoc`) sekaligus tempat perekaman trafik yang diteruskan menuju Node 3 (`egress.pcap`). |
| **Node 2** (`bpf/`, `user/`, `testbed/node2/`) | `ens19` | `10.0.0.102/24` | **Jaringan Orkestrasi Internal:** Mengendalikan Node 1 (`10.0.0.101`) dan mengambil sampel counter layanan dari Node 3 (`10.0.0.103`) via SSH/SCP. |
| **Node 2** (`bpf/`, `user/`, `testbed/node2/`) | `tailscale0` | `100.111.15.8/32` | **Akses Manajemen Remote:** Koneksi VPN ke Node 2. |
| **Node 3** (`testbed/node3/`) | `ens18` | `192.168.20.3/24` (MAC `bc:24:11:09:05:7e`) | **Antarmuka Layanan Target (`node3_service.py`):** Menjalankan layanan UDP Echo (`9000, 9001, 9002`, `SO_RCVBUF` 4 MiB), DNS otoritatif `*.lab.test` (`53`, standar & EDNS0 [RFC 6891](https://www.rfc-editor.org/rfc/rfc6891.html)), HTTP (`8080`), HTTPS (`8443`), dan SSH (`22`), dengan rute balik ke `192.168.10.0/24` dan `198.18.0.0/24 via 192.168.20.2`. |
| **Node 3** (`testbed/node3/`) | `ens19` | `10.0.0.103/24` | **Jaringan Orkestrasi Internal:** Tempat Node 2 menyalin snapshot metrik atomik `/run/lapis-node3.json`. |
| **Node 3** (`testbed/node3/`) | `tailscale0` | `100.79.190.25/32` | **Akses Manajemen Remote:** Koneksi VPN ke Node 3. |

## 3. Struktur Direktori Baru & Tabel Pemetaan Path (*Before vs. After*)

Struktur direktori memisahkan **komponen inti perangkat lunak NIPS (`bpf/`, `include/`, `models/`, `user/`, `tests/`)** dari **infrastruktur penguji 3-VM (`testbed/{common,node1,node2,node3,tests}`)** sesuai standar [`libbpf-bootstrap`](https://github.com/libbpf/libbpf-bootstrap) dan pembagian peran testbed [RFC 9411 §4](https://www.rfc-editor.org/rfc/rfc9411.html):

| Komponen / Fungsi | Path Sebelumnya (*Before*) | Path Baru (*After*) | Catatan Kompatibilitas |
| :--- | :--- | :--- | :--- |
| **Konfigurasi `.env` Terpusat** | *(Tidak ada)* | `testbed/config.env` + `testbed/common/env.py` | Dibaca otomatis oleh semua skrip di `testbed/`; tidak perlu lagi mengetik flag IP/MAC/interface berulang kali. |
| **Header Model ML In-Kernel** | `generated/models.h` | `models/models.h` | Flag `-Imodels` di `Makefile` dan `tools/validate_node2.sh` telah disesuaikan. |
| **Utilitas Bersama Testbed** | `generator/labutil.py` | `testbed/common/labutil.py` | Otomatis mengimpor `env.py` sehingga `sys.path` lintas-subfolder (`common`, `node1`, `node2`, `node3`) selalu terhubung. |
| **Node 1 — Generator Stimulus & Benign** | `generator/node1_gen.py` | `testbed/node1/node1_gen.py` | Mendukung subcommand `run`, `dns`, dan `benign`. |
| **Node 1 — Profil 36 Skenario Serangan** | `generator/multi_lab.py` | `testbed/node1/attack_profiles.py` *(+ alias `multi_lab.py`)* | Nama `attack_profiles.py` menjelaskan langsung isinya; `multi_lab.py` tetap disediakan agar skrip yang mengimpor nama lama tetap aman. |
| **Node 1 — Perakitan Frame & Checksum** | `generator/frames.py` | `testbed/node1/frames.py` | Pembuat template frame L2–L4 dan checksum [RFC 1071](https://www.rfc-editor.org/rfc/rfc1071.html). |
| **Node 1 — Reflektor DNS & Lifecycle** | `generator/reflector.py`<br>`generator/reflector_lifecycle.py` | `testbed/node1/reflector.py`<br>`testbed/node1/reflector_lifecycle.py` | 4 namespace DNS (`198.18.0.2, .6, .10, .14`) dengan jurnal atomik. |
| **Node 1 — Klien Aplikasi Sah (7 Protokol)** | `generator/benign/*` | `testbed/node1/benign/*` | Probe HTTP, HTTPS, SSH, DNS, UDP, ICMP, dan ARP (`192.168.10.100..107`). |
| **Node 2 — Orkestrator Kampanye 3-Node** | `generator/lapis_controller.py` | `testbed/node2/lapis_controller.py` | Otomatis membaca `testbed/config.env` sebagai default. |
| **Node 2 — Perekam PCAP & Dampak Host** | `generator/node2_recorder.py`<br>`generator/capture_wire.py` | `testbed/node2/node2_recorder.py`<br>`testbed/node2/capture_wire.py` | Merekam `ingress.pcap` & `egress.pcap` + statistik `arp_cache` & `softnet_stat` Node 2. |
| **Node 2 — Verifier PCAP** | `generator/verify_arrivals.py`<br>`generator/pcap_check.py` | `testbed/node2/verify_arrivals.py`<br>`testbed/node2/pcap_check.py` | Memeriksa ketepatan slot kedatangan dan konservasi paket. |
| **Node 2 — Perencana & Ekstraktor Dataset** | `generator/lapis_campaign.py` | `testbed/node2/lapis_campaign.py` | Subcommand `plan`, `verify-log`, `counter-delta`, dan `extract-dataset`. |
| **Node 3 — Layanan Target & Telemetri** | `generator/node3_service.py` | `testbed/node3/node3_service.py` | Server UDP Echo (`9000–9002`), DNS (`53`), HTTP (`8080`), HTTPS (`8443`) + counter kernel. |
| **Pengujian Unit Testbed (Python)** | `generator/test_*.py`<br>`generator/benign/test_validation.py` | `testbed/tests/test_*.py` | Dijalankan sekaligus melalui `make test-testbed` (54 unit test). |

## 4. Arsitektur Pertahanan Kernel LAPIS (ABI 8)

1. **Jalur Paket (`bpf/lapis.bpf.c`, `bpf/pktpath.h`):**
   - **S0 Parser (`include/lapis_parse.h`):** Memeriksa batas `data_end` di setiap langkah untuk Ethernet, hingga 2 tag VLAN (802.1Q/QinQ), IPv4 (`ihl` dinamis), ARP, ICMP, TCP, dan UDP/DNS. Konteks paket disimpan di `pctx_scratch` (`PERCPU_ARRAY`).
   - **S1 Sanity & Anti-Spoof (`pk_s1`):** Menegakkan *ingress filtering* ([RFC 2827](https://www.rfc-editor.org/rfc/rfc2827.html)), menolak bogon/multicast di luar daftar izin lab ([RFC 6890](https://www.rfc-editor.org/rfc/rfc6890.html)), memeriksa kecocokan `smac == sha` pada ARP ([Cisco DAI](https://www.cisco.com/en/US/docs/general/Test/dwerblo/broken_guide/dynarp.pdf)), menolak kombinasi flag TCP ilegal, dan membatasi tipe ICMP (`0, 3, 8, 11, 12`).
   - **S2 State & Blocklist (`pk_s2`):** Memeriksa tabel `blocked` (`LRU_HASH` 65.536), `verified` (`LRU_HASH` 32.768 per layanan TCP), `chal_verified` (`LRU_HASH` 8.192, TTL 30 dtk), dan `tcp_flow` (`LRU_HASH` 131.072, `flow_idle_s = 3600` sesuai standar timeout sesi firewall enterprise [Palo Alto Networks](https://docs.paloaltonetworks.com/ngfw/help/11-1/device/device-setup-session/tcp-settings)).
   - **S3 Guard Protokol:**
     - **TCP (`g_tcp`, `tcp_challenge`, `tcp_rst_verify`):** Mode `M_NORMAL` memakai tracker handshake pasif (`tcp_hs`); mode `M_ATTACK` mengaktifkan tantangan RST-cookie `XDP_TX` dengan **SipHash-2-4 128-bit** (`sip24_4w`) dan tabel pending `tcp_chal` (16.384 slot) sesuai perilaku state `SYN-SENT` pada [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293.html).
     - **DNS (`g_dns`):** Mencocokkan kunci kanonik 148-byte `struct dnsq_key` (`cip, sip, cport, txid, question[132]`) dan mengonsumsinya satu kali via CAS sesuai [RFC 5452 §9.1](https://www.rfc-editor.org/rfc/rfc5452.html#section-9.1).
     - **UDP, ICMP, ARP (`g_udp`, `g_icmp`, `g_arp`):** Allow-list layanan & asosiasi keluar 120 dtk ([RFC 4787](https://www.rfc-editor.org/rfc/rfc4787.html)), pasangan echo ICMP dengan pengecualian Type 3 Code 4 ([RFC 1191](https://www.rfc-editor.org/rfc/rfc1191.html)), serta kuota 15 pps untuk MAC yang dikenal dari bukti handshake.
   - **S4 Anggaran Hierarkis GCRA (`pk_budget`):** Menerapkan *Generic Cell Rate Algorithm* ([ITU-T I.371](https://www.itu.int/rec/T-rec-I.371/en)) 4 tingkat (L1 per-sumber, L2 per-`/24`, L3 kolam unverified per-CPU, L4 plafon global per-CPU).
   - **S5 Telemetri:** Menghitung sumber unik via HyperLogLog ($p=10$) dan kandidat *heavy-hitter* via *Set-Associative Space-Saving* (`32 sets x 4 ways` per-CPU, pemblokiran memakai batas bawah `est - err > thr[k]`).
2. **Jalur Periodik (`bpf/timer.h`):**
   - `bpf_timer` berjalan dalam 12 fase ringan per window 1 detik: rotasi epoch (`PH_ROTATE`), agregasi & cek konservasi (`PH_SUM`), estimasi HLL per kelas (`PH_HLL0..4`), penggabungan kandidat Space-Saving (`PH_HH`), kalkulasi Evidence Vector E & keputusan mode `LAPIS-R` / `LAPIS-M` dengan pagar `G1..G4` (`PH_DECIDE`), pemblokiran *heavy-hitter* (`PH_BLOCK`), dan penyeimbangan ulang irisan anggaran per-CPU `alloc_shares` (`PH_REBAL`).

## 5. Panduan Operasional 3-Node (Menggunakan `testbed/config.env`)

Jika ada perubahan IP, MAC, nama interface, atau lokasi folder di masa depan, cukup ubah satu file: **`testbed/config.env`**.

### 5.1 Menjalankan Layanan di Node 3 (`192.168.20.3`)

```bash
sudo python3 /opt/lapis/testbed/node3/node3_service.py
```

- Paksa flush snapshot counter: `sudo kill -USR1 $(pgrep -f node3_service.py)`
- Reset counter antar-kampanye: `sudo kill -USR2 $(pgrep -f node3_service.py)`

### 5.2 Menyiapkan Reflektor DNS di Node 1 (Untuk Arm DNS)

Pastikan `net.ipv4.ip_forward=1` aktif di Node 1, lalu pasang namespace reflektor dan rute:

```bash
# Di Node 1:
sudo python3 /opt/lapis/testbed/node1/reflector.py setup

# Di Node 2:
sudo python3 /opt/lapis/testbed/node1/reflector.py routes --node node2

# Di Node 3:
sudo python3 /opt/lapis/testbed/node1/reflector.py routes --node node3
```

Untuk membersihkan namespace dan unit systemd reflektor setelah pengujian di Node 1:

```bash
sudo python3 /opt/lapis/testbed/node1/reflector.py remove
```

### 5.3 Menjalankan Kampanye & Pengukuran Dampak dari Node 2

Karena `lapis_controller.py` otomatis memuat `testbed/config.env`, kamu tidak perlu lagi mengetik daftar argumen `--node1`, `--node3`, `--outside`, `--inside`, `--dst-mac`, `--remote-dir`, `--lapis-obj`, dan `--lapis-run`:

```bash
# 1. Buat rencana 36 job ABI 8:
python3 testbed/node2/lapis_campaign.py plan --seed 1001 --out lapis-plan-1001.json

# 2. Preflight check (otomatis membaca testbed/config.env):
python3 testbed/node2/lapis_controller.py check

# 3. Jalankan job beserta probe benign konkuren untuk mengukur dampak layanan & Node 2:
sudo python3 testbed/node2/lapis_controller.py run \
  --plan lapis-plan-1001.json --runs-dir runs-impact \
  --job-id lapis-1001-arp --with-benign --isolated-confirmed

# 4. Ringkas hasil dan indeks PCAP:
python3 testbed/node2/lapis_controller.py summarize --runs-dir runs-impact
```

### 5.4 Verifikasi Log JSONL & Ekstraksi Dataset E13

```bash
python3 testbed/node2/lapis_campaign.py verify-log runs-impact/lapis-1001-arp-r1/lapis-events.jsonl

# Ekstraksi dataset penuh (13 fitur):
python3 testbed/node2/lapis_campaign.py extract-dataset manifest-observe.json \
  --mode observe --out-csv dataset_e13_full.csv --out-json dataset_e13_full.json

# Ekstraksi dataset ablasi (menonaktifkan F_SZMODE dan F_BURST):
python3 testbed/node2/lapis_campaign.py extract-dataset manifest-observe.json \
  --mode observe --ablate-generator-features \
  --out-csv dataset_e13_ablated.csv --out-json dataset_e13_ablated.json
```

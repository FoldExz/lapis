# Testbed 3-Node LAPIS (Proxmox VE · ABI 10)

Direktori `testbed/` mengelompokkan seluruh program pengujian jaringan 3-VM berdasarkan peran setiap node sesuai [RFC 9411 §4](https://www.rfc-editor.org/rfc/rfc9411.html) dan [RFC 6815](https://www.rfc-editor.org/rfc/rfc6815.html).

## Spesifikasi & Topologi 3-VM

Host fisik: **HP Z240 SFF** (Intel Core i5-6500 4C/4T, 16 GB DDR4, Proxmox VE 9.2.2). Masing-masing VM menjalankan Ubuntu Server 24.04 LTS dengan 4 GB RAM dan NIC VirtIO `single-queue` MTU 1500 (`XDP_FLAGS_DRV_MODE`).

| Node / Peran | Antarmuka | IP / MAC | Fungsi |
| :--- | :--- | :--- | :--- |
| **Node 1** (`3 vCPU`) | `ens18` | `192.168.10.1/24` (`bc:24:11:a5:19:b8`) | Pengirim stimulus raw-Ethernet & multi-attack ke MAC `ens18` Node 2 |
| **Node 1** | `ens21` | `192.168.10.100..107/24` | Klien benign 7 protokol (HTTP/HTTPS/SSH/DNS/UDP/ICMP/ARP) & egress 4 reflektor DNS (`198.18.0.2,.6,.10,.14`) |
| **Node 1** | `ens19` / `tailscale0` | `10.0.0.101/24` / `100.74.72.53` | Orkestrasi SSH & manajemen OOB |
| **Node 2 — LAPIS** (`2 vCPU`) | `ens18` (`outside_if`) | `192.168.10.2/24` (`bc:24:11:62:80:25`) | Ingress luar XDP & perekam `ingress.pcap` |
| **Node 2 — LAPIS** | `ens20` (`inside_if`) | `192.168.20.2/24` (`bc:24:11:0d:a6:a6`) | Ingress dalam (reverse evidence) & egress ke server (`egress.pcap`) |
| **Node 2 — LAPIS** | `ens19` / `tailscale0` | `10.0.0.102/24` / `100.111.15.8` | Orkestrasi SSH & manajemen OOB (WebUI) |
| **Node 3 — Server** (`2 vCPU`) | `ens18` | `192.168.20.3/24` (`bc:24:11:09:05:7e`) | Layanan target: UDP Echo `9000–9002`, DNS `53`, HTTP `8080`, HTTPS `8443`, SSH `22` |
| **Node 3 — Server** | `ens19` / `tailscale0` | `10.0.0.103/24` / `100.79.190.25` | Pengambilan snapshot metrik `/run/lapis-node3.json` & manajemen OOB |

## Struktur Modul

| Path | Peran |
| :--- | :--- |
| `config.env` | Konfigurasi terpusat IP, MAC, interface, target SSH, dan path binary (dibaca otomatis oleh semua skrip di `testbed/`) |
| `common/` | `env.py` (loader `config.env`) dan `labutil.py` (subprocess aman, JSON atomik `fsync`, SHA-256) |
| `node1/` | `node1_gen.py` (`run`/`dns`/`benign`), `attack_profiles.py` (36 skenario), `multi_attack_gen.py` (multi-vektor acak serentak 5 protokol), `burst_sender.py` (high-PPS breaking point), `frames.py`, `reflector.py`, `reflector_lifecycle.py`, `benign/` |
| `node2/` | `lapis_controller.py` (orkestrator 2-pass `calibrate` & `lapis`), `node2_recorder.py`, `capture_wire.py`, `verify_arrivals.py`, `pcap_check.py`, `lapis_campaign.py` (`plan`, `verify-log`, `counter-delta`, `extract-dataset`) |
| `node3/` | `node3_service.py` (UDP Echo 9000–9002, DNS `*.lab.test` EDNS0, HTTP 8080, HTTPS 8443 + counter `/proc/net/{udp,snmp,netstat}`) |
| `tests/` | Suite unit test & regresi otomatis (`make test-testbed`) |

## Penggunaan Cepat

```bash
# 1. Buat rencana kampanye 36 job
python3 testbed/node2/lapis_campaign.py plan --seed 1001 --out plan-1001.json

# 2. Cek kesiapan Node 1, Node 2, dan Node 3 (membaca testbed/config.env)
python3 testbed/node2/lapis_controller.py check

# 3. Jalankan job beserta pengukuran benign konkuren (--with-benign)
sudo python3 testbed/node2/lapis_controller.py run \
  --plan plan-1001.json --runs-dir runs --job-id lapis-1001-example \
  --with-benign --isolated-confirmed

# 4. Jalankan unit tests testbed
make test-testbed
```

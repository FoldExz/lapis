# Testbed 3-Node LAPIS (ABI 8)

Direktori `testbed/` mengelompokkan seluruh program pengujian jaringan 3-VM berdasarkan peran setiap node sesuai terminologi *Test Setup & Testbed Considerations* pada [RFC 9411 §4](https://www.rfc-editor.org/rfc/rfc9411.html) dan [RFC 6815](https://www.rfc-editor.org/rfc/rfc6815.html):

| Subfolder / Berkas | Lokasi VM | Peran & Isi |
| :--- | :--- | :--- |
| **`config.env`** | Semua Node | **Konfigurasi `.env` Terpusat:** Menyimpan alamat IP, MAC, nama antarmuka (`ens18`, `ens19`, `ens20`, `ens21`), target SSH, dan lokasi binary. Dibaca otomatis oleh seluruh skrip Python di `testbed/` dan dapat di-*source* langsung oleh Bash (`source testbed/config.env`). |
| **`common/`** | Semua Node | **Modul Bersama:** `env.py` (pembaca otomatis `config.env` & pengatur `sys.path` lintas-subfolder) dan `labutil.py` (eksekusi subprocess aman, penulisan JSON atomik `fsync`, SHA-256, `boot_id`). |
| **`node1/`** | **VM Node 1** | **Traffic Generator, Reflektor DNS & Klien Benign:**<br>- `node1_gen.py`: Pengirim stimulus *raw-Ethernet* (`run`), pemicu reflektor DNS (`dns`), dan pengirim klien sah (`benign`).<br>- `attack_profiles.py` *(alias `multi_lab.py`)*: Definisi jadwal dan variasi 36 skenario serangan.<br>- `frames.py`: Perakitan frame L2–L4 dan checksum [RFC 1071](https://www.rfc-editor.org/rfc/rfc1071.html).<br>- `reflector.py` & `reflector_lifecycle.py`: Server DNS amplifikasi di 4 namespace (`198.18.0.2, .6, .10, .14`) dengan manajemen lifecycle atomik.<br>- `benign/`: Klien aplikasi sah 7 protokol (HTTP, HTTPS, SSH, DNS, UDP, ICMP, ARP) dari `192.168.10.100..107` pada `ens21`. |
| **`node2/`** | **VM Node 2** | **DUT/SUT Controller, Perekam PCAP, Verifier & Ekstraktor Dataset:**<br>- `lapis_controller.py`: Orkestrator 2-pass (`calibrate` saat LAPIS mati & `lapis` saat `lapis_run` aktif) dengan pengukuran dampak konkuren (`--with-benign`).<br>- `node2_recorder.py` & `capture_wire.py`: Perekam `ingress.pcap` (`ens18`) & `egress.pcap` (`ens20`) berpresisi nanodetik (buffer 32 MiB, `fsync`) beserta statistik dampak ARP/softnet Node 2.<br>- `verify_arrivals.py` & `pcap_check.py`: Verifier ketepatan jadwal per slot dan konservasi paket.<br>- `lapis_campaign.py`: Pembuat `plan.json` 36 job, validator log JSONL (`verify-log`), dan ekstraktor dataset E13 (`extract-dataset`). |
| **`node3/`** | **VM Node 3** | **Protected Target Server & Telemetry:**<br>- `node3_service.py`: Layanan UDP Echo (`9000–9002`, `SO_RCVBUF` 4 MiB), DNS otoritatif `*.lab.test` (`53`, standar & EDNS0 [RFC 6891](https://www.rfc-editor.org/rfc/rfc6891.html)), HTTP (`8080`), HTTPS (`8443`), serta pencatat `/proc/net/udp` dan `/proc/net/snmp`+`netstat` ke `/run/lapis-node3.json`. |
| **`tests/`** | Host / Node 2 | **Suite Pengujian Otomatis Testbed:** 54 pengujian unit dan regresi mandiri (`make test-testbed`). |

## Penggunaan Cepat dengan `testbed/config.env`

Karena seluruh parameter default sudah didefinisikan di `testbed/config.env`, perintah di Node 2 menjadi sangat ringkas tanpa perlu mengetik ulang IP, MAC, dan antarmuka setiap kali menjalankan kampanye:

```bash
# 1. Buat rencana kampanye 36 job:
python3 testbed/node2/lapis_campaign.py plan --seed 1001 --out plan-1001.json

# 2. Cek kesiapan Node 1, Node 2, dan Node 3 (otomatis membaca testbed/config.env):
python3 testbed/node2/lapis_controller.py check

# 3. Jalankan job beserta pengukuran dampak layanan (--with-benign):
sudo python3 testbed/node2/lapis_controller.py run \
  --plan plan-1001.json --runs-dir runs --job-id lapis-1001-example \
  --with-benign --isolated-confirmed

# 4. Ringkas hasil dan indeks PCAP:
python3 testbed/node2/lapis_controller.py summarize --runs-dir runs
```

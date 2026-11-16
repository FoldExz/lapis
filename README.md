# LAPIS — Layered Admission and Protection In-kernel System (ABI 8)

Sistem pertahanan anti-DDoS berlapis (L2–L4: ARP, ICMP, TCP SYN/ACK, UDP, dan DNS Reflection) dengan pengambilan keputusan penuh di dalam kernel Linux menggunakan [eBPF/XDP](https://docs.kernel.org/bpf/) dan `bpf_timer`.

Mulai dari [`PANDUAN-PROYEK-LAPIS.md`](PANDUAN-PROYEK-LAPIS.md) dan [`PETA-PROGRAM.md`](PETA-PROGRAM.md) untuk memahami arsitektur sistem, topologi testbed 3-VM Proxmox VE, tabel pemetaan struktur direktori (*Before vs. After*), serta panduan operasional dengan `testbed/config.env`.

## Struktur Direktori (Best Practice eBPF/XDP & Testbed [RFC 9411](https://www.rfc-editor.org/info/rfc9411/))

| Direktori / Berkas | Isi & Peran |
| :--- | :--- |
| `PANDUAN-PROYEK-LAPIS.md` | Panduan utama sistem LAPIS ABI 8, topologi jaringan 3-VM Proxmox VE, pemetaan path *Before vs. After*, serta prosedur pengujian |
| `PETA-PROGRAM.md` | Peta status komponen program LAPIS (LAPIS-R, LAPIS-M, Testbed Node 1/2/3, Ekstraktor Dataset E13, dan Training ML) |
| `bpf/` | **[Kernel Space — Node 2]** Program XDP (`lapis.bpf.c`), jalur paket (`pktpath.h`), timer periodik 12-fase (`timer.h`), dan definisi map (`maps.h`) yang dikompilasi menjadi `build/lapis.bpf.o` |
| `include/` | **[Shared C ABI Headers]** Struktur bersama ABI 8 (`lapis.h`), konfigurasi & slice anggaran (`lapis_cfg.h`), parser L2–L7 (`lapis_parse.h`), primitif integer/SipHash-2-4 (`lapis_prim.h`), dan tabel logaritma (`ln_tab.h`) |
| `models/` | **[In-Kernel ML Weights]** Header C model Machine Learning (`models/models.h`) hasil ekspor [emlearn](https://emlearn.org) |
| `user/` | **[Userspace Control Plane — Node 2]** Program C pengendali XDP berbasis `libbpf`: `lapis_run` (daemon attach, timer, & logger JSONL), `lapis_attach`, dan `loader` |
| `testbed/` | **[3-Node Lab Testbed — Python]** Orkestrator, generator, perekam PCAP, dan layanan korban yang dikelompokkan per node (`config.env`, `common/`, `node1/`, `node2/`, `node3/`, `tests/`) |
| `tests/` | **[C & Kernel Self-Tests]** Pengujian unit C & emulasi host (`prim_test`, `security_host`, `audit_six_host`, `window_stress`), verifier kernel (`kern_test`), dan `veth` (`e2e`) |
| `tools/` | **[Developer Utilities]** Skrip validasi lengkap di Node 2 (`validate_node2.sh`), referensi SipHash (`hsip_ref.py`), dan generator tabel logaritma (`gen_ln_tab.py`) |
| `docs/` | **[Technical Specifications]** Dokumen spesifikasi teknis (`Rancangan-Sistem-LAPIS.md`, `Spesifikasi-Teknis-Implementasi.md`, `E-KONTRAK.md`, `STATUS.md`) |

## Kompilasi & Pengujian Cepat

1. **Uji Host C & Seluruh Unit Test Testbed (tanpa akses root dan tanpa NIC):**
   ```sh
   make test-host audit-host stress-host test-testbed
   ```
2. **Validasi Penuh Kernel & Verifier di Node 2 (membutuhkan `clang-18`, `libbpf-dev`, dan `sudo`):**
   ```sh
   bash tools/validate_node2.sh
   ```
3. **Menjalankan Kampanye 3-Node Otomatis (membaca `testbed/config.env`):**
   ```sh
   python3 testbed/node2/lapis_campaign.py plan --seed 1001 --out plan-1001.json
   python3 testbed/node2/lapis_controller.py check
   sudo python3 testbed/node2/lapis_controller.py run \
     --plan plan-1001.json --runs-dir runs --job-id lapis-1001-example \
     --with-benign --isolated-confirmed
   ```

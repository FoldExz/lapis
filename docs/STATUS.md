# Status Implementasi & Pengujian LAPIS (ABI 8)

## Status Komponen Saat Ini

1. **Kernel Data Plane & Timer (`bpf/`, `include/`, `user/`):**
   - Versi aktif adalah **`LAPIS_ABI = 8`**.
   - Mencakup parser L2–L7 bounded (`lapis_parse.h`), anti-spoof/DAI (`pk_s1`), pemisahan tabel `verified` / `chal_verified` / `blocked` / `tcp_flow` (`pk_s2`), 5 guard protokol termasuk tantangan RST-cookie `XDP_TX` SipHash-2-4 128-bit dan pencocokan DNS kanonik 148-byte (`struct dnsq_key`), anggaran GCRA 4-tingkat (`pk_budget`), HLL + Space-Saving (`est - err`), serta timer 12-fase (`timer.h`).
2. **Orkestrator, Generator & Layanan 3-Node (`generator/`):**
   - **Node 1 (`node1_gen.py`, `reflector.py`, `reflector_lifecycle.py`, `benign/`):** Mengirim stimulus 36 skenario (`run`), reflektor DNS terisolasi (`dns`), dan trafik klien sah 7 protokol (`benign`).
   - **Node 2 (`lapis_controller.py`, `node2_recorder.py`, `capture_wire.py`, `verify_arrivals.py`, `pcap_check.py`, `lapis_campaign.py`):** Menjalankan kampanye 2-pass (`calibrate` & `lapis`), merekam PCAP nanodetik (buffer 32 MiB, `fsync`), mencatat metrik dampak kernel Node 2 (`arp_cache`, `softnet_stat`, `ip neigh`, NIC) untuk serangan L2/ARP, mendukung probe benign konkuren (`--with-benign`), serta mengekstrak dataset E13 (`extract-dataset`).
   - **Node 3 (`node3_service.py`):** Melayani UDP Echo (`9000–9002`, `SO_RCVBUF` 4 MiB), DNS (`53`, standar & EDNS0), HTTP (`8080`), HTTPS (`8443`), serta mencatat `kernel_udp_drops` dan `kernel_tcp_stats` (`/proc/net/snmp` & `/proc/net/netstat`).

## Hasil Pengujian Terakhir

- `make test-host`: `prim_test` OK, 10 tes Python `test_prim.py` OK, `security_host`: **568 checks passed**.
- `make audit-host`: `audit_six_host`: **16 groups, 0 failed assertions**.
- `make stress-host`: 3 skenario konkurensi (`4` dan `16` produser, `settle` 2 ms dan 0 ms) berjalan dengan **`lost = 0 (0.000000%)`**.
- `python3 -m unittest discover -s generator -p "test_*.py" -v`: **54 unit test & regresi lulus**.

## Langkah Validasi Berikutnya di Node 2

```sh
bash tools/validate_node2.sh
```

## Catatan Pengembangan Selanjutnya (Next Features)

Lihat [`docs/NEXT-FEATURES.md`](NEXT-FEATURES.md) untuk peta jalan perluasan vektor serangan DDoS (katalog NETSCOUT) dan justifikasi skala pengujian *testbed* terhadap trafik *enterprise*.

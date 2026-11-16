# Next Features & Peta Jalan Pengembangan Selanjutnya (Future Work)

Dokumen ini merangkum catatan arsitektural, justifikasi skala pengujian *testbed* terhadap trafik *enterprise*, serta peta jalan perluasan vektor serangan DDoS (mengacu pada katalog [NETSCOUT DDoS Attack Vectors](https://www.netscout.com/threatreport/ddos-attack-vectors/)) untuk tahap pengembangan berikutnya.

---

## 1. Justifikasi Skala PPS Testbed vs. Trafik Normal Server Enterprise

Dalam laporan industri (seperti NETSCOUT dan StormWall), trafik aplikasi sah pada server *enterprise* (web, sinkronisasi basis data, *streaming*, atau *game server*) dapat mencapai puluhan ribu paket per detik (PPS).

Mengapa pada *testbed* 3-VM Proxmox VE (HP Z240, Intel Core i5-6500 4-core) laju stimulus berada pada kisaran **100–30.000 PPS** (~0,05–45 Mbps), namun model dan mekanisme LAPIS tetap valid tanpa menyebabkan *False Positive* pada trafik ramai (*Flash Crowd*)?

1. **Deteksi Berbasis Bukti Dua Arah (*Verified vs. Unverified*), Bukan Sekadar Volume PPS Mentah (`F_PPS`)**
   - Di [`bpf/pktpath.h`](../bpf/pktpath.h) dan [`bpf/timer.h`](../bpf/timer.h), LAPIS memisahkan paket menjadi:
     - **Verified (`W_PASS_VERIFIED`, `W_PASS_FLOW`, `W_PASS_DNS_MATCH`)**: Trafik TCP yang telah menyelesaikan *3-way handshake* (`tcp_hs` $\rightarrow$ `tcp_flow`), respons DNS yang cocok dengan *query* keluar 148-byte (`dnsq_key`), respons ICMP Echo yang berpasangan (`icmp_echo`), dan asosiasi UDP dua arah (`udp_assoc`).
     - **Unverified (`off_unver` / `F_PPSU`)**: Paket sepihak yang belum memiliki bukti koneksi dua arah.
   - Pada skenario **`flash`** (*Flash Crowd Control*), 98,7% paket TCP merupakan bagian dari aliran aktif (`tcp_flow`) sehingga `off_unver` sangat rendah, skor keberhasilan verifikasi (`F_VS`) tetap tinggi ($\approx 1000‰$), dan mode tetap `M_NORMAL` (`0` *false positive*).
   - Sebaliknya, pada **SYN Flood (`syn`)**, **TCP ACK Flood (`tcpack`)**, atau **DNS Amplification (`dns`)**, 99–100% paket tidak memiliki pasangan *state* yang sah (`off_unver` tinggi, `F_VS` jatuh di bawah ambang `atk_vs_pm`), sehingga memicu mode `M_ATTACK`.

2. **Baseline Adaptif (`EWMA`) & Fitur Rasio *Scale-Invariant***
   - LAPIS memperbarui *baseline* trafik normal per kelas secara adaptif (`ms->baseline_pps` dengan EWMA $\alpha = 1/8$ saat `M_NORMAL`).
   - Sebelas dari tiga belas fitur model (`F_UNVR`, `F_VS`, `F_TOP1`, `F_TOP8`, `F_SZMODE`, `F_BURST`, `F_BASE`, `F_POOL`, dll.) dinyatakan dalam satuan rasio per-mil (`0..1000‰`), sehingga tidak bergantung pada skala mutlak PPS perangkat keras.

3. **Batas Laju Testbed untuk Menjamin *Zero-Loss PCAP Ground Truth* (RFC 9411)**
   - Parameter `floor_pps` dan `l3_rate` di [`include/lapis_cfg.h`](../include/lapis_cfg.h) adalah nilai rekayasa skala laboratorium (*scaled-down Isolated Test Environment*) agar perekaman dua file PCAP penuh (`ingress.pcap` dan `egress.pcap` dengan `tcpdump -s 0`) di Node 2 mencapai **`kernel_drops == 0`** dan bukti kedatangan (`arrival_proof`) dapat diverifikasi eksak 100% per paket.

---

## 2. Peta Jalan Perluasan Vektor Serangan DDoS (Katalog NETSCOUT)

### Kategori A — Siap di Kernel LAPIS Saat Ini (Cukup Perluasan Skenario di Generator `node1`)

Logika penangkal di kernel XDP (`bpf/pktpath.h` & `include/lapis_cfg.h`) **sudah mendukung** vektor berikut dan ke depannya tinggal ditambahkan profil pembangkit paketnya di [`testbed/node1/attack_profiles.py`](../testbed/node1/attack_profiles.py):

1. **UDP Reflection / Amplification Tambahan (`c->refl_port[NREFL]`)**:
   - **Sudah terdaftar di `include/lapis_cfg.h:70`**:
     - **NTP Amplification** (`sport 123`)
     - **SNMP Amplification** (`sport 161`)
     - **SSDP / UPnP Amplification** (`sport 1900`)
     - **Memcached Amplification** (`sport 11211`)
   - **4 Slot `refl_port[4..7]` yang siap diaktifkan**:
     - **CLDAP Reflection/Amplification** (`sport 389`)
     - **CharGEN Amplification** (`sport 19`)
     - **WS-Discovery Amplification** (`sport 3702`)
     - **CoAP Amplification** (`sport 5683`)
2. **Anomali Flag & State TCP Tambahan**:
   - **TCP Null Flood** (`tcpflags == 0x00`) & **TCP SYN+RST Flood** (`(tcpflags & 6) == 6`) — sudah ditolak langsung oleh `W_DROP_FLAGS` di Stage S1 (`bpf/pktpath.h:229`).
   - **TCP XMAS Flood** (`FIN|PSH|URG`), **TCP FIN Flood**, **TCP RST Flood**, dan **TCP PSH+ACK Flood** — otomatis masuk ke jalur *unverified* bila tidak memiliki entri di `tcp_flow`.
3. **Encapsulation & IP Protocol Floods Tambahan (`F_DROP_UNSUP` / `W_DROP_PROTO`)**:
   - Selain **GRE (`proto 47`)** yang sudah diuji pada arm `ipproto`, generator dapat diperluas untuk menguji **IPsec ESP (`proto 50`)**, **AH (`proto 51`)**, **IPIP (`proto 4`)**, dan **SCTP (`proto 132`)**.
4. **Carpet Bombing (Serangan Menyebar per Subnet `/24`)**:
   - Menguji ketahanan kuota **Stage S4 Level 2 (`pfx_bud`, GCRA per-`/24`)** dengan menyebar alamat IP sumber di beberapa blok `/24`.

---

### Kategori B — Perluasan Parser XDP/eBPF (`include/lapis_parse.h`)

1. **QUIC / HTTP/3 Initial Flood (UDP Port 443)**:
   - Memeriksa byte awal *QUIC Long Header (Initial Packet)* di XDP dan menerapkan aturan anti-amplifikasi [RFC 9000 §8.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1) (membuang paket *QUIC Initial* klien yang berukuran $< 1200$ byte) serta mendukung tantangan *QUIC Retry token*.
2. **Dukungan Dual-Stack IPv6 (`ethertype == 0x86DD`)**:
   - Menambahkan parsing header IPv6 40-byte serta penangkal **ICMPv6 Neighbor Discovery / Router Advertisement (SLAAC) Flood** menggunakan kunci hash 64-bit per-sumber `/128` dan anggaran L2 per-prefix `/64`.

---

### Kategori C — Integrasi Hybrid XDP + Userspace L7 Proxy (Serangan Aplikasi Terenkripsi)

Untuk vektor serangan Layer-7 yang berada di balik enkripsi TLS atau membutuhkan penyusunan ulang *stream* TCP (*stream reassembly*):
- **HTTPS GET/POST Flood & HTTP/2 Rapid Reset**
- **Slowloris & Slow POST (*Low-and-Slow Attacks*)**
- **API / GraphQL Abuse**

**Rancangan Integrasi Ke Depan**:
- Karena XDP bekerja per-bingkai Ethernet sebelum dekripsi TLS, deteksi perilaku Layer-7 dilakukan oleh *reverse proxy* / layanan di *userspace* (misalnya melalui *access log* atau *rate limiter* HTTP/TLS).
- Saat *userspace proxy* mendeteksi IP klien yang melakukan *Slowloris* atau *HTTP/2 Rapid Reset*, *userspace* langsung menyuntikkan IP tersebut ke dalam BPF Map **`blocked`** (`struct blocked_ent`) milik LAPIS sehingga seluruh paket berikutnya dari IP tersebut langsung dijatuhkan di tingkat driver NIC oleh XDP (`W_DROP_BLOCKED` di Stage S2).


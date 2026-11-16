> Catatan ABI 8 (12 November 2026): dokumen ini menyimpan baseline rancangan/status terdahulu. Perubahan yang mengunggulinya tercatat dalam [audit enam risiko](AUDIT-ENAM-RISIKO-20261112.md).

> Catatan implementasi ABI 6 (11 November 2026): dokumen rancangan ini dipertahankan sebagai histori desain. Untuk perilaku kode saat ini, gunakan AUDIT-FIXES.md, E-KONTRAK.md dan STATUS.md; terutama sinkronisasi window, grant TCP, E13 dan metrik drop.

> Catatan revisi 2026-11-11: dokumen ini adalah rancangan dasar. `AUDIT-FIXES.md`, `STATUS.md`, dan `E-KONTRAK.md` memuat perubahan normatif ABI 5 (pending challenge stateful, SipHash/getrandom, service scope, TTL, fragmen, evidence dan budget). Angka validasi/benchmark di rancangan bukan hasil uji revisi ini.

# Rancangan Sistem LAPIS: Pertahanan DDoS Terlapis dengan Keputusan Penuh di Kernel (eBPF/XDP)

Versi 2.0 · 9 November 2026 · Rancangan teknis tanpa kode. LAPIS = *Layered Admission and Protection In-kernel System*. Dokumen ini mendefinisikan **sistem utama**. Pembanding hanya sistem A, yaitu ML berbasis window seperti pada proposal sempro (Bagian 11). B dan C lama tidak dipertahankan.

## 0. Cara membaca penanda

- **\[L n\]** landasan: didukung sumber bernomor n di Bagian 15.
- **\[R\]** rekomendasi rekayasa: keputusan desain penulis, bukan ketentuan RFC atau paper.
- **\[V\]** harus diverifikasi pada kernel dan NIC target sebelum menjadi klaim.

Angka konfigurasi bukan batas serangan universal. Semua dikalibrasi pada fase development dengan constraint false positive benign, lalu dibekukan.

## 1. Jawaban singkat

**Bisakah semua keputusan berada di kernel? Bisa.** Pembagiannya:

- **Jalur paket (XDP):** keputusan per paket (PASS, DROP, TX untuk tantangan verifikasi).
- **Jalur periodik (bpf\_timer):** agregasi evidence, penentuan mode serangan, penyesuaian anggaran, pembersihan state, dan inferensi model kecil. Timer dan semua helper-nya berjalan di kernel \[L 39\].
- **User space:** memuat program, menulis konfigurasi, membaca metrik/event, dan training offline. Tidak ada satu keputusan pun yang menunggu user space.

**Dua catatan jujur.**

1. Setahuku praktik anti-DDoS produksi yang terdokumentasi memisahkan deteksi (sampling, proses user space) dari penegakan di XDP/eBPF \[L 42, 43, 44\]. Deteksi dan keputusan penuh di kernel valid sebagai kontribusi, tetapi datang dengan batas keras: tanpa floating point, loop terbatas, stack 512 byte, dan batas kompleksitas verifier \[L 39\].
2. "Siap 10G" di dokumen ini berarti **properti desain** (tanpa lock global, state per-CPU, biaya per paket konstan, state terbatas) ditambah **pengukuran biaya per jalur di VM**. Kapasitas 14,88 Mpps hanya bisa dibuktikan di bare metal (Bagian 10).

**Ide inti.** Temuanmu (benign dan serangan dengan pps sama menghasilkan count sama) adalah batas informasi, bukan kelemahan model. LAPIS tidak menebak niat tiap paket. LAPIS memperlakukan serangan sebagai masalah **admission control**: trafik yang terbukti sah (verified) dijamin kapasitasnya, trafik yang belum terbukti berbagi anggaran terbatas, dan bukti protokol (handshake, pasangan query-response) dipakai di tempat bukti itu memang ada.

## 2. Batas informasi per mekanisme

| Mekanisme | Sinyal pembeda yang tersedia di jalur | Yang tidak dapat dipisahkan | Konsekuensi desain | Sumber |
| --- | --- | --- | --- | --- |
| ARP flood | Struktur paket valid, kecocokan MAC L2 dengan SHA, apakah MAC pernah mengirim trafik IP | Request ARP tunggal sah vs flood pada laju sama | Anggaran per MAC + kolam MAC tak dikenal | \[L 1, 2, 3\] |
| ICMP echo flood | Tipe, ukuran, pasangan echo reply | Ping cepat sah vs flood pada laju sama | Anggaran kebijakan per sumber dan agregat | \[L 4, 6, 11\] |
| SYN flood | **Penyelesaian handshake** dan bukti pemilik alamat | Hampir tidak ada, bila handshake dipantau | Verifikasi: tracker pasif + tantangan aktif saat serangan | \[L 8, 10, 33\] |
| UDP flood | Layanan tujuan (port), laju, arah balik | Datagram sah vs flood pada laju sama | Allow-list layanan + anggaran; tanpa klaim deteksi niat | \[L 15, 16\] |
| DNS reflection | **Response tanpa query pasangan** | Hampir tidak ada | Pencocokan query-response | \[L 18, 19, 24\] |

**Deteksi vs perlindungan.** Untuk ARP, ICMP, dan UDP tidak ada informasi yang memisahkan niat. LAPIS **tidak mengklaim mendeteksi** serangan pada tiga kelas itu. LAPIS menegakkan kebijakan anggaran, dan keberhasilannya diukur dengan goodput trafik verified dan collateral pada benign, bukan akurasi klasifikasi. Klaim deteksi hanya berlaku untuk SYN dan DNS reflection, tempat bukti protokol ada.

## 3. Prinsip desain

| ID | Prinsip | Alasan dan sumber |
| --- | --- | --- |
| P1 | Murah dulu, mahal belakangan: parse, filter stateless, lookup state, guard, anggaran, telemetri | Biaya per paket menentukan kapasitas; overhead kecil pun terasa pada puluhan Mpps \[L 36, 37\] |
| P2 | Tanpa lock global dan tanpa penulisan ke cache line bersama di jalur panas | Skalabilitas multi-core; per-CPU map dan atomik per-kunci \[L 39\] |
| P3 | Semua state terbatas, dan perilaku saat penuh dinyatakan (gagal ke arah aman) | Serangan menghabiskan tabel (SYN, MAC, source acak) \[L 10, 11\] |
| P4 | Admission control dua kelas (verified dan unverified) dengan anggaran hierarkis | Prioritas trafik terbukti sah; konsep agregat dan fair share \[L 29, 28\] |
| P5 | Guard mahal hanya menyala saat mode serangan, dengan histeresis | Pola SYN cookie on-demand pada Linux \[L 10, 45\] |
| P6 | Keputusan memakai bukti terverifikasi protokol, bukan label count | Temuan matched-load; flowtrackd menegaskan perlunya state saat paket tak punya ciri unik \[L 42\] |
| P7 | Setiap drop punya kode alasan (reason code) dan counter | Auditabilitas dan analisis collateral |
| P8 | Keputusan penuh di kernel; user space tidak berada di loop | Persyaratan TA |

## 4. Arsitektur

### 4.1 Pipeline

```
 ens18 (luar) / ens20 (dalam): XDP native pada kedua antarmuka

 S0 Parse -> S1 Sanity+Anti-spoof -> S2 Blocklist/Verified -> S3 Guard protokol
          -> S4 Anggaran hierarkis (GCRA) -> S5 Telemetri -> verdict (PASS/DROP/TX)
                    ^                                              |
                    |  tulis: mode, skala anggaran, blocklist      |
 [bpf_timer, 1 s]: rotasi epoch -> agregasi -> evidence E -> mode controller
                   (Rules | DT kecil) -> blocklist heavy hitter (kedaluwarsa malas)

 [user space]: load, konfigurasi, metrik, training offline (tidak memutuskan)
```

### 4.2 Tiga jalur

| Jalur | Pemicu | Isi | Biaya |
| --- | --- | --- | --- |
| A. Packet path | Tiap paket | S0 sampai S5 | O(1), dengan 1 sampai 3 lookup map |
| B. Periodic path | bpf\_timer tiap window (default 1 s) dan tick GC | Agregasi per-CPU, evidence, mode, ML kecil, blocklist, GC | O(ukuran sketch + jumlah kelas), tidak bergantung pps |
| C. Control plane | Operator | Load, konfigurasi, metrik, model baru | Di luar jalur keputusan |

### 4.3 Peran antarmuka dan visibilitas

XDP hanya melihat paket **ingress**. Node 2 memasang program di kedua antarmuka, sehingga trafik ke node 3 dilihat di ens18 dan balasan node 3 dilihat di ens20 \[L 39\]. Konsekuensi yang dipakai desain:

- Paket yang dibangkitkan node 2 sendiri (misalnya balasan ARP node 2) **tidak terlihat** oleh XDP. Status "verified" untuk ARP tidak boleh bergantung pada balasan node 2 \[R\].
- Balasan dari node 3 terlihat. Ini dasar tracker handshake TCP, pasangan echo, pasangan DNS, dan asosiasi UDP mode klien.
- Tiap host terlindungi punya **peran** di tabel kebijakan: *server* (menerima koneksi masuk), *klien* (memulai koneksi keluar), atau keduanya. Guard menyesuaikan perilaku per peran, sehingga klien maupun server terlindungi \[R\].

## 5. Stage S0, S1, S2, dan S4

### S0. Parser

- Ethernet, maksimal dua tag VLAN, IPv4 (validasi IHL), TCP, UDP, ICMP, ARP. Semua akses diperiksa terhadap data\_end \[L 39\].
- Fragmen: fragmen pertama diparse sampai L4. Fragmen non-pertama tidak punya header L4, jadi dihitung, tidak bisa dicocokkan ke guard, dan mengikuti kebijakan eksplisit (dijatuhkan saat mode serangan UDP/DNS aktif) \[L 17\] \[R\].
- IPv6 di luar cakupan. Paket yang tidak didukung diteruskan dengan counter `unsupported`, tidak pernah dilabeli normal secara diam-diam \[R\].

### S1. Sanity dan anti-spoofing stateless

| Pemeriksaan | Dasar |
| --- | --- |
| Sumber harus berada di prefix yang sah untuk antarmuka ingress (strict ingress filtering): ens18 hanya 192.168.10.0/24, ens20 hanya 192.168.20.0/24 | \[L 12, 13\] |
| Bogon dan special-purpose dari luar (loopback, multicast sebagai sumber, 0.0.0.0 kecuali ARP probe/DHCP) | \[L 14\] |
| Kombinasi flag TCP mustahil (NULL, SYN+FIN, SYN+RST) | \[R\] praktik umum firewall |
| Panjang UDP/IP konsisten dengan panjang frame | \[R\] |
| ICMP: allow-list tipe (0, 3, 8, 11, 12). Redirect (5) dari luar dijatuhkan | \[L 4, 6\] \[R\] |

**Batas.** Sumber spoofed yang tetap berada di dalam prefix lab (misalnya 192.168.10.120 sampai 239) lolos S1. Spoofing dalam prefix hanya bisa ditangani lewat verifikasi (S3) dan anggaran (S4).

### S2. Blocklist dan tabel verified

- Satu LRU hash dengan kunci (sumber, kelas protokol) dan nilai status, kedaluwarsa, jumlah strike.
- Status: `BLOCKED` (drop murah), `VERIFIED` (lewat tantangan atau handshake teramati), `PROBATION` (setelah blokir kedaluwarsa), atau tidak ada (unverified).
- **Probation dengan backoff eksponensial:** setelah TTL blokir habis, sumber masuk probation dengan anggaran ketat. Melanggar lagi berarti blokir ulang dengan TTL digandakan sampai batas atas. Ini versi sederhana dari praktik ban time yang bertambah pada fail2ban \[R\].
- **Eviction gagal ke arah aman untuk VERIFIED** (sumber kembali unverified lalu diverifikasi ulang), tetapi gagal ke arah **terbuka** untuk BLOCKED. Karena itu BLOCKED diberi kapasitas besar dan eviction-nya dihitung \[R\].

### S4. Anggaran hierarkis (admission control)

Setiap paket yang lolos S1 sampai S3 melewati anggaran berjenjang. Algoritma dasarnya **GCRA** (virtual scheduling): satu nilai TAT (*theoretical arrival time*) per kunci; paket sesuai bila `now >= TAT - toleransi_burst`, lalu `TAT = max(TAT, now) + T` dengan T = 1/laju. GCRA ekuivalen dengan token bucket, tetapi hanya butuh **satu nilai 64-bit** dan tidak butuh timer refill \[L 26, 27\].

| Level | Kunci | Berlaku untuk | Tujuan | Sumber konsep |
| --- | --- | --- | --- | --- |
| L1 | per sumber (tabel S2) | Verified: anggaran besar. Unverified yang sudah terlihat: anggaran sedang | Fair share antar sumber | \[L 11\] |
| L2 | per prefix /24 | Unverified | Menahan botnet terdistribusi dan spoofing dalam prefix (agregat) | \[L 29\] |
| L3 | per layanan dan kelas (kolam unverified) | Unverified | Sumber baru berbagi satu kolam; kapasitas verified dilindungi | \[L 28\] |
| L4 | global node (per kelas) | Semua | Plafon pelindung CPU dan link node 2 | \[L 25\] |

Aturan prioritas: **verified melewati L2 dan L3, tetapi tetap tunduk pada L1 dan L4.** Efeknya, pada banjir dari sumber acak, kolam unverified jenuh dan menjatuhkan paket, sedangkan klien yang sudah verified tetap lewat. Biayanya: klien baru yang sah ikut terdampak selama serangan (collateral yang harus diukur, bukan disembunyikan).

**Implementasi konkurensi.**

- Bucket per-kunci (L1, L2) berada di map bersama. Update TAT memakai **compare-and-swap atomik** dengan percobaan ulang terbatas (misalnya 4). Jika percobaan habis: unverified diperlakukan nonconforming, verified conforming (fail-open untuk yang terbukti sah). Kontensi hanya terjadi pada kunci panas, yaitu sumber penyerang itu sendiri \[L 39\] \[V: CAS pada nilai map di XDP kernel 6.8\].
- Bucket global (L3, L4) berada di **PERCPU\_ARRAY sebagai irisan per-CPU** (laju total dibagi ke CPU per window secara dinamis, dengan batas bawah 1/(4n); lihat spec 5.2.1). Ini menghindari satu cache line yang diperebutkan semua core pada 14,88 Mpps. Timer menyeimbangkan ulang irisan berdasarkan permintaan tiap CPU, mengikuti ide distributed rate limiting \[L 28\] \[R\].
- Presisi waktu: anggaran memakai `bpf_ktime_get_ns`. TTL dan kedaluwarsa memakai pembacaan kasar (coarse) bila tersedia karena lebih murah \[V: ketersediaan `bpf_ktime_get_coarse_ns` pada 6.8\].

## 6. Guard protokol (S3)

Setiap guard memiliki bentuk yang sama: **ancaman, yang terlihat, mekanisme, state, batas**.

### 6.1 ARP guard (Link Layer, melindungi gateway node 2)

- **Ancaman.** Banjir ARP membebani CPU dan tabel neighbor gateway. ARP adalah broadcast tanpa autentikasi \[L 1\]. XDP di node 2 tidak dapat menarik kembali broadcast yang sudah diterima host lain; klaimnya hanya perlindungan gateway.
- **Validasi bentuk.** htype Ethernet, ptype IPv4, hlen 6, plen 4, opcode request/reply, dan **MAC sumber frame sama dengan SHA ARP**. Pemeriksaan serupa ada pada fitur validasi switch DAI \[L 3\].
- **Yang sah dan tidak boleh diblokir buta.** Probe (SPA 0.0.0.0) dan announcement (SPA sama dengan TPA) adalah bagian protokol deteksi konflik alamat \[L 2\]. Keduanya dianggarkan, tidak dilarang.
- **Anggaran.** Per MAC pengirim: laju awal 15 pps dengan burst 1 detik. Angka ini default switch Cisco DAI untuk port tak tepercaya, yang dirancang untuk host yang bisa menghubungi hingga 15 host baru per detik \[L 3\]. Pada node 2 satu antarmuka mewakili banyak host, sehingga ditambah plafon global ARP (L4) yang diturunkan dari baseline \[R\].
- **Kelas MAC.** *Dikenal*: MAC yang pernah mengirim paket IPv4 yang lolos dalam 5 menit terakhir (pembelajaran pasif dari trafik IP, mirip ide binding DHCP snooping). *Tak dikenal*: berbagi kolam kecil. Banjir ARP dengan MAC acak tidak pernah mengirim trafik IP, sehingga jatuh ke kolam tak dikenal \[R\].
- **Balasan ARP tak diminta** ke gateway dianggarkan lebih ketat daripada request \[R\].
- **State.** LRU hash MAC ke {TAT, terakhir terlihat IP, flag}, 16.384 entri. **Batas:** NIC umumnya tidak menyebar ARP lewat RSS (tidak ada header IP), sehingga banjir ARP cenderung mengumpul di satu antrean/core \[V\]. Jalur ARP wajib sangat murah (satu hash MAC dan satu GCRA).

### 6.2 ICMP guard (Internet Layer)

- **Ancaman.** Banjir echo request menguras bandwidth dan CPU target \[L 11\]; banjir echo reply atau ICMP error sebagai backscatter.
- **Echo request ke host terlindungi.** GCRA per sumber dan agregat. Tidak ada RFC yang menetapkan laju ping sah; praktik operasional adalah policer kebijakan, misalnya CoPP/rate limit ICMP \[L 6, 11, 25\]. Nilai awal 10 pps per sumber dengan burst 20, dikalibrasi pada benign nyata \[R\].
- **Echo reply ke host terlindungi (peran klien).** Diterima hanya bila ada pasangan: saat host terlindungi mengirim echo request, XDP di ens20 mencatat (remote, lokal, id) dengan kedaluwarsa 5 detik. Reply tanpa pasangan masuk anggaran kecil "tak berpasangan" \[R\].
- **ICMP error (tipe 3, 11, 12).** Dibolehkan dengan anggaran sendiri. **Tipe 3 kode 4 (fragmentation needed) tidak boleh dijatuhkan karena path MTU discovery bergantung padanya** \[L 7\]. Source quench dan redirect dari luar dijatuhkan \[R\].
- **Echo ke node 2 sendiri** adalah ruang lingkup control-plane protection \[L 25\], dengan anggaran terpisah dari anggaran trafik yang diteruskan.
- **Batas.** Pasangan echo hanya berguna untuk reply flood. Echo request flood dan ping sah identik secara observasi, sehingga hasilnya perlindungan melalui anggaran.

### 6.3 TCP guard (SYN flood)

**Prinsip: jangan alokasikan state atas SYN yang belum terbukti.** State yang dibuat per SYN mudah dihabiskan oleh sumber acak \[L 10\].

**Mode NORMAL: tracker pasif.** Tabel handshake hanya diisi saat **SYN-ACK dari server terlihat** (ens20). Entri berisi tuple dan nomor urut SYN-ACK, kedaluwarsa 5 detik. Ketika ACK klien dengan `ack = seq_synack + 1` tiba di ens18, handshake selesai dan sumber menjadi **VERIFIED** (TTL 300 detik) \[L 8\]. Ukuran tabel dibatasi oleh laju SYN-ACK server, yang sendiri dibatasi anggaran S4. SYN baru dari sumber unverified dianggarkan di L2 dan L3. Rasio SYN terhadap penyelesaian menjadi evidence; ketidakseimbangan SYN dan penutupan koneksi adalah sinyal klasik \[L 33, 34\].

**Mode UNDER\_ATTACK: tantangan RST-cookie (stateless, di XDP).**

1. SYN dari sumber unverified tidak diteruskan. XDP membalas (XDP\_TX) dengan SYN-ACK yang **nomor ACK-nya sengaja bukan ISN+1**, melainkan cookie berkunci dari (tuple, epoch rahasia).
2. TCP klien yang normal menjawab ACK tak dapat diterima dengan **RST yang SEQ-nya sama dengan nilai ACK tersebut**, lalu tetap menunggu di SYN-SENT \[L 8\].
3. XDP memeriksa `RST.seq == cookie(tuple)`. Valid berarti pemilik alamat terbukti menerima paket kita, sehingga sumber menjadi **VERIFIED**. RST itu dijatuhkan.
4. Klien mengirim ulang SYN setelah RTO awal (sekitar 1 detik) dan SYN itu lolos \[L 9\].

- **Biaya.** Koneksi pertama klien baru tertunda sekitar 1 detik, hanya selama mode serangan.
- **Yang diselesaikan.** Banjir SYN dari sumber spoofed gagal verifikasi dan tidak pernah mendapat state.
- **Yang tidak diselesaikan.** Penyerang dengan IP asli yang stack-nya otomatis membalas RST lolos verifikasi. Setelah verified, mereka hanya terkena **anggaran per sumber (L1)**. Ini batas yang harus ditulis di laporan.
- **Hindari menjadi reflektor.** Tantangan berukuran sama dengan SYN (faktor amplifikasi sekitar 1), tetapi masih memantulkan paket ke korban spoofed. Karena itu jumlah tantangan dibatasi per prefix dan global \[R\].
- **Rotasi rahasia** tiap 60 detik dengan dua epoch berlaku bersamaan \[R\].
- **\[V\]** XDP\_TX pada virtio-net dengan antrean tak cukup berjalan dalam mode locked yang lebih lambat \[L 40\]. Penulisan ulang header dan checksum (tanpa offload checksum) perlu diukur.

**Opsi eskalasi T-SP (tidak masuk inti).** Helper `bpf_tcp_raw_gen_syncookie_ipv4` dan `bpf_tcp_raw_check_syncookie_ipv4` memungkinkan XDP menerbitkan dan memeriksa SYN cookie **tanpa socket listener**, dibuat untuk mempercepat SYNPROXY netfilter \[L 38\]. Ini memerlukan conntrack dan konfigurasi SYNPROXY di node 2, sehingga menarik state per-flow ke jalur data. Dicatat sebagai komparator/eskalasi, bukan jalur utama \[V: syarat sysctl dan versi kernel\].

**Di luar cakupan inti: ACK/RST flood tanpa state.** Cloudflare melaporkan bahwa pada Q1 2020 satu dari dua serangan L3/L4 yang dimitigasi adalah ACK flood dan memerlukan pelacakan state setiap koneksi \[L 42\]. Itu ekstensi E1 (tabel flow tervalidasi), bukan bagian lima serangan TA ini.

### 6.4 UDP guard

- **Ancaman.** UDP tanpa handshake; datagram sah dan serangan bisa identik \[L 15\].
- **Allow-list layanan.** Tabel (IP tujuan, port, protokol) ke kebijakan layanan. UDP ke port yang tidak terdaftar **dijatuhkan di XDP**, sehingga host tidak menghabiskan CPU membuat ICMP port-unreachable yang diharuskan RFC 1122 untuk port tertutup \[L 5\].
- **Mode server.** GCRA per sumber, kolam unverified per layanan (L3), dan plafon layanan. Tidak ada klaim deteksi niat.
- **Mode klien (host terlindungi memulai).** Datagram masuk wajib cocok dengan datagram keluar yang tercatat (tuple 5, kedaluwarsa mengikuti kebijakan, minimal ratusan detik untuk layanan lambat seperti pada NAT \[L 16\]). Ini setara *address-and-port-dependent filtering* pada \[L 16\] dan memberi perlindungan kuat bagi klien.
- **Asosiasi tidak sama dengan autentikasi.** Pada mode server, balasan layanan ke alamat spoofed membuat entri untuk alamat korban. Entri asosiasi hanya memberi prioritas **kecil dan singkat**, tidak membuka bypass anggaran \[R\].
- **Port refleksi dikenal.** Paket masuk dengan port sumber dalam daftar refleksi (DNS 53, NTP 123, SNMP 161, SSDP 1900, memcached 11211, dan seterusnya) ke host terlindungi diperlakukan **mode klien yang ketat** (wajib cocok dengan state keluar) \[L 23, 24\]. Menambah protokol baru cukup dengan menambah baris tabel.

### 6.5 DNS guard (reflection/amplification)

- **Ancaman.** Penyerang memalsukan alamat korban pada query kecil ke reflektor; respons besar membanjiri korban \[L 18, 24\].
- **Pelacakan query keluar.** Query dari host terlindungi (ens20, UDP ke port 53) dicatat dengan kunci (IP klien, port klien, IP server, txid) dan nilai sidik jari pertanyaan (qname, qtype, qclass), kedaluwarsa 5 detik. Syarat kecocokan mengikuti RFC 5452: ID, pertanyaan, alamat server, serta alamat dan port klien \[L 19\]. qname yang tak bisa dicanonicalisasi dalam batas parser bounded diberi status PARTIAL, bukan MATCH.
- **Respons masuk (ens18, sport 53).** MATCH diteruskan (entri dipertahankan sampai kedaluwarsa agar duplikat sah lewat). UNMATCHED dijatuhkan dengan sedikit toleransi untuk respons terlambat \[R\]. Respons tanpa query pasangan adalah ciri refleksi: korban tidak pernah bertanya.
- **Fragmen.** Respons besar terfragmentasi tidak bisa dicocokkan. Resolver diatur memakai buffer EDNS sekitar 1232 byte (rekomendasi DNS Flag Day 2020) agar fragmentasi jarang, dan fragmen non-pertama ke resolver dijatuhkan saat mode serangan \[L 17, 22\] \[R\].
- **Mode server DNS (ekstensi E2).** Query flood ke server DNS: anggaran per prefix dengan semangat response rate limiting dan respons ANY minimal \[L 20, 21\].
- **Metrik.** Faktor amplifikasi byte (BAF) dan paket (PAF) diukur di reflektor, sebagai metrik lab, bukan fitur keputusan \[L 24\].

### 6.6 Kontrak modul guard (scalable ke protokol lain)

Setiap guard adalah modul dengan lima bagian: (1) pengait parser, (2) skema state, (3) aturan verifikasi, (4) kelas anggaran, (5) keluaran evidence. Modul dipanggil lewat **tail call** berindeks kelas (batas 33 tail call) \[L 39\]. Menambah protokol (NTP, SSDP, QUIC) berarti menambah modul atau baris tabel refleksi, tanpa menyentuh pipeline.

### 6.7 Ringkasan peran server dan klien

| Protokol | Peran server (masuk ke host) | Peran klien (balasan ke host) |
| --- | --- | --- |
| TCP | Tracker handshake, tantangan RST-cookie, anggaran SYN | SYN-ACK/RST tak dikenal dianggarkan (backscatter) |
| UDP | Allow-list + anggaran + kolam unverified | Wajib cocok dengan datagram keluar |
| DNS | Anggaran query per prefix (E2) | Pencocokan query-response (inti) |
| ICMP | Anggaran echo request + error | Echo reply wajib berpasangan |
| ARP | Anggaran per MAC dan plafon gateway | Tidak relevan (link lokal) |

## 7. Peran ML dan mesin keputusan

### 7.1 Posisi ML: pelengkap yang berada di dalam kernel

Pemahamanmu sejalan dengan dokumentasi vendor yang kubaca: **penegakan dilakukan program deterministik di data plane, sedangkan deteksi berjalan di luar jalur paket**. Cloudflare menjelaskan bahwa program XDP (L4Drop) menerapkan aturan mitigasi dari serangan yang sudah terdeteksi dan mengirim sampel paket ke dosd. Analisis sampel dilakukan out of path agar tidak menambah latensi, dan aturan yang dihasilkan bersifat sementara serta kedaluwarsa setelah serangan berhenti \[L 46, 47\]. Dokumentasi yang sama menyebut waktu rata-rata hingga mitigasi serangan L3/L4 di edge sampai sekitar tiga detik, sementara sistem stateful untuk TCP dan DNS memitigasi segera \[L 47\]. Jadi mesin utama adalah penegakan deterministik dan guard stateful; analisis menyusun aturan sebagai pelengkap.

LAPIS mengikuti pembagian yang sama, tetapi memindahkan "analis latar belakang" ke dalam kernel:

| Fungsi pada sistem enterprise | Padanan di LAPIS |
| --- | --- |
| Penegakan deterministik di data plane | Jalur paket S0 sampai S5 |
| Analisis di luar jalur paket | Jalur periodik (bpf\_timer) di kernel |
| Aturan sementara yang kedaluwarsa | Entri blocklist/probation dan skala anggaran dengan TTL |
| Guard stateful dengan mitigasi segera | Guard protokol (Bagian 6) |
| Heuristik dan ML sebagai pelengkap | Mesin keputusan R dan M (Bagian 7.4) |

**Kesimpulan posisi.** ML di LAPIS berada di dalam kernel dan di dalam loop keputusan, sehingga syarat dosen terpenuhi. Perannya adalah **pengatur mode dan anggaran dalam batas pengaman**, bukan penentu verdict tiap paket. Itu yang membuat ML aman dipasang dan tidak membatasi skalabilitas 10G.

### 7.2 Mengapa uji matched-load tampak sama

Jawaban singkat: **keduanya berperan, tetapi penyebab utamanya adalah informasi.**

1. **Informasi.** Fitur sistem A hanyalah counter per sumber per window. Jika benign dan serangan menghasilkan counter yang sama, vektor fiturnya identik dan tidak ada model (DT, RF, MLP, atau lainnya) yang bisa memisahkannya. Besarnya pps tidak mengubah fakta ini.
2. **Realisme benign.** Pada jaringan nyata, satu sumber sah jarang mengirim pada laju serangan. Benign dengan pps sama seperti serangan berarti satu sumber sah berperilaku seperti flash crowd atau pengguna ekstrem: itu kasus sulit, bukan trafik normal. Instingmu benar bahwa serangan volumetrik biasanya terlihat dari laju. Di wilayah itu, threshold dan ML berbasis count sama-sama berhasil.
3. **Kasus nyata yang sulit** justru berada di tempat laju tidak membedakan: flash crowd, serangan low-rate, serangan terdistribusi atau spoofed dengan laju per sumber rendah, dan refleksi (tiap reflektor mengirim sedikit). Jung dkk. menunjukkan bahwa flash crowd dan serangan bisa serupa dalam volume tetapi berbeda pada karakter klien dan distribusi sumbernya \[L 35\].

| Skenario | Count per sumber cukup? | Pembeda yang tersedia di LAPIS |
| --- | --- | --- |
| Banjir dari sedikit sumber, laju jauh di atas benign | Ya (threshold = ML) | Anggaran per sumber |
| Matched-load (benign selaju serangan) | Tidak | Hanya bukti protokol bila ada (SYN, DNS); selain itu anggaran |
| Flash crowd | Tidak | Rasio sumber dikenal, keberhasilan verifikasi, jumlah sumber, burstiness |
| Terdistribusi, laju per sumber rendah | Tidak | Anggaran agregat per prefix dan kolam unverified |
| Spoofed | Tidak bermakna | Verifikasi kepemilikan alamat |
| Refleksi | Tidak | Respons tanpa query pasangan |

**Implikasi pengujian: dua keluarga skenario, keduanya dilaporkan.**

- **Keluarga R (realistis).** Benign dengan banyak sumber (minimal 100), laju per sumber berekor berat (Zipf atau Pareto), TCP dua arah, UDP request-response, DNS lookup, ICMP jarang, pola ON/OFF. Serangan disapu pada intensitas **1x, 3x, 10x, dan 100x** persentil ke-99 laju benign per sumber.
- **Keluarga H (hard negative).** Matched-load dan flash crowd.

Sapuan intensitas menjawab pertanyaanmu secara empiris: kurva tempat A dan threshold gagal dan tempat LAPIS bertahan. Klaim yang aman untuk laporan: A bekerja ketika laju serangan jauh di atas benign; A runtuh pada keluarga H; LAPIS bertahan pada keluarga H di tempat bukti protokol ada, dan di tempat bukti tidak ada (ARP, ICMP, UDP) LAPIS mempertahankan goodput trafik verified melalui anggaran.

### 7.3 Evidence vector E (masukan ML dan aturan)

Setiap window, timer menghitung 14 fitur integer **per kelas protokol** dari counter per-CPU. Tidak ada fitur yang bergantung pada state per sumber, sehingga biayanya tidak tumbuh dengan jumlah sumber.

| # | Fitur | Definisi (integer, tanpa float) |
| --- | --- | --- |
| 1 | pps\_total | Paket kelas ini per detik |
| 2 | pps\_unverified | Paket dari sumber unverified per detik |
| 3 | unver\_ratio\_pm | pps\_unverified / pps\_total x 1000 |
| 4 | verif\_success\_pm | Keberhasilan verifikasi x 1000. SYN: handshake selesai atau RST-cookie valid per SYN baru. DNS: MATCH per (MATCH + UNMATCHED). ICMP: reply berpasangan per reply. ARP: MAC dikenal per total ARP. UDP: paket mode klien yang cocok per total mode klien |
| 5 | new\_src\_rate | Estimasi sumber baru per detik (selisih HyperLogLog antar window) |
| 6 | uniq\_src | Estimasi HyperLogLog sumber unik |
| 7 | top1\_share\_pm | Porsi sumber teratas x 1000 (dari kandidat heavy hitter) |
| 8 | top8\_share\_pm | Porsi 8 sumber teratas x 1000 (batas bawah) |
| 9 | avg\_size | Byte per paket |
| 10 | size\_mode\_share\_pm | Porsi bin ukuran paket terbesar (histogram 8 bin per-CPU) x 1000 |
| 11 | burst\_cov\_pm | Koefisien variasi 16 sub-interval window x 1000 |
| 12 | baseline\_ratio\_pm | pps\_total / EWMA baseline x 1000 |
| 13 | pool\_util\_pm | Pemakaian kolam unverified (L3) per kapasitas x 1000 |
| 14 | drop\_ratio\_pm | Paket di-drop anggaran per pps\_total x 1000 |

**Catatan.** Inter-arrival time per paket tidak dipakai langsung karena butuh timestamp per paket per sumber, yaitu penulisan ke state bersama di jalur panas. Fitur 11 memberi informasi burstiness setara (apakah laju seragam seperti generator atau berombak seperti aplikasi) dengan biaya O(1): satu increment per-CPU pada indeks sub-interval. Fitur 10 dan 11 rentan terhadap artefak generator trafik, dan ditangani lewat ablation (7.6).

### 7.4 Dua mesin keputusan

Keduanya membaca E yang sama dan menggerakkan aktuator yang sama. Satu-satunya beda adalah fungsi keputusan.

**LAPIS-R (aturan).** Mode per kelas: NORMAL, SUSPECT, ATTACK, dengan histeresis. Nilai awal berikut \[R\] dikalibrasi pada benign dan dibekukan.

| Kelas | Masuk ATTACK (2 window berturut-turut) | Masuk SUSPECT |
| --- | --- | --- |
| SYN | pps\_total >= max(lantai, 4x baseline) dan verif\_success <= 300 permil | pps\_total >= 2x baseline atau verif\_success <= 600 permil |
| DNS | Respons UNMATCHED >= lantai dan verif\_success <= 500 permil | verif\_success <= 800 permil |
| ICMP, ARP, UDP | pool\_util >= 900 permil atau baseline\_ratio >= 4000 permil | pool\_util >= 600 permil atau baseline\_ratio >= 2000 permil |

Keluar dari mode: di bawah 50% ambang masuk selama 5 window berturut-turut.

**Efek mode pada aktuator.**

| Mode | Tantangan SYN | Kolam unverified (L3) | Blocklist heavy hitter | Fragmen UDP/DNS |
| --- | --- | --- | --- | --- |
| NORMAL | Mati (tracker pasif) | Nominal | Mati | Dibiarkan |
| SUSPECT | Disiapkan, belum aktif | Dikalikan 0,5 | Mati | Dibiarkan |
| ATTACK | Aktif | Dikalikan 0,25 | Aktif | Dijatuhkan |

**Blocklist heavy hitter** (aturan, bukan ML): sumber unverified dengan estimasi paket per window melebihi 4x fair share (kolam dibagi jumlah sumber aktif) masuk BLOCKED dengan TTL awal 10 detik, digandakan tiap pelanggaran sampai 300 detik \[R\]. Keputusan per sumber sengaja bukan ML agar biaya tidak tumbuh dengan jumlah sumber.

**LAPIS-M (ML).** Model kecil per kelas memetakan E ke keputusan biner {NORMAL, ATTACK}, karena label ground truth dari manifest hanya mengenal fase normal dan fase serangan. SUSPECT tidak dilatih, melainkan diturunkan dari persistensi: satu window berstatus ATTACK menurut model berarti SUSPECT, dua window berturut-turut berarti ATTACK. Kandidat model sama dengan tujuan proposal: DT, RF, dan MLP. ML hanya boleh bergerak dalam **batas pengaman**:

- **G1.** Kenaikan mode maksimum satu tingkat per window.
- **G2.** ATTACK hanya bila pps\_total melampaui lantai kelas, sehingga derau pada trafik sepi tidak memicu mode serangan.
- **G3.** Penurunan mode butuh 5 window stabil, apa pun keluaran model.
- **G4.** Mode akhir adalah maksimum antara keluaran model dan **R\_hard**, yaitu invarian keselamatan yang tidak bisa dimatikan ML (kolam jenuh di atas 950 permil atau plafon L4 tercapai).

### 7.5 Inferensi ML di kernel

- **Frekuensi.** Satu inferensi per kelas per window, yaitu 5 inferensi per detik. Tidak ada inferensi per paket.
- **Bentuk model.** DT dengan kedalaman maksimal 6. RF maksimal 10 pohon kedalaman 6. MLP 14 -> 8 -> 8 -> 3 dengan bobot int32 dan enlargement factor mengikuti pendekatan Zhang dkk. \[L 52\]. DT dan RF dikonversi ke kode C statis dengan emlearn \[L 55\] \[V: opsi konversi inline berbentuk if-else yang ramah verifier\].
- **Biaya.** DT sekitar 6 perbandingan per kelas, RF paling banyak sekitar 60 node per kelas, MLP sekitar 200 perkalian-akumulasi per kelas. Totalnya jauh di bawah satu mikrodetik per window. Sebagai pembanding, sistem A pada proposal menjalankan 128 inferensi per window (perkiraan 13 sampai 38 mikrodetik) yang tumbuh bersama jumlah sumber.
- **Verifier.** Tanpa loop pada inferensi DT/RF (tidak ada pointer dinamis); MLP memakai loop berbatas konstan. Model berupa konstanta di program \[L 39\].
- **Penggantian model.** Model aktif dipilih lewat konfigurasi (R, DT, RF, MLP) tanpa reload, seperti pada proposal. Model baru dipasang dengan memuat program baru secara atomik \[V: update link XDP atomik\].

### 7.6 Data, pelatihan, dan validasi

- **Data sendiri dari testbed.** E bergantung pada bukti guard yang hidup (pencocokan DNS, handshake, kolam unverified), yang tidak bisa dibentuk dari PCAP satu arah. Dataset dibangkitkan dengan menjalankan LAPIS dalam **mode observe** (guard menghitung evidence, tidak menegakkan) melintasi matriks kampanye: profil benign (keluarga R) x jenis serangan x intensitas x durasi, ditambah keluarga H. Label dari manifest timeline kampanye; window dalam jarak satu window dari batas fase diberi label ignore.
- **CIC-DDoS2019 tetap dipakai** untuk sistem A (sesuai proposal) dan sebagai **validasi eksternal LAPIS**: segmen serangan di-replay, hasil deteksi dan mitigasi dilaporkan dengan catatan bahwa dataset itu punya artefak lingkungan penangkapan \[L 56\].
- **Pembagian data.** Dikelompokkan per kampanye (seed berbeda), dengan set uji berisi intensitas dan profil benign yang tidak dilihat saat training.
- **Risiko korelasi palsu.** Model bisa belajar "ciri TRex" (laju seragam, ukuran tetap), bukan ciri serangan. Mitigasi: generator diacak (benign ON/OFF dan berekor berat, serangan dengan jitter, burst, dan ukuran bervariasi), ablation tanpa fitur 10 dan 11 harus tidak mengubah hasil secara berarti, dan uji pada replay CIC.
- **Metrik.** F1 biner per kelas, label 6 kelas turunan beserta confusion matrix 6x6 di level window (Bagian 7.8), waktu sampai mode benar, laju flapping (perpindahan mode per menit), collateral pada benign, dan biaya inferensi.

### 7.7 Membandingkan aturan dan ML

Perbandingan hanya mengubah fungsi keputusan (R vs M) pada E dan aktuator yang sama. Hipotesis:

- **H-M1 (ramp-up dan batas samar).** M lebih awal masuk SUSPECT atau lebih sedikit flapping daripada ambang tetap.
- **H-M2 (flash crowd vs serangan).** M yang menggabungkan rasio sumber dikenal, verifikasi, dan burstiness memisahkan lebih baik daripada aturan satu fitur.
- **H-M3 (kasus jelas).** R dan M setara.

Bila hasilnya setara, kesimpulan yang jujur dan sah: pada kelas itu aturan sudah cukup, ML tervalidasi ekuivalen, dan perbedaan tidak dipaksakan. Hasil dilaporkan dengan sebaran antar seed.

### 7.8 Hubungan dengan model proposal (6 kelas)

Keluaran enam kelas pada proposal **tidak hilang**; ia diturunkan di level window dari lima keputusan biner.

| Kelas pada proposal | Padanan di LAPIS |
| --- | --- |
| Normal | Kelima kelas protokol berstatus NORMAL |
| ARP Flood | Kelas ARP berstatus ATTACK |
| ICMP Flood | Kelas ICMP berstatus ATTACK |
| SYN Flood | Kelas SYN berstatus ATTACK |
| UDP Flood | Kelas UDP berstatus ATTACK |
| DNS Amplification | Kelas DNS berstatus ATTACK |

- **Mixed attack.** Bila lebih dari satu kelas ATTACK, window dilaporkan multi-label. Untuk confusion matrix 6x6 dipakai kelas dominan (pps\_unverified terbesar), dan metrik per kelas dilaporkan terpisah.
- **Metrik Bab 2.2.9** (accuracy, precision, recall, F1 makro, FPR, TNR, ADR) tetap dihitung di level window dengan definisi yang sama, sehingga hasil LAPIS dan sistem A bisa dibandingkan pada tabel yang sama.
- **Mengapa bukan satu model 6 kelas.** Lima model biner lebih kecil (14 fitur, pohon dangkal), tiap kelas bergerak bersama guard-nya sendiri, dan mixed attack ditangani wajar karena beberapa kelas boleh ATTACK sekaligus. Satu model enam kelas butuh masukan gabungan lima kelas (sekitar 70 fitur) dan kelas gabungan untuk mixed attack. Varian satu model enam kelas dicatat sebagai eksperimen opsional bila dosen menghendaki keluaran enam kelas secara harfiah.

## 8. State, map, dan memori

| Map | Tipe | Kunci -> nilai | Kapasitas awal | Konkurensi | Saat penuh |
| --- | --- | --- | --- | --- | --- |
| cfg | ARRAY (2 slot) | indeks -> konfigurasi | 2 | Baca saja di jalur panas; slot aktif ditukar lewat satu indeks | Tidak berlaku |
| svc\_policy | HASH | (IP, port, proto) -> peran, anggaran | 256 | Baca saja | Layanan tak terdaftar mengikuti kebijakan default |
| src\_state | LRU\_HASH | (sumber, kelas) -> status, kedaluwarsa, strike, TAT | 131.072 | Atomik per entri | Evict LRU: verified kembali unverified (aman); blocked bisa lepas (dihitung) |
| tcp\_hs | LRU\_HASH | tuple 4 -> seq SYN-ACK, waktu | 65.536 | Atomik | Entri lama hilang; handshake sah mengulang |
| dns\_q | LRU\_HASH | (klien, port, server, txid) -> sidik pertanyaan, exp | 65.536 | Atomik | Respons sah dianggarkan sebagai UNMATCHED kecil |
| icmp\_echo | LRU\_HASH | (remote, lokal, id) -> exp | 16.384 | Atomik | Reply sah masuk kolam tak berpasangan |
| udp\_assoc | LRU\_HASH | tuple 5 -> exp | 65.536 | Atomik | Mode klien: balasan sah dianggarkan |
| arp\_mac | LRU\_HASH | MAC -> TAT, terakhir terlihat IP, flag | 16.384 | Atomik | MAC lama hilang, turun ke kolam tak dikenal |
| prefix\_bud | LRU\_HASH | /24 -> TAT | 16.384 | Atomik | Agregat prefix tak terlacak (dicatat) |
| glob\_bud | PERCPU\_ARRAY | (layanan, level) -> irisan GCRA | Tetap | Per-CPU | Tidak berlaku |
| cnt | PERCPU\_ARRAY | (bank, kelas, alasan) -> u64 | Tetap | Per-CPU | Tidak berlaku |
| cms | PERCPU\_ARRAY | (bank, baris, kolom) -> u32 | 2 x 4 x 4096 | Per-CPU | Tidak berlaku |
| hll | PERCPU\_ARRAY | (bank, register) -> u8 | 2 x 1024 | Per-CPU | Tidak berlaku |
| cand | LRU\_HASH | sumber -> estimasi | 1.024 | Atomik | Kandidat terlemah tergusur |
| evidence | ARRAY | (kelas, slot ring) -> E | 5 x 64 | Penulis tunggal (timer) | Tidak berlaku |
| mode | ARRAY | kelas -> mode, sejak, skala | 5 | Penulis tunggal (timer) | Tidak berlaku |
| timer\_ctrl | ARRAY | 0 -> bpf\_timer | 1 | Init | Tidak berlaku |
| events | RINGBUF | event transisi mode dan blokir | 4 MiB | Multi-produser | Event dibuang dan dihitung; keputusan tidak terpengaruh |

**Memori.** Perkiraan total sekitar 35 MiB pada 16 CPU: tabel LRU sekitar 27 MiB, sketch dan counter per-CPU sekitar 2 MiB, ring buffer 4 MiB \[V: ukur dengan bpftool map show\]. Keluaran event hanya transisi mode, blokir, dan ringkasan evidence per window, **tidak pernah per paket**. Drop per paket cukup dihitung di counter beralasan.

**Aturan saat penuh (P3).** Tiap map punya perilaku penuh yang dinyatakan. Penuh tidak boleh mengubah verdict secara diam-diam: setiap kejadian eviction dan setiap fail-open memiliki counter sendiri, dan lonjakan counter itu ikut menjadi evidence.

## 9. Waktu dan konkurensi

### 9.1 Epoch ganda per-CPU

- Counter, sketch, dan register HLL punya **dua bank** per CPU. Paket membaca nomor epoch sekali di awal program dan menulis ke bank `epoch mod 2` pada CPU-nya sendiri. Tidak ada lock dan tidak ada tulis ke cache line bersama \[R\].
- **Timer dua tahap.** Tahap 1 (akhir window) menaikkan epoch, lalu mengatur tahap 2 dua milidetik kemudian. Tahap 2 menjumlahkan bank lama lintas CPU, menghitung E, menjalankan mesin keputusan, menulis mode dan blocklist, lalu mengosongkan bank lama. Jeda dua milidetik memberi waktu bagi paket yang sedang diproses untuk selesai.
- **Galat terbatas.** Paket yang terlambat menulis ke bank lama setelah dikosongkan paling banyak satu paket per CPU per rotasi. Itu diabaikan terhadap ribuan sampai jutaan paket per window \[R\].
- **Pemeriksaan konservasi.** Jumlah counter per kelas dibandingkan dengan counter total per-CPU. Selisih di atas toleransi menandai window INVALID: mode tidak berpindah dan counter `invalid_window` naik. Pendekatan ini melanjutkan konsep window valid/invalid yang sudah ada pada sistem v1 \[R\].
- **Batas kerja timer.** Callback timer berjalan di konteks softirq, jadi kerja per tick dibatasi: tidak ada GC pemindaian (bpf\_for\_each\_map\_elem tidak punya kursor untuk melanjutkan), sehingga kedaluwarsa dievaluasi malas saat lookup dan pembuangan entri diserahkan ke LRU kernel, sedangkan agregasi hanya menyentuh array dan kandidat berukuran tetap \[L 39\].

### 9.2 Konfigurasi konsisten

User space menulis konfigurasi ke slot tidak aktif, lalu menukar indeks aktif dengan satu tulis u32. Paket membaca indeks sekali, sehingga tidak pernah melihat konfigurasi setengah jadi \[R\].

### 9.3 Fitur kernel yang dibutuhkan

| Kebutuhan | Fitur | Kernel minimum | Status |
| --- | --- | --- | --- |
| Timer di kernel | bpf\_timer | 5.15 | \[L 39\] |
| Loop berbatas dinamis | bpf\_loop | 5.17 | \[L 39\] |
| CAS atomik pada nilai map | BPF\_CMPXCHG | 5.12 | \[L 39\] \[V: di XDP\] |
| Iterasi map | bpf\_for\_each\_map\_elem | 5.13 | \[L 39\] |
| Ring buffer | BPF\_MAP\_TYPE\_RINGBUF | 5.8 | \[L 39\] |
| Waktu kasar yang murah | bpf\_ktime\_get\_coarse\_ns | 5.11 | \[V\] |
| SYN cookie tanpa socket (opsi T-SP) | bpf\_tcp\_raw\_\*\_syncookie | sekitar 6.0 | \[L 38\] |
| XDP\_TX di virtio-net dengan antrean kurang | Mode locked | Sejak 2021 | \[L 40\] |

Guest uji berkernel 6.8 memenuhi semua baris di atas, dengan catatan \[V\] yang diverifikasi pada tahap qualification.

## 10. Skalabilitas menuju 10G

### 10.1 Anggaran waktu per paket

Pada 10GbE, frame minimum 64 byte ditambah 20 byte preamble dan jeda antar-frame menghasilkan **14,88 Mpps**. Jika trafik tersebar rata ke q antrean RX (satu core per antrean), waktu per paket pada 100% core adalah q x 67,2 ns.

| Antrean (core) | Mpps per antrean | Waktu per paket pada 100% core | Pada utilisasi 70% |
| --- | --- | --- | --- |
| 1 | 14,88 | 67 ns | 47 ns |
| 2 | 7,44 | 134 ns | 94 ns |
| 4 | 3,72 | 269 ns | 188 ns |
| 8 | 1,86 | 538 ns | 376 ns |
| 16 | 0,93 | 1.075 ns | 753 ns |

Sebagai acuan, paper XDP melaporkan hingga 24 Mpps pada satu core untuk drop paket minimal (NIC 100G, CPU 3,6 GHz) \[L 36\]; sumber lanjutan dari penulis yang sama menekankan bahwa overhead kecil, termasuk pemanggilan fungsi, sudah terasa pada laju setinggi itu \[L 37\]. Angka pada ixgbe belum diketahui dan harus diukur \[V\].

**Target biaya per jalur \[R\]**, diverifikasi pada eksperimen S1:

| Jalur | Target |
| --- | --- |
| Drop cepat (blocked, bogon, malformed) | <= 80 ns |
| Pass terverifikasi | <= 150 ns |
| Unverified lewat anggaran | <= 250 ns |
| Tantangan SYN (XDP\_TX), hanya saat serangan, dengan laju dibatasi | <= 600 ns |

Rumus kebutuhan core: `core = pps x t_rata-rata / (1e9 x utilisasi)`. Contoh: 14,88 Mpps pada 250 ns dengan utilisasi 70% membutuhkan sekitar 5,3 core; pada 150 ns sekitar 3,2 core.

### 10.2 Bottleneck dan cara LAPIS menghindarinya

| Bottleneck skalabilitas | Pendekatan LAPIS | Sumber |
| --- | --- | --- |
| Lock global per paket | Tanpa lock. Atomik per kunci, irisan anggaran per-CPU | \[L 39, 28\] |
| Cache line bouncing pada counter | Counter, sketch, dan HLL per-CPU dengan dua bank | \[L 39\] |
| Biaya tumbuh dengan jumlah sumber | Sketch berukuran tetap (CMS, HLL), kandidat heavy hitter terbatas, ML per kelas | \[L 30, 31, 32\] |
| Kehabisan state | Semua tabel LRU terbatas, tracker TCP hanya setelah SYN-ACK, entri verified dapat dibuat ulang | \[L 10\] |
| Event per paket ke user space | Tidak ada; hanya transisi mode dan blokir | \[R\] |
| Kerja timer membengkak | Kerja per tick dibatasi, struktur berukuran tetap | \[L 39\] |
| Float dan pembagian di jalur panas | Aritmetika integer dan shift; pembagian hanya di timer | \[L 39\] |
| Overhead pemanggilan fungsi | Fungsi jalur panas di-inline | \[L 37\] |
| Banjir ARP menumpuk di satu antrean | Jalur ARP minimal (satu hash MAC, satu GCRA) | \[V\] |

### 10.3 Persiapan bare metal (X540-T2, driver ixgbe)

- **RSS.** NIC sebelum X550 mendukung paling banyak 16 antrean RSS; X550 ke atas 64 \[L 41\]. Atur jumlah antrean sama dengan jumlah core yang dipakai, atur IRQ affinity, dan jaga lokalitas NUMA \[R\].
- **Hash.** Default UDP4 menghitung hash hanya dari IP sumber dan tujuan, sedangkan TCP default memakai 4-tuple \[L 41\] \[V: periksa dengan `ethtool -n <if> rx-flow-hash udp4` dan `tcp4`\]. Desain tidak boleh mengandalkan afinitas sumber ke CPU; itu sebabnya bucket per-kunci memakai atomik dan bukan state per-CPU.
- **XDP native** pada ixgbe didukung sejak kernel 4.12 (proposal \[26\]). Periksa kompatibilitas MTU dan LRO dengan XDP serta ketersediaan TX ring XDP per CPU untuk XDP\_TX \[V\].
- **Generator.** TRex membutuhkan NIC yang didukung DPDK; periksa dukungan X540 pada versi TRex yang dipakai \[V\].

### 10.4 Yang bisa dibuktikan di VM dan di bare metal

| Aspek | VM (VirtIO, vCPU terbatas) | Bare metal (X540, N antrean) | Yang terlihat dari selisih |
| --- | --- | --- | --- |
| Biaya per jalur (ns/paket) | Valid sebagai peringkat dan bentuk kurva | Angka absolut | Pengaruh DMA, cache, DDIO |
| Kapasitas pps | **Tidak boleh diklaim** (vhost, steal time, generator di VM) | Dapat diklaim | Titik patah sistem |
| Skala antar-core | 1 ke 2 vCPU | 1 ke 16 antrean | Efisiensi paralel |
| XDP\_TX | Mode locked bila antrean kurang \[L 40\] | TX ring per CPU \[V\] | Biaya tantangan SYN |
| Perilaku state (eviction, fail-open) | Sama | Sama | Validasi logika, bukan kapasitas |

Biaya per jalur diukur dengan statistik program BPF (`kernel.bpf_stats_enabled`, rasio run\_time\_ns per run\_cnt) dan perf \[L 39\] \[V\]. VM memberi **peringkat biaya dan bentuk kurva**; bare metal memberi **angka kapasitas**.

### 10.5 Eksperimen skalabilitas

| ID | Eksperimen | Hipotesis yang dapat gagal |
| --- | --- | --- |
| S1 | Mikrobenchmark biaya per jalur | Biaya tiap jalur konstan (selisih di bawah 10%) terhadap jumlah sumber dan pps |
| S2 | Sapuan pps dari 100 kpps sampai maksimum | Goodput verified LAPIS bertahan; A menurun lebih awal |
| S3 | Skala core (1 sampai N) | Efisiensi paralel >= 0,8 sampai 4 core \[R\] |
| S4 | Skala state (10^2 sampai 10^6 sumber, churn) | Biaya jalur panas konstan, biaya timer terbatas; pada A biaya timer tumbuh dengan jumlah sumber |
| S5 | Transisi mode (serangan naik dan turun) | Time-to-Mitigation dan flapping terkendali |
| S6 | Sapuan intensitas serangan 1x sampai 100x (keluarga R dan H) | LAPIS bertahan pada H; A runtuh pada H |

Bentuk kurva di bare metal diharapkan sama dengan VM, dengan titik patah yang bergeser. Penyimpangan besar diselidiki (cache, NUMA, kontensi), bukan diabaikan.

## 11. Pembanding A dan perubahan terhadap proposal sempro

### 11.1 Definisi pembanding

**Sistem A** adalah sistem pada proposal: fitur per IP per window (packet rate, byte rate, ARP/SYN/UDP/ICMP/DNS count, average packet size) ditambah estimasi unique source, window 1 detik, model DT/RF/MLP hasil konversi emlearn yang dijalankan BPF Timer pada 128 sumber teratas, dengan aksi PASS, THROTTLE, BLACKLIST, DROP, dilatih pada CIC-DDoS2019 dan trafik ARP/ICMP sendiri. Implementasinya sudah ada sebagai engine A pada ddos-system-v1.

**Opsional A0:** sistem A dengan fungsi keputusan diganti ambang pada fitur yang sama (kode C0 sudah ada). Tujuannya menunjukkan bahwa ML di atas count tidak menambah informasi dibanding ambang. Opsional lain dari proposal: nftables hashlimit, Suricata, dan Snort 3 \[L 48\], hanya jika waktu memungkinkan.

### 11.2 A vs LAPIS

| Aspek | A | LAPIS |
| --- | --- | --- |
| Informasi | Count per sumber | Bukti protokol, anggaran, evidence agregat |
| Peran ML | Menentukan kelas per sumber (128 teratas) | Pengatur mode per kelas dengan batas pengaman |
| Biaya timer | Tumbuh dengan jumlah sumber | Tetap (jumlah kelas dan ukuran sketch) |
| State | Counter per sumber per window, direset tiap window | Tabel verified dan unverified terbatas, kedaluwarsa dievaluasi malas |
| Spoofed dan refleksi | Tidak ada pembeda per sumber | Verifikasi pemilik alamat dan pencocokan query-response |
| Matched-load | Runtuh | Bertahan sejauh ada bukti; selain itu anggaran |
| Skalabilitas | Lock dan state tumbuh | Per-CPU, atomik per kunci, terbatas |
| Waktu mitigasi | Setelah window pertama | Segera untuk guard stateful; per window untuk mode |

### 11.3 Bila ditanya penguji atau pembimbing

| Pertanyaan | Jawaban singkat | Bukti yang harus ada di Bab 4 |
| --- | --- | --- |
| Kenapa berubah dari yang disetujui saat sempro? | Eksperimen awal menunjukkan batas informasi pada count. Perubahan didorong data dan dilaporkan sebagai temuan; A tetap diimplementasi dan dievaluasi | Matched-load A vs LAPIS, sapuan intensitas S6 |
| Apakah A salah? | Tidak. A valid ketika laju serangan jauh di atas benign; batasnya ditunjukkan | Keluarga R |
| Apakah judul dan tujuan masih terpenuhi? | Ya: ML in-kernel (DT, RF, MLP via emlearn), eBPF/XDP, lima serangan, L2 sampai L4, evaluasi bertahap virtual ke bare metal. Yang berubah: fitur, peran ML, mekanisme mitigasi | Tabel pemetaan 11.4 |
| Kalau aturan sudah cukup, untuk apa ML? | ML mengatur mode dalam batas pengaman, dibandingkan langsung dengan aturan; bila setara dilaporkan setara | Bagian 7.7 |
| Apakah ML benar-benar penuh di kernel? | Ya. Inferensi berjalan di timer kernel; mode dan blocklist ditulis di kernel; user space tidak memutuskan | Bagian 7.5, uji tanpa proses user space |
| Bagaimana dengan klaim 10G? | Properti desain dan biaya per jalur di VM; angka kapasitas hanya dari bare metal | S1 sampai S4 |

### 11.4 Pemetaan perubahan terhadap proposal

| Bagian proposal | Status | Catatan |
| --- | --- | --- |
| Latar belakang dan celah penelitian | Tetap, ditambah | Tambahkan batas informasi count dan kebutuhan bukti protokol \[L 10, 19\] |
| Rumusan masalah 1 (inline L2 sampai L4) | Tetap |  |
| Rumusan masalah 2 (model ML in-kernel) | Tetap, masukan dan peran berubah | DT, RF, MLP via emlearn; masukan menjadi E, peran menjadi pengatur mode |
| Rumusan masalah 3 (efektivitas vs konvensional) | Pembanding berubah | A sebagai pembanding utama; nftables, Suricata, Snort 3 opsional |
| Batasan masalah | Tetap, ditambah | Lima serangan tetap; spoofing ditangani untuk SYN dan DNS; ARP, ICMP, UDP hanya anggaran |
| Desain sistem | Diganti | Window per IP dan top-128 menjadi arsitektur LAPIS; 9 fitur menjadi E (14 fitur); PASS/THROTTLE/BLACKLIST/DROP menjadi verified/unverified, anggaran, blocklist |
| Skenario pengujian | Tetap, ditambah | Tiga lingkungan tetap; tambah keluarga R dan H serta sapuan intensitas |

### 11.5 Menjalankan model proposal (sistem A)

Model proposal bisa dijalankan dengan tiga cara. Cara (a) wajib, cara (b) opsional, cara (c) berlaku untuk ML LAPIS.

| Cara | Isi | Status pada kode saat ini |
| --- | --- | --- |
| (a) A sebagai pembanding terpisah pada testbed yang sama | Fitur 9 dimensi per sumber per window, label 6 kelas, DT/RF/MLP | Engine A sudah ada: ekstraksi fitur, pelatihan grouped-CV dengan batas FPR, ekspor integer. Header model masih placeholder `untrained` (READY=0), jadi perlu dataset berlabel manifest, pelatihan, ekspor, dan uji prediction agreement |
| (b) A sebagai modul di dalam LAPIS (LAPIS+A, opsional) | Counter 7 per sumber hanya untuk kandidat heavy hitter (maksimal 128), model A berjalan per window, keluarannya menjadi evidence tambahan atau masukan blocklist | Belum ada. Biaya terbatas karena hanya kandidat. Gunanya kontinuitas dengan sempro dan ablation: apakah klasifikasi per sumber menambah nilai di atas E |
| (c) ML baru pada E | Fitur dan label berbeda (Bagian 7.3 dan 7.4), harus dilatih ulang | Pipeline training dapat dipakai ulang dengan perubahan dimensi dan label biner per kelas |

**Catatan keadilan untuk cara (a).** Engine A pada kode v1 memakai **satu spin lock global pada jalur paket**, sedangkan proposal menetapkan map per-CPU (`ip_window_stats` bertipe LRU\_PERCPU\_HASH). Untuk membandingkan **klasifikasi**, engine v1 cukup. Untuk membandingkan **skalabilitas**, A harus diimplementasikan setia pada proposal (per-CPU). Tanpa itu penguji dapat menilai A sengaja dirugikan.

**Ekspektasi untuk cara (b).** Karena fitur A hanyalah count, model itu tidak menambah informasi di atas evidence E untuk kelas tanpa pembeda. Hasilnya dilaporkan apa adanya.

## 12. Rancangan evaluasi

| Pertanyaan riset | Eksperimen | Metrik | Pembanding |
| --- | --- | --- | --- |
| RQ1: Apakah LAPIS mempertahankan layanan pada lima serangan? | Keluarga R, sapuan 1x sampai 100x | Goodput verified, collateral benign, serangan yang lolos, Time-to-Mitigation | A, tanpa proteksi |
| RQ2: Bagaimana pada hard negative? | Keluarga H (matched-load, flash crowd) | Sama dengan RQ1 | A |
| RQ3: Apakah ML menambah nilai dibanding aturan? | Bagian 7.7 | Macro-F1 mode, flapping, waktu sampai mode benar | LAPIS-R vs LAPIS-M |
| RQ4: Apakah desainnya skalabel? | S1 sampai S5 | ns per paket, efisiensi core, perilaku state | A |
| RQ5: Apakah hasil bertahan pada serangan nyata? | Replay CIC-DDoS2019 | Deteksi dan mitigasi | A |

- **Metrik per kelas.** Untuk SYN dan DNS: deteksi dan false positive. Untuk ARP, ICMP, UDP: **hanya** goodput verified dan collateral, karena tidak ada klaim deteksi (Bagian 2).
- **Skenario yang sudah didukung lab:** churn UDP, DNS dengan beberapa reflektor. **Skenario yang perlu ditambah:** benign realistis (Zipf, ON/OFF), flash crowd, SYN dari IP asli yang membalas RST, ARP dengan MAC acak, spoofing dalam prefix, refleksi dengan BAF terukur.
- **Catatan konsistensi.** ddos-multi-lab menyatakan membutuhkan release lama dengan frozen plan yang cocok. Sebelum dipakai untuk LAPIS, runner dan parser-nya harus di-qualify ulang, dan hasil dua garis kode tidak boleh dicampur.

## 13. Risiko, batas klaim, dan daftar verifikasi

| Risiko | Dampak | Mitigasi |
| --- | --- | --- |
| Banyak guard sekaligus | Kompleksitas dan bug | Kontrak modul (6.6), tahapan bertahap (Bagian 14) |
| Verifier menolak loop CAS atau callback timer besar | Program tidak termuat | Percobaan CAS dibatasi, kerja timer dipecah dan dibatasi \[L 39\] |
| XDP\_TX tantangan sulit pada virtio | Guard SYN aktif tidak teruji di VM | Uji di ixgbe; cadangan: anggaran saja dan laporkan |
| Penyerang IP asli lolos verifikasi | Verified bukan berarti jinak | Anggaran per sumber (L1); batas dinyatakan di laporan |
| Korelasi palsu dari generator | Model belajar ciri TRex | Randomisasi, ablation, replay CIC (7.6) |
| Collateral pada klien baru saat serangan | Pengguna sah baru tertunda | Diukur dan dilaporkan; sisihkan kuota minimal kolam unverified untuk sumber baru \[R\] |
| Eviction BLOCKED | Sumber terblokir lepas lebih awal | Kapasitas besar dan counter eviction |
| ML tidak menambah nilai | Klaim ML lemah | Dilaporkan jujur sebagai temuan (7.7) |
| ARP, ICMP, UDP tanpa pembeda | Tidak ada klaim deteksi | Klaim sebatas perlindungan melalui anggaran |
| Spoofing dalam prefix pada volume sangat tinggi | Kolam unverified jenuh | Plafon L4 dan batas dinyatakan |

**Daftar \[V\] yang harus diverifikasi sebelum menjadi klaim:**

1. CAS atomik pada nilai map di XDP pada kernel 6.8.
2. Ketersediaan `bpf_ktime_get_coarse_ns`.
3. XDP\_TX pada virtio-net dengan antrean tunggal, termasuk checksum software.
4. Perilaku RSS untuk ARP (apakah selalu ke satu antrean).
5. Konfigurasi flow-hash ixgbe untuk UDP dan TCP.
6. Opsi konversi emlearn yang menghasilkan if-else inline.
7. Update link XDP atomik untuk penggantian model.
8. Syarat SYNPROXY dan sysctl pada node 2 (opsi T-SP).
9. `bpf_loop` di dalam callback timer pada 6.8.
10. Jumlah instruksi saat semua modul digabung (bpftool prog show).
11. Kompatibilitas MTU dan LRO dengan XDP pada ixgbe.

## 14. Tahapan implementasi (urut menurut ketergantungan)

1. Kerangka data plane: S0 sampai S2, counter, epoch ganda, timer dua tahap. Gate: lolos verifier dan S1 awal.
2. Anggaran GCRA (L1 sampai L4) dan kode alasan drop. Gate: uji kontensi multi-core.
3. Guard DNS serta ICMP dan UDP mode klien (state sederhana, tanpa XDP\_TX).
4. Tracker SYN pasif dan guard ARP.
5. Tantangan RST-cookie dengan XDP\_TX \[V\].
6. Evidence vector dan LAPIS-R; mode observe untuk membangkitkan dataset.
7. Pelatihan DT, RF, MLP; konversi; validasi ekuivalensi (prediction agreement) sebagai go/no-go; LAPIS-M.
8. Kampanye keluarga R dan H, sapuan intensitas, dan A sebagai pembanding.
9. Bare metal: ulangi S1 sampai S6.

Gate tiap tahap mengikuti pola go/no-go pada proposal (Gambar 3.3). Dokumen ini sengaja tidak memuat jadwal.

## 15. Sumber

Status: **Dibuka** = halaman dibuka dan dibaca pada sesi ini; **Baku** = RFC, paper, atau dokumen standar yang kuacu dari pengetahuan baku dan tidak dibuka ulang (periksa nomor dan bagian sebelum dikutip di laporan); **Belum** = belum diverifikasi.

| No | Sumber | Dipakai untuk | Status |
| --- | --- | --- | --- |
| 1 | RFC 826, Ethernet ARP | Definisi ARP | Baku |
| 2 | RFC 5227, IPv4 Address Conflict Detection | Probe dan announcement ARP | Baku |
| 3 | Cisco, Dynamic ARP Inspection ([panduan](https://www.cisco.com/en/US/docs/general/Test/dwerblo/broken_guide/dynarp.pdf)) | Default 15 pps pada port tak tepercaya, burst 1 detik | Dibuka |
| 4 | RFC 792, ICMP | Tipe ICMP | Baku |
| 5 | RFC 1122, Host Requirements | ICMP port unreachable untuk UDP | Baku |
| 6 | RFC 1812, Router Requirements | Pembatasan laju ICMP | Baku |
| 7 | RFC 1191, Path MTU Discovery | ICMP tipe 3 kode 4 | Baku |
| 8 | RFC 9293, TCP | Handshake dan penanganan ACK tak dapat diterima di SYN-SENT | Baku |
| 9 | RFC 6298, RTO TCP | RTO awal 1 detik | Baku |
| 10 | RFC 4987, TCP SYN Flooding Attacks and Common Mitigations | SYN cookie, proxy, batas state | Baku |
| 11 | RFC 4732, Internet DoS Considerations | Taksonomi dan kontra-ukuran | Baku |
| 12 | RFC 2827 (BCP 38) | Ingress filtering | Baku |
| 13 | RFC 3704 (BCP 84) | Reverse path forwarding | Baku |
| 14 | RFC 6890, Special-Purpose IP Address Registries | Bogon | Baku |
| 15 | RFC 8085 (BCP 145), UDP Usage Guidelines | Pedoman UDP | Baku |
| 16 | RFC 4787 (BCP 127), NAT Behavioral Requirements for UDP | Filtering dan timer asosiasi UDP | Baku |
| 17 | RFC 8900, IP Fragmentation Considered Fragile | Kebijakan fragmen | Baku |
| 18 | RFC 5358 (BCP 140), Preventing Use of Recursive Nameservers in Reflector Attacks | Refleksi DNS | Baku |
| 19 | RFC 5452, Measures for Making DNS More Resilient against Forged Answers | Kriteria pencocokan respons | Baku |
| 20 | RFC 8482, Minimal Responses to ANY Queries | Mitigasi amplifikasi | Baku |
| 21 | RFC 7873, DNS Cookies | Autentikasi ringan DNS | Baku |
| 22 | [DNS Flag Day 2020](https://dnsflagday.net/2020/) | Buffer EDNS 1232 byte | Baku |
| 23 | CISA, Alert TA14-017A, UDP-Based Amplification Attacks | Daftar protokol refleksi | Belum |
| 24 | C. Rossow, "Amplification Hell", NDSS 2014 | Faktor amplifikasi per protokol | Baku |
| 25 | RFC 6192, Protecting the Router Control Plane | Perlindungan control plane | Baku |
| 26 | RFC 2697 dan RFC 2698, srTCM dan trTCM | Policer berbasis bucket | Baku |
| 27 | ITU-T I.371 dan ATM Forum TM 4.1 | GCRA | Baku |
| 28 | B. Raghavan dkk., "Cloud Control with Distributed Rate Limiting", SIGCOMM 2007 | Pembagian anggaran lintas node (analog lintas CPU) | Baku |
| 29 | R. Mahajan dkk., "Controlling High Bandwidth Aggregates in the Network", CCR 2002 | Pembatasan agregat | Baku |
| 30 | G. Cormode dan S. Muthukrishnan, Count-Min Sketch, J. Algorithms 2005 | Estimasi frekuensi | Baku |
| 31 | P. Flajolet dkk., HyperLogLog, AofA 2007 | Estimasi sumber unik | Baku |
| 32 | A. Metwally dkk., Space-Saving, ICDT 2005 | Heavy hitter | Baku |
| 33 | H. Wang, D. Zhang, K. Shin, "Detecting SYN Flooding Attacks", INFOCOM 2002 | Ketidakseimbangan SYN dan penutupan koneksi | Baku |
| 34 | V. Siris dan F. Papagalou, deteksi SYN flooding dengan ambang adaptif dan CUSUM, Computer Communications 2006 | Baseline adaptif | Baku |
| 35 | J. Jung, B. Krishnamurthy, M. Rabinovich, "Flash Crowds and Denial of Service Attacks", WWW 2002 | Flash crowd vs serangan | Baku |
| 36 | T. Høiland-Jørgensen dkk., "The eXpress Data Path", CoNEXT 2018 ([PDF](https://courses.grainger.illinois.edu/ece598hpn/fa2023/papers/xdp.pdf)) | Kinerja XDP per core | Dibuka |
| 37 | J. D. Brouer dan T. Høiland-Jørgensen, "XDP: challenges and future work", LPC 2018 ([PDF](https://people.netfilter.org/hawk/presentations/LinuxPlumbers2018/lpc18-xdp-future.pdf)) | Sensitivitas terhadap overhead | Dibuka |
| 38 | M. Mikityanskiy, "bpf: Add helpers to issue and check SYN cookies in XDP", 2022 ([commit](https://android-kvm.googlesource.com/linux/+/33bf9885040c399cf6a95bd33216644126728e14)) | Helper SYN cookie tanpa socket | Dibuka |
| 39 | Dokumentasi kernel Linux dan docs.ebpf.io: BPF verifier, maps, timer, helper, XDP | Batas dan fitur eBPF | Baku |
| 40 | X. Zhuo, "virtio-net: support XDP when not more queues", 2021 ([patch](https://lore.kernel.org/lkml/20210824170106.710221-38-sashal@kernel.org/)) | XDP\_TX pada virtio dengan antrean kurang | Dibuka |
| 41 | J. Damato, "ixgbe: Enable setting RSS table to default values", commit e85d3d55875f7a1079edfbc4e4e98d6f8aea9ac7, 2023; diskusi ethtool rx-flow-hash pada milis intel-wired-lan | RSS maksimum 16 antrean pada MAC sebelum X550; hash UDP default | Dibuka |
| 42 | Cloudflare, "flowtrackd" ([blog](https://blog.cloudflare.com/announcing-flowtrackd/)), 2020 | Mitigasi stateful, ACK flood | Dibuka |
| 43 | Cloudflare, "L4Drop: XDP DDoS Mitigations" ([blog](https://blog.cloudflare.com/l4drop-xdp-ebpf-based-ddos-mitigations/)), 2018 | Penegakan XDP | Dibuka (rujukan tautan) |
| 44 | Cloudflare, "Cloudflare architecture and how BPF eats the world" ([blog](https://blog.cloudflare.com/cloudflare-architecture-and-how-bpf-eats-the-world/)), 2019 | Arsitektur eBPF produksi | Dibuka (rujukan tautan) |
| 45 | Dokumentasi kernel, ip-sysctl (tcp\_syncookies, icmp\_ratelimit) | Perilaku bawaan Linux | Baku |
| 46 | O. Yoachimik, "A deep-dive into Cloudflare's autonomous edge DDoS protection" ([blog](https://blog.cloudflare.com/deep-dive-cloudflare-autonomous-edge-ddos-protection/)), 2020 | Penegakan XDP dan deteksi out of path | Dibuka |
| 47 | Cloudflare, "How DDoS protection works" ([dokumentasi](https://developers.cloudflare.com/ddos-protection/about/)) | Aturan sementara, waktu mitigasi, sistem stateful | Dibuka |
| 48 | Dokumentasi nftables (limit, meter), iptables (hashlimit, SYNPROXY), Suricata (rate\_filter), Snort 3 (rate\_filter) | Pembanding opsional | Belum |
| 49 | Z. Liu dkk., Jaqen, USENIX Security 2021 | Sketch untuk mitigasi volumetrik | Baku |
| 50 | M. Zhang dkk., Poseidon, NDSS 2020 | Mitigasi volumetrik terprogram | Baku |
| 51 | M. Bachl, J. Fabini, T. Zseby, "A flow-based IDS using Machine Learning in eBPF", 2021 | ML di eBPF berbasis flow | Baku |
| 52 | J. Zhang dkk., NN int32 in-kernel dengan eBPF, DSN 2024 (proposal \[13\]) | Kuantisasi int32 | Baku |
| 53 | N. Anand dkk., eBPF dengan ML, 2023 (proposal \[11\]) | DT dan RF in-kernel | Baku |
| 54 | J. Gallego-Madrid dkk., MLP dengan eBPF, 2024 (proposal \[12\]) | MLP in-kernel | Baku |
| 55 | [emlearn](https://emlearn.org) | Konversi model ke C | Baku |
| 56 | I. Sharafaldin dkk., CIC-DDoS2019, IEEE ICCST 2019 | Dataset untuk sistem A dan validasi eksternal | Baku |

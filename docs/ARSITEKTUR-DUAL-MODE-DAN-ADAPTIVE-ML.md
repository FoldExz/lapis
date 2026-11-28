# Arsitektur LAPIS Dual-Topology & Tata Kelola Adaptif (ABI 10)

**Status Dokumen:** Spesifikasi Arsitektur ABI 10 (*Dual-Topology IPS*: `TOPOLOGY_INLINE` 2-NIC dan `TOPOLOGY_HOST` 1-NIC Endpoint IPS).
**Cakupan Rilis:** Bundel generasi *immutable* berbasis RCU kernel (`BPF_MAP_TYPE_ARRAY_OF_MAPS` + `BPF_MAP_FREEZE`), mesin transaksi *commit/rollback* bertitik keputusan tunggal di kernel, serta pemisahan ketat antara bukti kawat, admisi anggaran `S4`, penerimaan socket kernel, dan keberhasilan aplikasi.
**Dokumen Terkait:** [`CONTROL-PLANE.md`](CONTROL-PLANE.md) (control plane, Commit Tree & WebUI), [`DEPLOYMENT-PRODUCTION.md`](DEPLOYMENT-PRODUCTION.md), [`CRASH-RECOVERY.md`](CRASH-RECOVERY.md), dan [`README.md`](../README.md).

---

## 0. Konvensi Landasan dan Matriks Gate Rilis Per Profil

### 0.1 Klasifikasi Acuan
- **`[L n]` — Landasan Primer:** Diturunkan langsung dari IETF RFC/BCP, kode sumber / UAPI Linux Kernel `v6.8` (serta pembanding `v6.1 LTS`), literatur akademik *peer-reviewed*, atau dokumentasi arsitektur vendor bernomor `n` pada **Bagian 9**.
- **`[R]` — Keputusan Arsitektur LAPIS:** Kontrak desain yang dipilih berdasarkan analisis *trade-off* atas `[L n]`.
- **`[V n]` — Gate Verifikasi Berambang Kuantitatif:** Pengujian empiris (**Bagian 7**) dengan ambang lulus/gagal (*SLO Go/No-Go*) sebelum profil rilis diaktifkan.

### 0.2 Kebijakan Gate Rilis Per Profil (*Profile-Scoped Release Gate*) `[R]`

Tidak ada fitur atau profil yang mengklaim status siap-produksi universal lintas semua kernel/topologi tanpa melalui gate profilnya masing-masing:

| Profil / Fitur Rilis | Syarat Gate Wajib Lulus Sebelum Default `F_ENFORCE` / Aktivasi | Kontrak Jaminan yang Diberikan |
| :--- | :--- | :--- |
| **Profil A — Host Endpoint Murni (`Linux >= 6.6`, `TCX` Link, IPv4)** | `[V 1]`–`[V 8]`, `[V 12]`, `[V 13]`, dan **`[V 14]` dengan ambang SLO kapasitas terpenuhi** | Detach link otomatis oleh kernel saat proses berhenti tanpa konfirmasi perdana; *rollback* generasi atomik di kernel; SLO transaksi aplikasi terjaga pada kapasitas terukur. |
| **Profil B — Host Dual-Stack (`IPV6_GUARD_L4` / `IPV6_DROP`)** | Seluruh syarat Profil A **ditambah `[V 11]`** | Perlindungan ND/PMTUD/manajemen IPv6 dan verdict deterministik untuk rantai *extension header* & fragmen IPv6. |
| **Profil C — Kompatibilitas `Linux 6.1 LTS` (`clsact` Egress) & `Host+DNAT`** | Variasi `[V 4]`, `[V 5]`, `[V 7]`, `[V 8]`, `[V 13]`, `[V 14]` pada jalur aktual | Lifecycle filter `clsact` menggunakan *lease* eksplisit + pemulihan `ExecStopPost` (**tidak** mengklaim auto-detach tutup FD seperti `TCX`); jalur DNAT dibuktikan sampai transaksi backend tuntas. |
| **Profil D — Model Bawaan Terverifikasi & Promosi Profil/Model Lokal** | `[V 6]`, `[V 9]`, `[V 10]`, `[V 13]`, dan `[V 14]` | *Scaler* dan kalibrator berjalan *shadow-first*; promosi wajib terikat pada satu `gen_id` *immutable* dengan bukti uji independen dan *rollback* teruji. |
| **Profil E — Inline IPv4 dua NIC, native XDP** | `[V 1]`, `[V 2]`, `[V 4]` untuk jalur TCP Inline, `[V 5]` untuk lifecycle pasangan XDP, `[V 6]`, `[V 8]`, `[V 12]`, `[V 13]`, dan `[V 14]` | Uji transaksi endpoint lewat kedua NIC, pergantian kebijakan dan rollback, serta SLO terbukti pada kapasitas yang diklaim. |

---

## 1. Keputusan Arsitektur Utama (*Architectural Verdict*)

### 1.1 *Unified Core, Dual-Topology* (`TOPOLOGY_HOST` + `TOPOLOGY_INLINE`) `[R]`

LAPIS mempertahankan satu mesin inti di dalam `lapis.bpf.o` dan `lapis_run` yang mendukung dua topologi pemasangan:
1. **`TOPOLOGY_HOST` (1-NIC Endpoint IPS):** Dipasang pada antarmuka Ethernet L2 milik server aplikasi, VPS/VM, atau klien ujung (`ip_forward == 0` untuk Profil A/B, atau sub-profil eksplisit `Host+DNAT` bila mem-forward ke bridge container lokal) `[L 21, 29, 30]`.
2. **`TOPOLOGY_INLINE` (2-NIC Inline NIPS):** Dipasang sebagai jembatan/router di depan server belakang (`outside_if` ↔ `inside_if`), melindungi perangkat non-Linux/IoT dan memisahkan beban softirq dari server aplikasi `[L 21]`.

---

### 1.2 Pemisahan Tegas Lifecycle `TCX` (`Linux >= 6.6`) vs `clsact` (`Linux 6.1 LTS`) (`R2-02`) `[L 16, 35, R]`

Meskipun di mode Host tidak ada perangkat hilir, host lokal tetap memancarkan paket keluar (sebagai Server maupun Client). Karena `BPF_PROG_TYPE_XDP` hanya berjalan pada RX driver `[L 14, 19]`, pemasangan XDP sendirian tanpa pengamat TX merusak lima jalur protokol: (1) *query* keluar DNS klien tidak masuk `dns_q` (**RFC 5452 §9.1** `[L 9]`), (2) asosiasi keluar UDP klien tidak masuk `udp_assoc` (**RFC 4787 §4.3** `[L 7]`), (3) `SYN` keluar dan perpanjangan `flow_idle_s` klien TCP mati (**RFC 9293** `[L 1]`), (4) `Echo Request` keluar tidak masuk `icmp_echo` (**RFC 792** `[L 11]`), dan (5) ketiadaan `SYN-ACK` keluar di `tcp_hs` membuat `ok_[C_TCP] == 0` (`F_VS == 0‰`) yang memicu *false alarm* `M_ATTACK` pada `LAPIS-R` saat terjadi *Flash Crowd*.

Namun, **kontrak kepemilikan objek kernel antara `TCX` dan `clsact` sangat berbeda** dan tidak boleh disamakan:

| Aspek Lifecycle | Profil Utama `TCX` (`Linux >= 6.6`) | Profil Kompatibilitas `clsact` (`Linux 6.1 LTS`) |
| :--- | :--- | :--- |
| **API Pemasangan** | `bpf_program__attach_tcx()` (`BPF_TCX_EGRESS`) pada `SEC("tcx/egress") lapis_egress` `[L 16]` | `bpf_tc_attach()` (`RTM_NEWTFILTER` pada qdisc `clsact` `BPF_TC_EGRESS`, mode *direct-action*) pada `SEC("tc") lapis_egress_tc` `[L 35]` |
| **Kode Kembali Program** | `TCX_NEXT` (`-1`), melanjutkan program berikutnya pada rantai `mprog` TCX | `TC_ACT_PIPE` (`3`), melanjutkan ke classifier berikutnya pada rantai `clsact` multi-filter (karena di `cls_bpf` klasik nilai `TC_ACT_UNSPEC` (`-1`) jatuh ke *default action* filter dan `TC_ACT_OK` (`0`) menghentikan evaluasi filter berikutnya) |
| **Perilaku Saat Daemon Mati (`SIGKILL`) Sebelum Pin** | Mengembalikan FD `struct bpf_link`; penutupan FD oleh kernel **otomatis mencopot program TCX** dari antarmuka | Mengembalikan status integer; qdisc TC memegang referensi program secara langsung sehingga **menutup FD tidak menghapus filter `clsact`**! |
| **Kontrak Pembersihan & Isolasi Pihak Ketiga** | Penutupan FD link atau `unlink()` pin link milik LAPIS tanpa mengganggu link TCX lain | Wajib mencatat `(netns_ino, ifindex, handle=0x4C415053, priority, prog_id)` ke `/run/lapis/tc_lease.json` sebelum attach; `bpf_tc_detach()` memverifikasi kecocokan `prog_id` dan **dilarang keras** memanggil `bpf_tc_hook_destroy()` agar classifier/qdisc milik pihak lain tetap hidup; dipasangkan dengan unit `ExecStopPost=` & rekonsiliasi startup |
| **Penonaktifan Efek State Saat Tenggat Habis** | Ketika `tx_ctrl` masuk status `TX_EXPIRED` (§3.2), `lapis_egress` dan `lapis_egress_tc` membaca bundel `fallback_confirmed` (atau menjadi *no-op* penuh pada kegagalan *first-attach*), sehingga **berhenti memodifikasi state aktif di kernel** walau filter `clsact` fisik belum sempat dibersihkan `ExecStopPost`! | *(Sama: penonaktifan logis terjadi seketika di dalam kernel pada batas `deadline_boot_ns`, terpisah dari pembersihan objek netlink fisik)* |

**Lifecycle `bpf_timer` dan Pinning Program (`R2-02`):**
Di kode ABI 9 ([`user/netif_xdp.c:100`](../user/netif_xdp.c)), `pin_object()` mem-pin seluruh program di dalam objek termasuk `lapis_admin`, yang menahan referensi map `timer_ctl` sehingga `bpf_timer` dapat terus berdetak meski daemon mati. Di ABI 10: (a) `lapis_admin` **tidak pernah di-pin** ke `bpffs`, (b) hanya `bpf_link` aktif yang sudah terkonfirmasi yang di-pin (untuk Profil A/B), dan (c) callback `bpf_timer` memeriksa `tx_ctrl` pada setiap awal rotasi untuk menghentikan penulisan state kandidat begitu transaksi berstatus `TX_EXPIRED` pada *first-attach*.

---

### 1.3 Kontrak Terpisah: Tantangan `RST-Cookie`, Cookie Native Stack Linux, dan `F_SYNCOOKIE_XDP` (`R2-05`) `[L 1, 2, 17, 18, R]`

Spesifikasi ABI 10 memisahkan secara eksplisit **empat mekanisme penanganan SYN** beserta syarat dan batasannya:

1. **Handshake Normal Berbasis Request Socket Kernel (`M_NORMAL` / `M_SUSPECT`):**
   SYN lolos `S1–S4` $\rightarrow$ kernel mengalokasikan `request_sock` (`BPF_TCP_NEW_SYN_RECV`) dan mengirim `SYN-ACK` yang diamati di `DIR_REV` (`tcp_hs`) $\rightarrow$ ACK penutup mencocokkan `tcp_hs` (atau socket `NEW_SYN_RECV` bila mode berubah di tengah jalan).
2. **Cookie Native yang Diterbitkan Sendiri oleh Listener Linux (`net.ipv4.tcp_syncookies >= 1` saat `F_SYNCOOKIE_XDP` Mati):**
   Apabila sejumlah SYN lolos dari XDP dan memenuhi *SYN backlog* aplikasi sehingga kernel Linux sendiri menerbitkan SYN cookie dari `tcp_conn_request()` (tanpa membuat entri `NEW_SYN_RECV`):
   - Paket `SYN-ACK` ber-cookie yang dipancarkan stack lokal **tetap melewati `TCX_EGRESS` (`DIR_REV`)** dan dicatat secara normal ke dalam `tcp_hs`! Ketika klien membalas dengan ACK ketiga, paket tersebut cocok dengan `tcp_hs` dan diizinkan masuk ke kernel untuk divalidasi oleh `tcp_v4_cookie_check()` `[L 18]`.
   - Sebagai pengaman tambahan bila entri `tcp_hs` tergusur eviksi LRU saat banjir hebat: pada `TOPOLOGY_HOST`, bila paket ACK murni tiba menuju socket lokal berstatus `BPF_TCP_LISTEN` dan tidak ditemukan di `tcp_hs`, `g_tcp()` memanggil `bpf_tcp_check_syncookie(sk, iph, iph_len, th, tcp_hlen)` secara *read-only*; jika bernilai `0`, paket diberi akses **Tier 1 (`x->chal = 1`)** untuk melewati `S4` menuju validator kernel tanpa memalsukan penghitung `ok_[C_TCP]`.
3. **Tantangan Standar LAPIS `RST-Cookie` (`F_CHALLENGE`, Default Saat `C_TCP == M_ATTACK`):**
   - **Penerbitan *Stateless* Bebas Kejenuhan Slot (`CHAL-01`):** Menggantikan tabel `tcp_chal[16384]` berpengunci 5 detik di ABI 9 (yang mengalami *slot exhaustion* >45–95% pada banjir SYN *spoofed*), token dibuat secara *stateless* (`cookie = trunc32(SipHash-2-4(secret, src, dst, sport, dport, t_bucket_2s))`, valid pada ember berjalan & sebelumnya) dengan dukungan frame ber-tag 802.1Q VLAN dan dibatasi kuota keluar `LV_CHAL`.
   - **Verifikasi `RST` & Kontrak Kejujuran Opsi Klien (`R2-05`):** Saat klien membalas `RST(seq == cookie)` sesuai semantik `SYN-SENT` **RFC 9293 §3.10.7.3** `[L 1]`, XDP memverifikasi MAC SipHash di bawah kuota `LV_PROOF`, mencatat deduplikasi satu-kali di LRU `chal_consumed`, lalu memberi *grant* pendek (maks. 30 detik, terikat `(src_ip, dst_ip, dport)`) di `chal_verified` (`x->chal = 1`) tanpa menaikkan `ok_[C_TCP]`.
   - **Batas Klaim Kompatibilitas:** RFC 9293 dan **RFC 6298** mengatur penolakan segmen dan timer retransmisi SYN, namun keberhasilan koneksi akhir serta negosiasi opsi (`MSS`, `WScale`, `SACK`, `ECN`, `TFO` **RFC 7413**) pada SYN ulangan tetap bergantung pada kebijakan retry stack/aplikasi klien, konfigurasi listener, dan apakah backlog kernel sedang memakai SYN cookie sendiri. Oleh karena itu, durasi `connect()`, kegagalan aplikasi, dan opsi terpilih diukur per profil klien pada `[V 4]` — tidak diklaim secara absolut sebagai "100% opsi asli pada semua klien".
4. **Profil Eksperimental `F_SYNCOOKIE_XDP` (Non-Default, khusus non-DNAT):**
   - Di Linux `v6.8`, `bpf_tcp_gen_syncookie()` (diperkenalkan sejak **Linux `v5.3`**, commit `70d66244317e` `[L 17]`) mengembalikan `-EOPNOTSUPP` bila tanpa `CONFIG_SYN_COOKIES`, dan mengembalikan `-ENOENT` bila `tcp_syncookies == 0` **atau** bila `tcp_syncookies == 1` sementara antrean SYN kernel belum penuh (kecuali antrean tersebut memang sudah penuh sebelum XDP mencegat, atau `tcp_syncookies == 2` dan `accept_queue` belum penuh) `[L 18]`.
   - Jika diaktifkan, wajib mengkodekan opsi ke *TCP Timestamp* (`xdp_synproxy` `[L 36]` digunakan sebatas acuan format bit timestamp, karena selftest tersebut memakai helper *raw* Linux `v6.0` commit `33bf9885040c` bersama Netfilter `SYNPROXY`), melewati `S4`, dan hanya menghitung koneksi `ESTABLISHED` dari konfirmasi socket kernel (`SOCK_OPS`), bukan dari pengamatan paket balik di TCX (mengingat koneksi yang *idle* seusai 3WHS tidak wajib segera memancarkan paket data keluar!).

---

## 2. Arsitektur Publikasi Generasi Immutable & Transaksi Konfirmasi Tunggal (`R2-01`, `R2-03`)

### 2.1 Bundel Generasi Immutable via `BPF_MAP_TYPE_ARRAY_OF_MAPS` + `BPF_MAP_FREEZE` (`R2-01`)

Menggantikan cincin `BPF_MAP_TYPE_ARRAY` *in-place* dan asumsi waktu tunggu tetap (yang tidak membuktikan berakhirnya *RCU read-side critical section* bila vCPU mengalami *preemption* hypervisor):

```c
/* Satu inner map immutable memuat konfigurasi DAN model dari generasi yang sama persis */
struct lapis_gen_bundle {
    __u64 gen_id;                      /* identitas revisi monotonik tunggal            */
    __u64 schema_hash;                 /* hash layout kompilasi ABI 10                  */
    struct lapis_cfg cfg;              /* parameter S1-S4, scope, dan pengontrol mode   */
    struct lapis_ml_bank ml;           /* bobot Q14 MLP & Flat Bounded DT/RF            */
};

/* Outer map 3-entri agar staging tidak pernah menimpa slot aktif maupun fallback:
 * selalunya slot tulis = slot bebas != cur_slot && != fallback_slot! */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(max_entries, 3);
    __type(key, __u32);
    __array(values, struct bundle_inner_map);
} bundle_outer SEC(".maps");
```

**Kontrak Siklus Hidup Memori & Konsistensi Lintas-Fase `[L 14, 39, R]`:**
1. **Immutabilitas Sejati yang Dijaga Kernel:**
   Setiap kali `lapis_run` menerbitkan generasi baru `G`, daemon membuat *inner map* baru (`BPF_MAP_TYPE_ARRAY`, `max_entries = 1`, `map_flags = BPF_F_RDONLY_PROG`), mengisi `struct lapis_gen_bundle`, memvalidasi struktur DAG/Q14 secara penuh, lalu memanggil **`bpf_map_freeze(inner_fd)` (`BPF_MAP_FREEZE`)** sebelum memasangnya ke slot bebas `staging_slot` (`!= cur_slot && != fallback_slot`) pada `bundle_outer`! Setelah dibekukan, **baik program BPF maupun proses ruang pengguna mustahil memodifikasi isi bundel tersebut di tempat**. Saat generasi lama akhirnya digantikan dan FD ruang penggunanya ditutup, kernel Linux sendiri yang menunda pembebasan memorinya melalui `bpf_map_put()` setelah seluruh *RCU grace period* pembaca XDP/TCX/timer benar-benar tuntas `[L 14, 39]`!
   Pemisahan 3-slot (`cur`, `fallback`, `staging`) memastikan penulisan ke `bundle_outer[staging_slot]` **tidak pernah** mengubah bundel `TX_CONFIRMED` aktif maupun bundel *fallback*, termasuk apabila daemon mati sesaat sebelum transaksi diaktifkan.
2. **Konsistensi Satu Invokasi Paket vs Lintas-Fase `bpf_timer`:**
   - **Jalur Paket (`lapis_in` & `lapis_egress`):** Melakukan **tepat satu kali** `bundle_lookup()` di pintu masuk invokasi dan meneruskan pointer `const struct lapis_gen_bundle *b` yang sama ke seluruh tahap `S0` sampai `S5`! Mustahil satu paket membaca `cfg` dari generasi lama dan `acl`/`ml` dari generasi baru.
   - **Jalur Periodik 12-Fase (`PH_ROTATE` .. `PH_REBAL`):** Karena pointer lookup map tidak bertahan melintasi 12 pemanggilan callback `bpf_timer` yang terpisah, pada `PH_ROTATE` timer mencatat `ts->window_gen_id = b->gen_id`. Pada fase `PH_SUM` hingga `PH_BLOCK`, callback memverifikasi `b->gen_id == ts->window_gen_id`; apabila terjadi pergantian generasi di tengah jendela evaluasi, timer menandai jendela transisi tunggal tersebut `ts->valid = 0` (sehingga `mode_step()` dan `ph_block()` tidak mencampur data dan model beda generasi), sementara `PH_REBAL` langsung menyusun ulang irisan GCRA `glob_bud` memakai `b->cfg` aktif terbaru! Daemon menahan penutupan FD generasi lama sampai melihat `ts->last_rebal_gen_id >= new_gen_id`.
3. **Validasi Ketat Reuse Pinning (`abi_meta`):**
   Selain memisahkan direktori `/sys/fs/bpf/lapis/abi10/`, sebuah map metadata `abi_meta` menyimpan `(abi_version, schema_hash, map_flags_mask, instance_uuid, active_gen_id)`. Saat restart, `reuse_pinned_maps()` memeriksa `type`, `key_size`, `value_size`, `max_entries`, **`map_flags`**, serta kecocokan bit-eksak `schema_hash`; ketidakcocokan skema ukuran-sama langsung terdeteksi dan ditolak/dimigrasikan secara eksplisit.

---

### 2.2 Mesin Transaksi Tunggal untuk Commit, Confirm, Timeout, dan Crash (`R2-03`)

Untuk menjamin bahwa perlombaan antara *timeout* dan `CONFIRM` (maupun kematian mendadak daemon di titik mana pun) selalu menghasilkan **tepat satu hasil terminal yang konsisten**:

```c
enum tx_state { TX_CONFIRMED = 1, TX_PENDING = 2, TX_EXPIRED = 3 };

struct lapis_tx_ctrl {
    struct bpf_spin_lock lock;
    __u64 tx_id;                       /* ID unik transaksi ATTACH / COMMIT N           */
    __u64 active_gen_id;               /* gen_id di bundle_outer[cur_slot]              */
    __u64 fallback_gen_id;             /* gen_id sehat terakhir di bundle_outer[fb]     */
    __u64 deadline_boot_ns;            /* menggunakan bpf_ktime_get_boot_ns()!          */
    __u32 cur_slot;                    /* 0..2: indeks bundle_outer aktif/kandidat      */
    __u32 fallback_slot;               /* 0..2: indeks bundle_outer terkonfirmasi       */
    __u32 state;                       /* TX_CONFIRMED | TX_PENDING | TX_EXPIRED        */
    __u32 first_attach;                /* 1 bila sebelumnya belum ada proteksi aktif    */
};
```

**Aturan Transaksi Normatif & Verifier-Safe Lockless Fast-Path `[L 3, 14, 15, R]`:**
1. **Satu Jam Monotonik Sadar-Suspend (`CLOCK_BOOTTIME`):**
   Seluruh tenggat transaksi di kernel (`bpf_ktime_get_boot_ns()`, `/usr/include/linux/bpf.h:4340`) maupun ruang pengguna (`clock_gettime(CLOCK_BOOTTIME, ...)`) menggunakan waktu sejak boot termasuk durasi *VM suspend*, sehingga pembekuan VM tidak menghentikan arloji penyelamat akses!
2. **Satu Titik Keputusan Tanpa Lock pada Jalur Panas (`Zero Hot-Path Lock & Zero In-Lock Helper`):**
   - **Kepatuhan Verifier BPF (`R3-01`):** Verifier Linux `v6.8` melarang pemanggilan helper BPF apa pun (termasuk `bpf_ktime_get_boot_ns()` dan `bpf_map_lookup_elem()`) di antara `bpf_spin_lock()` dan `bpf_spin_unlock()`! Selain itu, mengambil spinlock global pada setiap paket saat `TX_CONFIRMED` akan melanggar prinsip bebas-lock lintas core LAPIS.
   - **Protokol Pemilihan Slot (`bundle_select(now_boot)`):**
     - Panggil `now_boot = bpf_ktime_get_boot_ns()` **sebelum** menyentuh kunci apa pun.
     - **Fast-path bebas-lock:** Baca sekuens & status (`st = L_READ_ONCE(tx->state)`). Jika `st == TX_CONFIRMED`, langsung pakai `slot = L_READ_ONCE(tx->cur_slot)` (**0 lock**). Jika `st == TX_EXPIRED`, langsung pakai `slot = L_READ_ONCE(tx->fallback_slot)` (**0 lock**).
     - Jika `st == TX_PENDING` dan `now_boot < L_READ_ONCE(tx->deadline_boot_ns)`, langsung pakai `slot = L_READ_ONCE(tx->cur_slot)` (**0 lock**). *(Penulisan `ADMIN_ARM_TX` selalu menyetel `deadline_boot_ns`, `cur_slot`, dan `fallback_slot` lebih dahulu sebelum memperbarui `state = TX_PENDING`, dengan `L_BARRIER()` antara keduanya).*
     - **Hanya pada tepi transisi kadaluarsa** (`st == TX_PENDING && now_boot >= dl`): jalankan `bpf_spin_lock(&tx->lock)`, periksa ulang `if (tx->state == TX_PENDING && now_boot >= tx->deadline_boot_ns) tx->state = TX_EXPIRED;`, baca `slot = (tx->state == TX_EXPIRED) ? tx->fallback_slot : tx->cur_slot;`, lalu `bpf_spin_unlock(&tx->lock)`. Pemanggilan `bpf_map_lookup_elem(&bundle_outer, &slot)` **wajib** dilakukan **sesudah** `bpf_spin_unlock()`.
   - Perintah `lapis_admin` (`ADMIN_ARM_TX` & `ADMIN_CONFIRM_TX` via `BPF_PROG_TEST_RUN`) mengakuisisi `tx->lock` yang sama (dengan `now_boot` diambil sebelum `bpf_spin_lock`), sehingga:
     - `ADMIN_CONFIRM_TX` yang terlambat setelah `now_boot >= deadline_boot_ns` mengubah/menemukan `TX_EXPIRED` dan **pasti ditolak (`-ESTALE`)** (*Zero Zombie-Confirm*).
     - `ADMIN_CONFIRM_TX` yang tepat waktu mengubah status menjadi `TX_CONFIRMED` dan menyetel `tx->fallback_slot = tx->cur_slot` secara atomik di bawah kunci yang sama!
3. **Cakupan Efek `TX_EXPIRED` Tanpa Celah & Pembersihan State Kandidat:**
   - Begitu `state == TX_EXPIRED`, `bundle_select()` langsung mengembalikan **`bundle_outer[fallback_slot]` (`fallback_gen_id`)** untuk **seluruh** aksi kernel: keputusan drop `S1–S4`, `tcp_challenge()`, evaluasi `bpf_timer`, pembuatan blokir `ph_block()`, dan `ph_rebal()`.
   - Pada *first-attach* (`first_attach == 1`), `bundle_outer[fallback_slot]` adalah bundel pasif (`F_ENFORCE = 0`, *observer disabled*), sehingga trafik host langsung terbuka penuh walau daemon mati! Pada `COMMIT N` perubahan kebijakan di tengah serangan aktif (`first_attach == 0`), `bundle_outer[fallback_slot]` adalah **kebijakan `Enforce` sehat terakhir**, sehingga server tetap terlindungi tanpa kehilangan pertahanan (`OPS-02`)!
   - Setiap entri yang ditulis ke map operasional `blocked` menyertakan field `__u64 created_gen_id`; entri yang dibuat oleh generasi yang berakhir `TX_EXPIRED` diabaikan pada lookup `pk_s2()` (dan dibersihkan saat pemulihan) sehingga blokir keliru selama masa kandidat tidak bertahan sesudah *rollback*!
4. **Urutan Persistensi Disk & Pinning Tahan-Crash:**
   - Sebelum menerbitkan `TX_PENDING`: tulis berkas kandidat `staging-N.{conf,ml}` + `fsync(fd)` + `fsync(dir_fd)` (seperti pada [`user/cfg_store.c:107`](../user/cfg_store.c)), pasang bundel ke `bundle_outer[staging_slot]`, lalu jalankan `ADMIN_ARM_TX`.
   - Setelah `ADMIN_CONFIRM_TX` menang (`TX_CONFIRMED`): pada *first-attach* Profil A/B lakukan `bpf_link__pin()`, lalu `rename()` atomik penunjuk revisi `running` di disk + `fsync(dir_fd)`. Jika daemon mati di sela langkah tersebut, saat startup berikutnya daemon membaca `tx_ctrl` (`state == TX_CONFIRMED`, `active_gen_id = N`, `cur_slot`) dari map kernel sebagai sumber kebenaran tunggal untuk menyelesaikan penulisan penunjuk disk!
5. **Probe Manajemen Bebas Pelanggaran HTTP/2 (`RFC 9110` / `RFC 9113` `R2-03`):**
   - Menghapus ketergantungan pada header `Connection: close` (yang dilarang pada HTTP/2 menurut **RFC 9113 §8.2.2** `[L 47]` dan tidak mencegah pemakaian ulang koneksi backend oleh *reverse proxy*).
   - `CONFIRM` jarak jauh mewajibkan bukti **koneksi transport TCP baru yang sesungguhnya terbentuk sesudah `pending_started_boot_ns`** pada antarmuka yang dilindungi: diverifikasi di sisi server melalui waktu lahir socket (`BPF_PROG_TYPE_SOCK_OPS` `PASSIVE_ESTABLISHED_CB` mencatat `sk_born_boot_ns` per 4-tupel, atau listener probe TCP khusus yang terpisah dari kolam koneksi persisten proxy) bersama token autentikasi yang mengikat `tx_id`!

---

## 3. Spesifikasi Jalur Paket `S0–S5`, Bukti Protokol, dan Scope Dinamis

### 3.1 Pipeline Enam Tahap (`S0..S5`) dan Pemisahan Empat Metrik TCP (`R2-04`, `R2-05`)

Menutup celah pada ABI 9 ([`bpf/pktpath.h:474, 937`](../bpf/pktpath.h)) di mana mutasi satu-kali (`tcp_hs`, `dns_q`, `icmp_echo`) dan kenaikan `ok_[k]` dilakukan di `S3` **sebelum** pemeriksaan anggaran `S4`:

```
S0 Parse -> Scope/Classify -> OFFERED (pre-action counters, HLL)
-> S1 Sanity Stateless -> S2 Blocklist & Lookup Bukti Tier 1 (catat off_ver[k] pra-S4!)
-> S3a Pencocokan Pasangan Tanpa Mutasi (peek tcp_hs / dns_q / icmp_echo)
-> S3b Tantangan Aktif (Stateless RST-Cookie, dibatasi LV_CHAL / LV_PROOF)
-> S4 Anggaran Hierarkis GCRA (pk_budget: L1, L2, L3, L4 — WAJIB dilewati semua kandidat PASS)
-> S5 Commit Mutasi Satu-Kali (CAS konsumsi tcp_hs/dns_q/icmp_echo, tulis verified/tcp_flow, naikkan ok_[k] & pass_ver[k])
-> return XDP_PASS
```

**Kontrak Bukti & Empat Penghitung Terpisah TCP (`R2-04`):**
1. Jika paket ditolak oleh `S4` (`W_DROP_L1` atau `W_DROP_L4`), entri `tcp_hs`/`dns_q`/`icmp_echo` **tidak terbakar** (tetap utuh untuk retransmisi berikutnya) dan `ok_[k]` **tidak bertambah**!
2. Empat peristiwa berbeda dicatat dengan nama dan makna yang tidak dicampuradukkan:
   - `hs_ack_matched` (`S3a`): paket ACK masuk yang cocok dengan entri `tcp_hs` aktif.
   - `ok_[C_TCP]` / `hs_ack_admitted` (`S5`): paket bukti handshake pasif yang **lolos seluruh tahap termasuk `S4`** dan memenangkan CAS satu-kali untuk diserahkan ke stack kernel (tetap digunakan oleh `F_VS`; lihat [Bagian 10](#10-kontrak-vektor-bukti-e13-abi-10)).
   - `sk_established_cnt` (Observer `BPF_PROG_TYPE_SOCK_OPS` pada cgroup root `TOPOLOGY_HOST`): jumlah koneksi yang **benar-benar mencapai state `TCP_ESTABLISHED` di stack Linux** (mencakup penundaan `TCP_DEFER_ACCEPT` saat ACK kosong belum membawa payload `[L 48]`, penolakan *firewall* lokal, maupun antrean *accept* penuh).
   - `app_tx_success` (Metrik benchmark `[V 3, V 4, V 13, V 14]`): transaksi tingkat aplikasi yang selesai penuh sampai respons diterima klien.
3. **Isolasi Kepercayaan Antar-Kelas & Validasi State Socket (`XCLS-01`, `SKNS-01`):**
   - Pewarisan status `Verified` maupun kekebalan blokir `C_TCP -> C_UDP / C_ICMP` berdasarkan kesamaan MAC (`gateway_mac`) **dihapus total**.
   - Lookup socket wajib memakai argumen 64-bit bertanda `(__u64)BPF_F_CURRENT_NETNS` (`-1L`), menyertakan `SYN_SENT` dan `NEW_SYN_RECV` ke akses Tier 1 (`L1v` + `L4` tanpa menaikkan `ok_` dan tanpa memperpanjang TTL di ingress), mengecualikan `TIME_WAIT` (tetap Tier 0), serta melepaskan referensi `bpf_sk_release(sk)` pada seluruh cabang.
   - Validasi `SYN-ACK` masuk pada koneksi keluar host (`Host-as-Client`) wajib mencocokkan nomor urut 32-bit `p->ack == expected_ack` (`ISN_client + 1`, dengan rentang payload bila TFO diaktifkan).

---

### 3.2 Batas Transaksi DNS, Ketidaksamaan Drop vs `TC=1`, dan Fragmen (`R2-06`, `ICMP-01`)

1. **Terminologi Presisi `transaction_match` vs DNSSEC (`R2-06`):**
   - Pencocokan di `dns_q` adalah **`transaction_match` tingkat transport** sesuai **RFC 5452 §9.1** (`cip, sip, cport, txid, canonical QNAME/QTYPE/QCLASS`) yang memperkecil peluang injeksi respons palsu *off-path*, **bukan** autentikasi kriptografis asal data (**DNSSEC, RFC 9364** `[L 49]`).
   - Pertanyaan DNS yang namanya `> 128` byte (**RFC 1035** mengizinkan hingga `255` oktet nama = `259` oktet pertanyaan `[L 40]`), memakai pointer kompresi, atau `qdcount != 1` dicatat pada penghitung observasi **`obs_dns_incomplete`**, lalu dinilai terhadap kuota `LV_DNSU`: bila lolos dicatat `W_PASS_DNS_BUDGET`, bila kuota habis dijatuhkan dengan `W_DROP_DNS_UNM`.
2. **Perbedaan Tegas `TC=1` vs Penjatuhan Fragmen di XDP (`RFC 7766`, `RFC 9210`, `RFC 9715` `R2-06`):**
   - Resolver beralih cepat ke TCP apabila menerima respons UDP utuh berbendera `TC=1` (**RFC 7766** `[L 41]`). Sebaliknya, apabila respons UDP besar terpecah menjadi fragmen IPv4 dan fragmen lanjutannya dijatuhkan oleh `W_DROP_FRAG` saat `M_ATTACK`, resolver **tidak menerima sinyal `TC=1`** melainkan mengalami *timeout* UDP (yang perilakunya bergantung pada implementasi resolver: ulang UDP, ganti server, atau gagal)!
   - Selain itu, karena fragmen IPv4 non-pertama (`frag_off > 0`) hanya memuat nomor protokol IP tanpa nomor port L4 (**RFC 8900** `[L 41]`), kebijakan `W_DROP_FRAG` saat `C_UDP`/`C_DNS` `M_ATTACK` memengaruhi **seluruh** layanan UDP yang mengirim paket terfragmentasi ke host tersebut.
   - **Mitigasi Deployment Host & Pengujian Terpisah:** Pada `TOPOLOGY_HOST`, panduan deployment menetapkan konfigurasi buffer EDNS0 resolver lokal `<= 1232` byte (**RFC 9715 R6** `[L 41]`, dengan nilai lebih kecil bila melewati antarmuka tunnel bermuatan MTU rendah) agar server otoritatif mengirim `TC=1` tak-terfragmentasi, dan Gate `[V 2]`/`[V 3]` menguji **kedua** kasus secara terpisah (respons `TC=1` utuh vs kehilangan fragmen UDP).
3. **Validasi Payload Dalam Pesan Error ICMPv4/ICMPv6 (`ICMP-01`, RFC 5927 §7 & RFC 8201 §4):**
   - Paket error ICMPv4 (`Type 3, 11, 12`, termasuk PMTUD `Type 3 Code 4`) dan ICMPv6 (`Type 2 Packet Too Big`) wajib memuat kutipan header IP dalam + minimal 8 byte header L4 dalam yang alamat sumber dalamnya milik host lokal dan cocok dengan sesi/socket aktif (`tcp_flow`, `udp_assoc`, `dns_q`, atau socket lokal), serta tetap dibatasi per-sumber `L1` sebelum kuota khusus PMTUD/`L4` `[L 44, 46]`.

---

### 3.3 Rekonsiliasi Scope Dinamis `rtnetlink` dan Kontrak Lengkap Lookup Socket / IPv6 (`R2-07`, `R2-08`)

1. **Rekonsiliasi Penuh Scope Alamat/Link & Map Prioritas Terpisah (`R2-07`):**
   - `local_scope_map` menunjuk satu snapshot hash yang dibekukan sebelum dipublikasikan. Snapshot memuat alamat IPv4 dan IPv6 serta metadata link dan gateway. Publikasi berjalan terpisah dari transaksi model `ml_bank`. Kapasitas snapshot mencakup 8.192 alamat dengan lookup hash per alamat. [Dokumentasi map-in-map Linux 6.8](https://docs.kernel.org/6.8/bpf/map_of_maps.html)
   - Mengingat socket multicast `rtnetlink` dapat kehilangan pesan saat buffer penuh (`ENOBUFS`) dan dump tabel kernel dapat terpotong (`NLM_F_DUMP_INTR`) `[L 42]`, `lapis_run` menjalankan **Mesin Rekonsiliasi Scope**:
     1. Membangun snapshot awal dari dump lengkap `RTM_GETLINK` + `RTM_GETADDR` + `RTM_GETROUTE` + `RTM_GETNEIGH` pada *network namespace* target (mengulang dump bila bit `NLM_F_DUMP_INTR` menyala).
     2. Menggabungkan (*coalesce*) delta notifikasi dan segera memicu *full re-dump* apabila `recvmsg()` mengembalikan `ENOBUFS` atau saat penyapuan konsistensi periodik.
     3. Mengikat identitas antarmuka pada `(netns_ino, ifindex, ifname, mac)`. Jika refresh gagal, daemon menandai health degraded, menahan commit baru, dan mempertahankan snapshot lengkap terakhir sampai refresh berikutnya berhasil. Bukti `strict-sockets` mempunyai tenggat sendiri. Penghapusan link membatalkan snapshot.
   - Lookup layanan di `svc_policy` (`SVC-01`) memeriksa `(p->dst, port, proto)` eksak lalu fallback ke `(0 /* INADDR_ANY */, port, proto)`.
2. **Syarat Sah `F_STRICT_SOCKETS` terhadap `BPF_PROG_TYPE_SK_LOOKUP` (`R2-08`):**
   - Pada Linux `v6.8`, pemilihan socket tujuan dapat dialihkan secara terprogram oleh hook `BPF_PROG_TYPE_SK_LOOKUP` pada level *network namespace* `[L 50]`.
   - Sebelum mengizinkan `F_STRICT_SOCKETS`, `lapis_run` memeriksa attach type `BPF_SK_LOOKUP` dengan `BPF_PROG_QUERY` pada FD namespace target. Dispatcher socket kustom dan DNAT container memerlukan pemeriksaan socket yang longgar. Evaluasi pengecualian protokol kontrol berkuota, seperti DHCPv4 `67 -> 68` sebelum host memiliki IP tetap atau multicast lokal yang diizinkan profil `campus-lan`, sebelum memeriksa `bpf_sk_lookup_udp() == NULL`.
3. **Tabel Verdict Deterministik Parser `IPV6_GUARD_L4` (`R2-08`, RFC 8200, RFC 9098, RFC 6980, RFC 4890):**
   Parser IPv6 menelusuri paling banyak `4` *extension header* standar (`Hop-by-Hop 0`, `Routing 43`, `Fragment 44`, `DestOpts 60`, `AH 51`) dengan hasil terminal yang seluruhnya terdefinisi dan teraudit:

   | Kondisi Paket IPv6 Masuk (`DIR_FWD`) | Verdict pada `IPV6_GUARD_L4` (`Enforce`) | Kode Alasan & Anggaran |
   | :--- | :--- | :--- |
   | Panjang frame `< 40B` atau panjang *payload* tidak konsisten | `XDP_DROP` | `W_DROP_MALFORMED` |
   | Rantai *extension header* melebihi batas `4` header (**RFC 9098** `[L 51]`) | `XDP_DROP` | `W_DROP_IPV6_EXT` |
   | Mengandung *Fragment Header* (`44`), fragmen pertama bertipe ICMPv6 ND/Redirect (`133–137`) *(Profil LAPIS tidak mendukung SeND RFC 3971; sesuai **RFC 6980 §5** `[L 43]`)* | `XDP_DROP` | `W_DROP_FRAG` |
   | Fragmen IPv6 pertama non-ND atau fragmen lanjutan (`frag_off > 0`, tipe L4 tak terlihat) | Dijatah sub-kuota ketat `LV_IPV6_FRAG` (`XDP_DROP` saat `M_ATTACK`) | `W_DROP_FRAG` / `W_PASS_BUDGET` |
   | ICMPv6 ND (`133–136`) utuh dengan `Hop Limit != 255` (**RFC 4861 §6.1.2**), atau ICMPv6 Redirect (`137`) eksternal pada profil server (**RFC 4890 §4.3**) | `XDP_DROP` | `W_DROP_SPOOF` / `W_DROP_ICMPT` |
   | ICMPv6 ND (`133–136`) utuh dengan `Hop Limit == 255`, atau MLD (`130–132, 143`) link-local `Hop Limit == 1` bila multicast aktif | Lolos lewat kuota kontrol L2 (`L1` per-sumber + `LV_IPV6_CTRL`) | `W_PASS_BUDGET` |
   | ICMPv6 *Packet Too Big* (`Type 2`, **RFC 8201 §4** `[L 44]`) dengan kutipan header dalam cocok `local_ipv6` | Lolos lewat kuota terpisah `LV_IPV6_PTB` (`L1` per-sumber) | `W_PASS_BUDGET` |
   | Header berikutnya tak dikenal / protokol transport lain | Dibatasi plafon agregat `LV_IPV6_L4` (atau `W_DROP_PROTO` bila kebijakan protokol ketat aktif) | `W_DROP_L4` / `W_PASS_BUDGET` |

---

## 4. Perlindungan Sumber Daya Pra-Limiter, State Layanan, dan Metodologi Evaluasi (`R2-09`, `R2-10`)

### 4.1 Anggaran Multi-Dimensi di Luar PPS: Kerja Pra-S4, Sesi Simultan, dan Egress Challenge (`R2-09`)

Membatasi PPS di `S4` saja belum cukup melindungi host apabila tahap pra-`S4`, tabel state, atau satu antrean RSS jenuh lebih dulu `[L 26, 28, 52]`:

1. **Skalabilitas Core (`CPU-01`) & Pengendalian Biaya Pra-`S4` (`Early Overload Shedding`):**
   - `LAPIS_MAXCPU` dinaikkan untuk mencakup seluruh `libbpf_num_possible_cpus()` host target (menolak `ATTACH` bila melebihi batas kompilasi) dan memisahkan flag `s->unlimited` dari `s->T_ns == 0`.
   - Untuk mencegah banjir ukuran minimum pada satu antrean RX menghabiskan CPU di pembaruan sketch (`HLL` + `Space-Saving`) sebelum mencapai `S4`: pemeriksaan blokir murah (`S1` bogon/spoof + `S2` `blocked` & `ingress_blocks`) dijalankan dengan memori per-kunci minimal, dan saat laju per-CPU tunggal melampaui ambang *overload* darurat (`cpu_overload_pps`), pembaruan sketch `Space-Saving`/`HLL` beralih ke pencuplikan deterministik $1 : K$ (*power-of-two deterministic sampling* `pkt_seq & (K - 1) == 0`) dengan faktor pengali penyebut `K` dicatat eksplisit pada `EV_WINDOW` agar estimasi kardinalitas/konsentrasi tidak disalahartikan sebagai pencacahan penuh!
2. **Batas Byte, Koneksi Baru, Sesi Simultan, dan Conntrack Host:**
   - Selain PPS, setiap profil layanan mendefinisikan: (a) batas laju penerimaan koneksi baru TCP/s, (b) batas bandwidth keluar dari paket tantangan `XDP_TX` (`LV_CHAL`), dan (c) keselarasan ukuran tabel state (`tcp_flow`, `udp_assoc`) dengan `net.netfilter.nf_conntrack_max` milik host (pada host berbeban tinggi yang memuat `nf_conntrack`, panduan profil menyertakan aturan `raw NOTRACK` untuk port layanan statis atau penyesuaian `nf_conntrack_max` agar tabel conntrack kernel tidak penuh sebelum `tcp_flow`!).
   - Cadangan terpisah `LV_MGMT` disediakan untuk aliran manajemen terverifikasi agar kejenuhan pada satu kelas layanan aplikasi tidak mematikan akses kontrol operator.

---

### 4.2 Penghapusan Bias *Post-Policy* pada Baseline & Evaluasi Umpan Balik Aktif (`R2-10`)

1. **Pemisahan `off_ver[k]` (Pra-Policy) dari `pass_ver[k]` (Pasca-Policy) untuk Mencegah *Downward Spiral*:**
   - Apabila baseline dihitung dari `pass_ver[k]` (paket yang lolos `S4`), penyempitan kuota sementara atau degradasi pengamatan egress akan menurunkan `pass_ver[k]`, menyeret baseline turun, lalu membuat volume trafik sah normal terlihat melampaui `atk_ratio_pm` dan mengunci sistem di mode serangan!
   - **Perbaikan (`R2-10`):** Bank per-CPU mencatat **keduanya**:
     - `off_ver[k]`: paket masuk yang memiliki bukti `Verified`/flow pada `S2`/`S3a` **sebelum** dipangkas oleh anggaran `S4`.
     - `pass_ver[k]`: paket `Verified` yang benar-benar diizinkan lolos setelah `S4`, berdampingan dengan metrik aplikasi.
   - Selama *Shadow Scaler* berada dalam mode *shadow*, nilai `ms->baseline_pps` yang mengendalikan `LAPIS-R` di kernel tidak diubah oleh *scaler* sehingga tidak terjadi umpan balik tersembunyi. Rekomendasi *scaler* diikat di antara `[floor_min_abs, ceil_max_abs]` dan dibekukan (tanpa meluruh ke bawah) apabila kualitas observasi egress turun atau `ev_drops > 0`.
2. **Pemisahan Metodologi Uji Replay vs Uji Endpoint Aktif & Statistik Korelasi (`R2-10`):**
   - **Replay Rekaman Paket Tetap (*Trace Replay*):** Hanya diklaim dan digunakan untuk menguji **paritas deterministik ekstraksi fitur & inferensi** antara kernel dan referensi ruang pengguna (`[V 10]`), karena paket rekaman tidak mengubah jadwal retransmisi atau kongesti saat terjadi drop.
   - **Uji Klien/Server Aktif (*Closed-Loop Endpoint Test* sesuai RFC 9411 §4 & §7 `[L 11]`):** Efek nyata `Observe` vs `Enforce` terhadap distribusi fitur `E13`, waktu pemulihan, dan *collateral damage* wajib diukur menggunakan generator klien dan aplikasi server hidup yang bereaksi penuh terhadap kehilangan paket, penundaan, dan tantangan!
   - **Unit Statistik Independen untuk Estimasi FPR:** Mengingat window 1 detik yang berurutan berkorelasi kuat secara serial, batas atas interval kepercayaan satu sisi 95% **dilarang** menghitung jumlah detik mentah $N$ sebagai percobaan Bernoulli independen; perhitungan wajib menggunakan **run sesi independen terpisah** (atau *moving-block bootstrap* dengan panjang blok melampaui waktu luruh autokorelasi aliran `flow_idle_s`/sesi uji) `[L 23]`.

---

## 5. Ringkasan Kontrak Struktur ABI 10 (Revisi 3.0)

| Komponen | Desain Revisi 3.0 Normatif | Celah yang Ditutup |
| :--- | :--- | :--- |
| **Publikasi Generasi** | `bundle_outer[3]` (`ARRAY_OF_MAPS`: slot `cur`, `fallback`, `staging`) berisi inner map `lapis_gen_bundle` berbendera `BPF_F_RDONLY_PROG` + `BPF_MAP_FREEZE` | Menutup mutasi *in-place*, ketiadaan bukti *RCU grace period*, & race penimpaan sebelum `ARM_TX` (`R2-01`, `CFG-01`) |
| **Kontrol Transaksi** | Map `tx_ctrl` berpengunci `bpf_spin_lock` (*lockless fast-path* saat `TX_CONFIRMED`/`TX_EXPIRED`; 0 helper call di dalam lock) dengan `CLOCK_BOOTTIME` + tag `created_gen_id` pada `blocked` | Menutup perlombaan *timeout* vs `CONFIRM`, kontensi lock per-paket, aturan verifier BPF, & *zombie block* (`R2-03`, `OPS-01`, `OPS-02`) |
| **Hook Egress Host** | Pemisahan eksplisit profil `TCX` (`Linux >= 6.6`, auto-detach link FD) vs profil `clsact` (`Linux 6.1 LTS`, `/run/lapis/tc_lease.json` + `ExecStopPost` + `TC_ACT_PIPE`) | Menutup asumsi keliru tutup FD pada filter `clsact` & kebocoran `bpf_timer` (`R2-02`, `L2L3-01`) |
| **Urutan `S3`–`S5` & TCP** | `S3a` (baca pasangan) $\rightarrow$ `S4` (anggaran wajib) $\rightarrow$ `S5` (CAS konsumsi & `ok_++`), ditambah pemisahan `hs_ack_admitted` dari `sk_established_cnt` (`SOCK_OPS`) | Menutup hangusnya state satu-kali saat ditolak `S4` & bias `TCP_DEFER_ACCEPT` (`R2-04`, `R2-05`) |
| **Tantangan & Isolasi Kelas** | `RST-cookie` *stateless* SipHash 2s + LRU `chal_consumed`; hapus pewarisan `C_TCP -> C_UDP/C_ICMP`; validasi payload dalam ICMP error (**RFC 5927**) | Menutup kejenuhan `tcp_chal`, bypass `gateway_mac` lintas protokol, & injeksi PMTUD (`CHAL-01`, `XCLS-01`, `ICMP-01`) |
| **Scope & Protokol** | Rekonsiliasi `rtnetlink` tahan-`ENOBUFS`/`NLM_F_DUMP_INTR` pada `local_scope_map`; deteksi `SK_LOOKUP`; tabel lengkap verdict IPv6 (**RFC 8200/9098/6980**) | Menutup kehilangan event alamat dinamis, salah drop socket kustom, & celah ekstensi IPv6 (`R2-06`, `R2-07`, `R2-08`, `SVC-01`) |
| **Skala Core & Beban** | `LAPIS_MAXCPU >= 128`, penolakan `ncpu` berlebih, pencuplikan deterministik sketch saat *single-queue overload*, serta pemisahan `off_ver` vs `pass_ver` | Menutup bypass `T_ns == 0` di CPU `>= 16`, kolaps pra-`S4`, & *downward spiral* baseline (`CPU-01`, `R2-09`, `R2-10`) |

---

## 6. Batas Klaim dan Metodologi Kapasitas

1. **Saturasi Hulu ISP:** Ketika pipa masuk dari ISP sudah jenuh sebelum mencapai NIC, XDP menjaga stabilitas host lokal dalam batas kapasitas RX ring/NAPI, sementara pemulihan bandwidth masuk tetap membutuhkan **BGP FlowSpec (RFC 8955)** atau **RTBH (RFC 7999)** di sisi operator hulu `[L 33]`.
2. **Keputusan Kapasitas Berbasis Ambang Terukur (`R2-11`):** Setiap profil wajib menetapkan angka kapasitas terukur (PPS, BPS, koneksi baru/s, sesi aktif simultan) tempat seluruh SLO layanan masih terpenuhi sesuai **RFC 9411** `[L 11]`, bukan sekadar melaporkan log metrik mentah.

---

## 7. Matriks Gate Verifikasi Wajib dengan Ambang Kelulusan (`[V 1]` – `[V 14]`)

| Gate | Skenario Pengujian | Kriteria Kuantitatif Lulus (Go/No-Go) |
| :--- | :--- | :--- |
| **`[V 1]` Isolasi State & Multi-CPU (`>16` Core)** | XDP, egress (`TCX`/`clsact`), dan `bpf_timer` aktif lintas seluruh CPU/antrean (uji termasuk topologi `>16` vCPU dan penolakan `ncpu > LAPIS_MAXCPU`). | `0` kebocoran `T_ns == 0` tak terbatas pada CPU tinggi; total penghitung konsisten dengan snapshot; antarmuka `ARPHRD_NONE` ditolak bersih. |
| **`[V 2]` Parser Egress, DNS & Fragmen** | `TSO/GSO/SG` & `skb->vlan_present` on/off, `QNAME > 128B`, uji terpisah **(a) respons UDP `TC=1` utuh** vs **(b) fragmen respons UDP terbuang** saat `M_ATTACK`, serta validasi payload dalam ICMP PMTUD (**RFC 5927**). | `obs_dns_incomplete`, `W_PASS_DNS_BUDGET`, dan `W_DROP_DNS_UNM` tercatat akurat; perilaku waktu pulih resolver pada kasus (a) dan (b) terukur; ICMP PMTUD palsu tanpa sesi lokal ditolak 100%. |
| **`[V 3]` SLO Ketersediaan Klien Host** | Transaksi keluar aktif (`HTTP/TLS`, `DNS`, `NTP`, `ICMP`) di bawah beban campuran terkontrol; uji tumpang tindih aturan kontrol lokal, `svc_policy` wildcard `0.0.0.0`, dan socket UDP *unconnected*. | Keberhasilan transaksi aplikasi $\ge 99,5\%$ dan latensi `P99` dalam batas SLO profil; `0` kebocoran lintas-protokol `C_TCP -> C_UDP` (`XCLS-01`). |
| **`[V 4]` Kontrak Empat Metrik & Jalur TCP** | Listener standar vs **`TCP_DEFER_ACCEPT`**, koneksi *idle* pasca-3WHS, **cookie dari stack Linux (`sysctl=1` backlog penuh)**, `RST-cookie` *stateless* di bawah banjir SYN `>10 kpps` (+ VLAN), `S4` menolak ACK bukti, dan `Host+DNAT`. | Entri `tcp_hs` tidak hangus bila paket ditolak `S4`; `ok_[C_TCP]` tidak diklaim sebagai `sk_established_cnt` saat `TCP_DEFER_ACCEPT`/backlog menolak; `0` kejenuhan slot tantangan; transaksi backend DNAT selesai penuh. |
| **`[V 5]` Lifecycle `TCX` vs `clsact` & Driver** | Profil A (`TCX` `>= 6.6`) vs Profil C (`clsact` `6.1` dengan classifier pihak ketiga terpasang), deteksi `virtio_net` *locked TX mode*, deteksi XDP pihak ketiga & `SK_LOOKUP`. | Pada `TCX`, `SIGKILL` sebelum konfirmasi melepas link 100%; pada `clsact`, kandidat berhenti mengubah state saat tenggat habis dan `ExecStopPost` hanya melepas filter milik LAPIS tanpa merusak filter pihak ketiga. |
| **`[V 6]` Immutabilitas Bundel & Skema Pin** | Pergantian `bundle_outer` tepat di tengah fase `PH_SUM..PH_DECIDE`, *restart* saat generasi direferensikan, uji map pin berukuran sama namun beda `schema_hash`/`map_flags`, fuzzing model invalid. | `100%` invokasi paket memakai satu `gen_id` utuh; bundel terbeku menolak tulis ulang; mismatch `schema_hash` terdeteksi 100%; `EBUSY` tidak pernah merusak bundel aktif. |
| **`[V 7]` Rekonsiliasi `rtnetlink` Scope** | Injeksi kehilangan pesan `ENOBUFS` dan `NLM_F_DUMP_INTR`, tambah/hapus IP DHCP & *floating IP* saat komit model tertunda, hapus-buat-ulang antarmuka bernama sama. | `local_scope_map` konvergen kembali ke tabel alamat kernel tanpa terblokir komit model; identitas antarmuka baru tidak mewarisi state usang. |
| **`[V 8]` Mesin Transaksi Tunggal & Probe** | Injeksi `SIGKILL` di setiap batas negara (`CANDIDATE`, `PENDING`, sesaat sebelum/sesudah `deadline_boot_ns`), pengiriman `CONFIRM` 1 ms sebelum vs 1 ms sesudah *expiry*, uji melalui proxy HTTP/2, dan *VM suspend*. | Selalu menghasilkan **1 status terminal tunggal** (tidak ada *zombie confirm*); `COMMIT N` yang gagal kembali ke `Enforce` sehat sebelumnya (`bundle_outer[fallback_slot]`) dan mengabaikan blokir kandidat; koneksi HTTP/2 lama ditolak sebagai bukti konfirmasi. |
| **`[V 9]` Baseline Pra-Policy & Umpan Balik** | Uji berpasangan pada **endpoint hidup** (bukan hanya *replay*) saat kuota `S4` menyempit, observasi egress parsial, pemindai latar tinggi, dan `ev_drops > 0`. | `off_ver` mencegah *downward spiral* baseline; *shadow scaler* tidak mengubah `LAPIS-R` aktif secara diam-diam dan menolak promosi saat kualitas observasi tidak memadai. |
| **`[V 10]` Paritas Bit-Eksak Inferensi** | *Trace replay* deterministik ribuan vektor batas Q14 dan transisi generasi. | `100%` kesamaan keputusan antara kernel dan referensi Python pada versi skema fitur yang tercatat. |
| **`[V 11]` Tabel Verdict Lengkap IPv6** | Rantai `>4` *extension header*, fragmen pertama ND (**RFC 6980**) vs fragmen lanjutan non-ND, Redirect `137`, MLD, ICMPv6 *Packet Too Big* ber-tupel sah vs palsu, manajemen SSH IPv6. | Setiap kasus menghasilkan verdict dan kode alasan persis sesuai tabel §3.3.3; PMTUD dan ND sah tetap berfungsi sampai transaksi aplikasi IPv6 selesai. |
| **`[V 12]` Regresi Penuh `TOPOLOGY_INLINE`** | Seluruh suite regresi (`control_plane_host`, `protocol_state_host`, `prim_test`, `security_host`, `webui-check`). | `100%` lulus tanpa regresi pada topologi Inline 2-NIC. |
| **`[V 13]` Gate Flash Crowd Ber-CI Valid** | Puluhan run sesi independen lonjakan pengguna sah (termasuk CGNAT/LB berbagi IP) yang terpisah dari data pengembangan. | Transaksi sah $\ge 99,5\%$ memenuhi SLO; matriks konfusi dan interval kepercayaan 95% berbasis **unit sesi independen / block-bootstrap** memenuhi batas profil. |
| **`[V 14]` Gate KapasitasBerambang & Soak** | Uji durasi panjang pada laju beban yang diklaim profil dengan tabel LRU penuh, ketimpangan RSS satu-antrean (menguji *deterministic sketch sampling*), conntrack aktif, dan multi-layanan. | **Lulus hanya jika pada kapasitas PPS/BPS/sesi yang diklaim:** keberhasilan layanan sehat pendamping $\ge 99,5\%$, latensi `P99` $\le 2\times$ baseline tenang, akses manajemen `100%` responsif, `0` OOM/softlockup, dan jitter `bpf_timer` dalam batas anggaran window. |

---

## 8. Urutan Implementasi Berdasarkan Ketergantungan Normatif

1. **Fase 1 — Kontrak Bundel Immutable `ARRAY_OF_MAPS` (`R2-01`) & Transaksi `tx_ctrl` (`R2-03`, `OPS-02`):**
   Bangun `lapis_gen_bundle` (`BPF_F_RDONLY_PROG` + `BPF_MAP_FREEZE`) dengan 3-slot `bundle_outer[3]`, `abi_meta` ber-`schema_hash`, mesin status `tx_ctrl` ber-`CLOCK_BOOTTIME` (*lockless fast-path* & 0 helper di dalam lock) dengan `fallback_slot`, serta pencabutan pinning `lapis_admin`.
2. **Fase 2 — Pipeline `S0–S5`, Kontrak Bukti TCP (`R2-04`, `R2-05`), & Penutupan Celah Protokol (`CPU-01`, `XCLS-01`, `CHAL-01`, `ICMP-01`):**
   Pindahkan mutasi satu-kali ke `S5` sesudah `S4`, tambahkan `off_ver` dan observer `SOCK_OPS` untuk `sk_established_cnt`, terapkan `RST-cookie` *stateless*, hapus pewarisan lintas-kelas `C_TCP -> C_UDP/C_ICMP`, validasi payload dalam ICMP PMTUD, dan perluas `LAPIS_MAXCPU`.
3. **Fase 3 — Pemisahan Lifecycle `TCX` vs `clsact` (`R2-02`), Rekonsiliasi `rtnetlink` (`R2-07`), & Kontrak DNS/UDP/IPv6 (`R2-06`, `R2-08`):**
   Implementasikan `lapis_egress` (`TCX`) dan `lapis_egress_tc` (`clsact` + `tc_lease.json` + `ExecStopPost`), rekonsiliasi `local_scope_map` tahan-`ENOBUFS`, deteksi `SK_LOOKUP`, tabel verdict lengkap `IPV6_GUARD_L4`, serta probe konfirmasi koneksi baru yang sah untuk HTTP/2.
4. **Fase 4 — Sertifikasi Kapasitas Berambang per Profil (`R2-09`, `R2-11`) & *Shadow Profiler* (`R2-10`):**
   Jalankan Gate `[V 1]`–`[V 14]` dengan endpoint hidup, terbitkan profil deterministik yang memenuhi ambang SLO `[V 14]`, lalu aktifkan *Shadow Recommendation Engine* dengan evaluasi sesi independen.

---

## 9. Daftar Acuan Standar, Kode Sumber Kernel, Riset, dan Industri

| Kode | Sumber Acuan Primer | Bagian / Perilaku yang Diverifikasi |
| :--- | :--- | :--- |
| **`[L 1]`** | **IETF RFC 9293 (STD 7)** & **RFC 6298** — *TCP* (2022) & *Computing TCP's Retransmission Timer* (2011). | §3.5 (*3WHS*), §3.10.7 (*State/Sequence Validation & SYN-SENT RST*), dan aturan RTO retransmisi SYN klien. |
| **`[L 2]`** | **IETF RFC 4987** & **RFC 7413** — *TCP SYN Flooding Attacks* (2007) & *TCP Fast Open* (2014). | Desain verifikasi SYN tanpa alokasi state per-SYN dan interaksi opsi/TFO. |
| **`[L 3]`** | **IETF RFC 6241** & **RFC 8342** — *NETCONF* (§8.3–8.4) & *NMDA Datastore Architecture*. | Transaksi *confirmed-commit* berbatas waktu dan pemisahan konfigurasi vs *operational state*. |
| **`[L 5]`** | **IETF RFC 2827 (BCP 38)** & **RFC 3704 (BCP 84)** — *Ingress Filtering* (2000, 2004). | Filter sumber pada topologi tetap vs batasan routing asimetris internet publik. |
| **`[L 7]`** | **IETF RFC 4787 (BCP 127)**, **RFC 6335**, **RFC 8085**, & **RFC 9000** — *UDP NAT/Guidelines, Ports, & QUIC*. | Asosiasi balasan UDP unicast, rentang port dinamis, dan batas anti-amplifikasi. |
| **`[L 9]`** | **IETF RFC 5452** — *Measures for Making DNS More Resilient against Forged Answers* (2009), §9.1. | Pencocokan atribut transaksi respons DNS (`transaction_match`). |
| **`[L 10]`** | **IETF RFC 6890** — *Special-Purpose IP Address Registries* (2013). | Registri blok alamat khusus IPv4/IPv6 untuk profil bogon. |
| **`[L 11]`** | **IETF RFC 792**, **RFC 1191**, & **RFC 9411** — *ICMP*, *IPv4 PMTUD*, & *NetSec Benchmarking Methodology* (2023). | Pasangan Echo, PMTUD, dan pengujian tertutup (*closed-loop*) berbasis SLO aplikasi (§4, §7, Appendix A). |
| **`[L 12]`** | **IETF RFC 2131** & **RFC 5227** — *DHCPv4* (1997) & *IPv4 Address Conflict Detection* (2008). | Transaksi DHCPv4 sebelum alamat tetap aktif dan probe/announcement ARP sah. |
| **`[L 13]`** | **IETF RFC 6192** — *Protecting the Router Control Plane* (2011). | Pemisahan cadangan kuota akses manajemen terverifikasi. |
| **`[L 14]`** | **Linux Kernel `v6.8` RCU & BPF Maps** — `Documentation/RCU/whatisRCU.rst`, `Documentation/bpf/` (`map_array.rst`, `map_of_maps.rst`, `bpf_link.rst`), `fsync(2)`. | *RCU grace period* pada penghapusan elemen `ARRAY_OF_MAPS`, pembekuan `BPF_MAP_FREEZE`, kepemilikan FD `bpf_link`, dan persistensi direktori `fsync`. |
| **`[L 15]`** | **Linux Kernel `v6.8` UAPI `/usr/include/linux/bpf.h`** | `BPF_F_RDONLY_PROG` (1332), `bpf_skc_lookup_tcp` (3826), `bpf_ktime_get_boot_ns` (4340), `BPF_F_CURRENT_NETNS` (6007), `vlan_present` (6144), dan `gso_segs` (6172). |
| **`[L 16]`** | **Linux Kernel `v6.6+` TCX** — `BPF_TCX_EGRESS`, `TCX_NEXT`, `bpf_program__attach_tcx()`. | Pengikatan egress berbasis `bpf_link` dan eksekusi berantai `mprog`. |
| **`[L 17]`** | **Linux Kernel `v5.3` Commit `70d66244317e` & `v6.0` Commit `33bf9885040c`** — `net/core/filter.c`. | Versi tepat perkenalan helper berbasis socket (`bpf_tcp_gen_syncookie` pada `v5.3`) vs helper raw (`bpf_tcp_raw_gen_syncookie_ipv4` pada `v6.0`). |
| **`[L 18]`** | **Linux Kernel `v6.8` `net/ipv4/tcp_input.c` (`tcp_get_syncookie_mss`) & `net/ipv4/tcp_ipv4.c` (`tcp_v4_cookie_check`)** | Syarat backlog penuh pada `tcp_syncookies=1`, pembaruan overflow, dan penerimaan cookie yang diterbitkan oleh listener kernel sendiri. |
| **`[L 19]`** | **Høiland-Jørgensen, T. et al. (2018)** — *"The eXpress Data Path"*, ACM CoNEXT 2018. | Arsitektur hook RX XDP sebelum alokasi `sk_buff`. |
| **`[L 20]`** | **IETF RFC 4861** — *Neighbor Discovery for IPv6* (2007), §6.1.2 & §8.1. | Validasi `Hop Limit == 255` pada pesan ND dan Redirect. |
| **`[L 21]`** | **Mirkovic, J. & Reiher, P. (2004)** — *"A Taxonomy of DDoS Attack and DDoS Defense Mechanisms"*, ACM CCR. | Pembanding arsitektur pertahanan jaringan perantara vs ujung host. |
| **`[L 22]`** | **Sommer & Paxson (2010)** & **Siris & Papagalou (2006)** | Batas generalisasi ML jaringan dan deteksi ambang adaptif. |
| **`[L 23]`** | **Arp, D. et al. (2022)** — *"Dos and Don'ts of Machine Learning in Computer Security"*, USENIX Security 2022. | Bias umpan balik kebijakan, supervisi melingkar, dan korelasi sampel waktu pada evaluasi FPR. |
| **`[L 25]`** | **Metwally et al. (2005)** & **Flajolet et al. (2007)** | Estimasi Space-Saving (`est - err`) dan kardinalitas HyperLogLog. |
| **`[L 26]`** | **Palo Alto Networks PAN-OS Documentation** *(Vendor Reference)* | Pembanding batas *Classified vs Aggregate DoS* serta batas *Maximum Concurrent Sessions*. |
| **`[L 27]`** | **Fortinet FortiOS & `[L 28]` FortiDDoS-F `7.2.4` Documentation** *(Vendor Reference)* | Pembanding perlindungan *Local-In* serta fase *Detection/Learning* dan ambang multi-dimensi. |
| **`[L 29]`** | **Cloudflare Engineering** — *L4Drop* (2018), *flowtrackd* (2020), & **`[L 30]`** *`dosd`* (2020) *(Production Reference)*. | Pembanding penempatan XDP host ujung dan pengendali lokal berbasis telemetri. |
| **`[L 31]`** | **Cilium Documentation** & **`[L 38]`** **`libxdp` Multiprog Specification** | Koeksistensi dan deteksi program XDP yang sudah terpasang pada node. |
| **`[L 32]`** | **Crosby & Wallach (2003)** — *Algorithmic Complexity Attacks*, USENIX Security. | Pengacakan kunci hash per-instansi melalui CSPRNG. |
| **`[L 33]`** | **IETF RFC 5635**, **RFC 7999**, & **RFC 8955** — *RTBH*, *BLACKHOLE Community*, & *BGP FlowSpec*. | Mitigasi di hulu ISP saat link masuk jenuh. |
| **`[L 34]`** | **Linux Kernel `v6.8` `drivers/net/virtio_net.c` (`virtnet_xdp_set`)** | Perilaku *slower locked TX mode* ketika *virtqueue* khusus XDP tidak mencukupi. |
| **`[L 35]`** | **`libbpf` `tools/lib/bpf/netlink.c` (`bpf_tc_attach` / `bpf_tc_detach`) & `bpf_timer_init`** | Perbedaan kepemilikan filter netlink `clsact` terhadap `bpf_link` serta masa hidup referensi timer. |
| **`[L 36]`** | **Linux Kernel Selftest `xdp_synproxy_kern.c`** | Referensi format bit opsi *TCP Timestamp cookie* pada susunan raw helper + Netfilter `SYNPROXY`. |
| **`[L 37]`** | **Linux Kernel `v6.8` `net/core/dev.c` (`__dev_queue_xmit` & `generic_xdp_tx`)** | Konteks `rcu_read_lock_bh()` di TCX dan pemotongan `sch_handle_egress()` oleh `generic_xdp_tx()`. |
| **`[L 40]`** | **IETF RFC 1035** — *Domain Names Specification* (1987), §2.3.4 & §4.1.2. | Panjang maksimum `QNAME` 255 oktet (+ 4 oktet `QTYPE`/`QCLASS`). |
| **`[L 41]`** | **IETF RFC 7766**, **RFC 8900**, **RFC 9210**, & **RFC 9715** — *DNS over TCP, IP Fragmentation, & DNS Fragmentation Avoidance*. | Perbedaan perilaku resolver pada `TC=1` vs drop fragmen serta rekomendasi ukuran EDNS0 (R6). |
| **`[L 42]`** | **`netlink(7)` & Linux `v6.8` `Documentation/userspace-api/netlink/intro.rst`** | Kehilangan pesan multicast `ENOBUFS` dan interupsi dump `NLM_F_DUMP_INTR` yang mewajibkan rekonsiliasi penuh. |
| **`[L 43]`** | **IETF RFC 6980** — *IPv6 Fragmentation with Neighbor Discovery* (2013), §5. | Larangan *Fragment Header* pada pesan ND standar (dengan catatan pengecualian SeND CPA yang tidak didukung profil LAPIS). |
| **`[L 44]`** | **IETF RFC 8200** (§4) & **RFC 8201** (§4) — *IPv6 Specification & IPv6 PMTUD*. | Urutan *extension header* dan validasi kutipan paket dalam pada ICMPv6 *Packet Too Big*. |
| **`[L 45]`** | **IETF RFC 4890** — *Filtering ICMPv6 Messages in Firewalls* (2007), §4.3–4.4. | Kebijakan pemfilteran ND, Redirect, dan MLD link-local. |
| **`[L 46]`** | **IETF RFC 5927** — *ICMP Attacks against TCP* (2010), §7. | Validasi tupel sesi aktif pada payload dalam pesan error ICMP. |
| **`[L 47]`** | **IETF RFC 9110** (§7.6.1) & **RFC 9113** (§8.2.2) — *HTTP Semantics & HTTP/2*. | Sifat *hop-by-hop* header `Connection` dan ketidaksahannya pada HTTP/2. |
| **`[L 48]`** | **Linux Kernel `v6.8` `net/ipv4/tcp_minisocks.c` (`tcp_check_req`) & `BPF_PROG_TYPE_SOCK_OPS`** | Penundaan penerimaan koneksi kosong pada `TCP_DEFER_ACCEPT` dan observasi langsung transisi `TCP_ESTABLISHED`. |
| **`[L 49]`** | **IETF RFC 9364** & **RFC 9267** — *DNSSEC Operational/Protocol Definitions*. | Pemisahan autentikasi kriptografis DNSSEC dari pencocokan atribut transaksi transport. |
| **`[L 50]`** | **Linux Kernel `v6.8` `Documentation/bpf/prog_sk_lookup.rst` (`BPF_PROG_TYPE_SK_LOOKUP`)** | Pengalihan pemilihan socket terprogram pada level *network namespace*. |
| **`[L 51]`** | **IETF RFC 9098** — *Operational Implications of IPv6 Packets with Extension Headers* (2021). | Dasar operasional pembatasan panjang rantai *extension header* IPv6 di perangkat keamanan. |
| **`[L 52]`** | **Linux Kernel `Documentation/networking/scaling.rst` (RSS/RPS), `nf_conntrack-sysctl.rst`, & Xu et al. (USENIX NSDI 2025)** | Ketimpangan beban per antrean multicore dan batas kapasitas tabel state sesi. |

---

## 10. Kontrak Vektor Bukti E13 (ABI 10)

Sumber definisi aktual pada kode: [`include/lapis.h`](../include/lapis.h), [`bpf/timer.h`](../bpf/timer.h) (`feat_calc`), [`bpf/pktpath.h`](../bpf/pktpath.h), [`include/lapis_prim.h`](../include/lapis_prim.h) (`q_log2`), dan uji paritas [`tests/kern_test.c`](../tests/kern_test.c) (`t_contract`).

- **`raw`** (`ev->raw[14]`, `u64`): 13 fitur pra-aksi ditambah `drop_ratio_pm` (`F_DROP`) untuk telemetri dan kalibrasi.
- **`enc`** (`ev->enc[16]`, `u16`): vektor masukan model `LAPIS-M`. `enc[0..12]` aktif ($\le 32767$ untuk komparasi `int16_t` di kernel); `enc[13]` (`F_DROP`), `enc[14]`, dan `enc[15]` selalu `0`.
- **Invariansi Pra-Aksi:** `enc[F_DROP]` selalu `0`, dan `enc[F_VS]` pada `C_TCP` selalu `0` karena rasio keberhasilan SYN di mode `enforce` bergantung pada tantangan `RST-cookie` dan anggaran `S4`. Window sepi (`try_ < 8`) menghasilkan `verif_success_pm = 1000`.

| # | Indeks | Konstanta | Nama Fitur | Rumus Integer `raw[i]` | Encoding `enc[i]` (`u16`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | 0 | `F_PPS` | `pps_total` | `off_pkts * 1e9 / dt_ns` | `q_log2(clamp32(pps))` |
| 2 | 1 | `F_PPSU` | `pps_unverified` | `off_unver * 1e9 / dt_ns` | `q_log2(clamp32(ppsu))` |
| 3 | 2 | `F_UNVR` | `unver_ratio_pm` | `off_unver * 1000 / off_pkts` (maks `1000`) | langsung (`0..1000`) |
| 4 | 3 | `F_VS` | `verif_success_pm` | `try_ >= 8 ? (ok_ * 1000 / try_) : 1000` (maks `1000`) | langsung (`0..1000`); **`C_TCP = 0`** |
| 5 | 4 | `F_NEWSRC` | `new_src_rate` | `new_src * 1e9 / dt_ns` (`\|HLL(prev U cur)\| - \|HLL(prev)\|`) | `q_log2(clamp32(newsrc))` |
| 6 | 5 | `F_UNIQ` | `uniq_src` | Estimasi HyperLogLog ($p=10$, $m=1024$ register) | `q_log2(uniq)` |
| 7 | 6 | `F_TOP1` | `top1_share_pm` | `top1 * 1000 / off_pkts` (maks `1000`) | langsung (`0..1000`) |
| 8 | 7 | `F_TOP8` | `top8_share_pm` | `top8 * 1000 / off_pkts` (maks `1000`) | langsung (`0..1000`) |
| 9 | 8 | `F_AVG` | `avg_size` | `off_bytes / off_pkts` (maks `32767`) | langsung (`0..32767`) |
| 10 | 9 | `F_SZMODE` | `size_mode_share_pm` | `max(szh[0..7]) * 1000 / off_pkts` (maks `1000`) | langsung (`0..1000`, `0` saat ablasi) |
| 11 | 10 | `F_BURST` | `burst_cov_pm` | `1000 * isqrt64(sum((sub[i]*16 - off)^2)) / (4 * off)` (maks `32767`) | langsung (`0..32767`, `0` saat ablasi) |
| 12 | 11 | `F_BASE` | `baseline_ratio_pm` | `pps * 1000 / base` (maks `32767`, `base = max(floor_pps, baseline_pps)` bila `ncold >= 10`) | langsung (`0..32767`) |
| 13 | 12 | `F_POOL` | `pool_util_pm` | `ppsu * 1000 / l3_rate` (nominal, maks `32767`) | langsung (`0..32767`) |
| 14 | 13 | `F_DROP` | `drop_ratio_pm` | `drops * 1000 / off_pkts` (maks `32767`) | **`0` (bukan masukan model)** |

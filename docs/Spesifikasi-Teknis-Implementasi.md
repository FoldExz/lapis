> Catatan ABI 8 (12 November 2026): dokumen ini menyimpan baseline rancangan/status terdahulu. Perubahan yang mengunggulinya tercatat dalam [audit enam risiko](AUDIT-ENAM-RISIKO-20261112.md).

> Catatan implementasi ABI 6 (11 November 2026): dokumen rancangan ini dipertahankan sebagai histori desain. Untuk perilaku kode saat ini, gunakan AUDIT-FIXES.md, E-KONTRAK.md dan STATUS.md; terutama sinkronisasi window, grant TCP, E13 dan metrik drop.

> Catatan revisi 2026-11-11: dokumen ini adalah rancangan dasar. `AUDIT-FIXES.md`, `STATUS.md`, dan `E-KONTRAK.md` memuat perubahan normatif ABI 5 (pending challenge stateful, SipHash/getrandom, service scope, TTL, fragmen, evidence dan budget). Angka validasi/benchmark di rancangan bukan hasil uji revisi ini.

# LAPIS: Spesifikasi Teknis Implementasi

Turunan Rancangan LAPIS v2.0 · 9 November 2026 · dokumen kerja untuk implementasi, bukan bukti bahwa sistem sudah berjalan.

**Penanda.** **\[v1\]** sudah ada di ddos-system-v1. **\[Δ\]** berbeda dari Rancangan v2.0; alasannya di Bagian 13 (kode G1 s.d. G10). **\[V\]** harus diverifikasi di kernel/NIC target. **\[T\]** saya coba langsung di sandbox saat menulis ini.

## 1. Ruang lingkup dan pemakaian ulang dari v1

| Komponen | Status | Catatan |
| --- | --- | --- |
| parser.h dan packet.h | Pakai ulang | Sudah lulus 28 fixture parser di kernel 6.8.0-138 (VALIDATION.md). Tambah bidang di 3.2. |
| loader.c | Pakai ulang | Native XDP tanpa fallback, detach dengan expected FD, cleanup sinyal, JSONL. Tambah: tulis cfg ke slot tidak aktif lalu tukar indeks; attach program yang sama di ens18 dan ens20. |
| Pola timer (dd\_admin + clock\_map) | Pakai pola | Callback diganti dua tahap (Bagian 8). |
| Qualification O2/O3, fixture state/model | Pakai ulang | Fixture baru per guard (Bagian 12). |
| Lab: benign client, TRex, reflektor, manifest, scorer, verify\_arrivals | Pakai ulang | Tambah skenario keluarga R dan H. |
| training.py | Ubah | Dimensi 13 (lihat Bagian 9), label biner per kelas, group = kampanye (Bagian 10). |
| Engine A/B/C/C0, control.lock global, sources ARRAY 128x4 | **Tidak dipakai** | A tetap hidup di v1 sebagai pembanding terpisah. Dua garis kode tidak boleh dicampur hasilnya. |

Direktori baru `ddos-lapis/` dengan `LAPIS_ABI=1`. Header model v1 (ABI 4) ditolak oleh loader LAPIS, seperti v1 menolak header lama.

## 2. Toolchain dan aturan menulis kode yang diterima verifier

- Clang 18, `-O2 -g -target bpf -mcpu=v3` (v3 dibutuhkan untuk atomik `BPF_CMPXCHG` dan jump 32-bit). libbpf 1.3. Cukup header uapi, tidak perlu CO-RE. **\[V\]** flag persis pada build v1.
- Semua fungsi jalur panas `static __always_inline`. Tidak ada `bpf_loop` di jalur paket. Loop di jalur paket berbatas konstan dan di-unroll.
- Tidak ada float. Tidak ada pembagian di jalur paket: pembagian diganti perkalian dengan kebalikan yang dihitung timer dan disimpan di cfg.
- Satu `bpf_ktime_get_ns()` per paket, hasilnya (`now`) dioper ke semua stage.
- Setelah tiap langkah parse, pointer dicek ulang terhadap `data_end`. Parser v1 sudah begitu; guard baru wajib mengikuti pola yang sama.
- Penulisan ulang paket (tantangan SYN) memakai `bpf_xdp_adjust_tail` hanya bila ukuran harus berubah. Checksum IP dan TCP dihitung ulang manual (tanpa offload di XDP).
- **Modul guard di-inline dulu, bukan tail call \[Δ G10\].** Rancangan v2.0 menyebut tail call (6.6) sekaligus meng-inline fungsi jalur panas (10.2). Keduanya bertentangan. Mulai dari satu program dengan guard inline; pecah ke tail call hanya bila batas kompleksitas verifier tercapai. **\[V\]** jumlah instruksi gabungan dengan `bpftool prog show`.

## 3. ABI

### 3.1 Konstanta dan konfigurasi

```c
#define LAPIS_ABI   1
#define LAPIS_MAXCPU 16

enum cls  { C_ARP, C_ICMP, C_TCP, C_UDP, C_DNS, C_N };
enum mode { M_NORMAL, M_SUSPECT, M_ATTACK };
enum why  {                       /* alasan verdict, satu counter per (kelas, alasan) */
  W_PASS_VERIFIED, W_PASS_BUDGET, W_PASS_DNS_MATCH,
  W_DROP_MALFORMED, W_DROP_SPOOF, W_DROP_BOGON, W_DROP_FRAG,
  W_DROP_BLOCKED, W_DROP_GUARD, W_DROP_L1, W_DROP_L2, W_DROP_L3, W_DROP_L4,
  W_TX_CHALLENGE, W_FAILOPEN_CAS, W_FAILOPEN_FULL, W_N
};

struct gcra_p { __u32 T_ns; __u32 pad; __u64 tau_ns; };   /* T = 1e9/laju, tau = (burst-1)*T */

struct lapis_cfg {
  __u32 abi, flags;               /* F_ENFORCE, F_OBSERVE, F_A_MODULE, F_CHALLENGE */
  __u64 window_ns, settle_ns;     /* 1e9 dan 2e6 */
  __u64 recip_sub;                /* (16<<32)/window_ns, untuk indeks sub-interval */
  __u32 ncpu;                     /* CPU yang dihitung timer, <= LAPIS_MAXCPU */
  __u32 floor_pps[C_N];           /* lantai G2 dan aturan R */
  struct gcra_p l1v[C_N], l1u[C_N], l2[C_N];     /* per-sumber verified, unverified, per-/24 */
  struct gcra_p l3[C_N], l4[C_N]; /* nilai global; irisan per-CPU dihitung timer */
  __u16 l3_scale_pm[3];           /* skala L3 per mode: 1000, 500, 250 */
  __u32 ttl_ver_s, block0_s, blockmax_s, probation_s;
  __u8  model_sel[C_N];           /* 0=R, 1=DT, 2=RF, 3=MLP */
  __u32 seed;                     /* hash sketch */
  __u64 secret[2][2];             /* kunci cookie, dua epoch */
  __u32 ifidx_out, ifidx_in;      /* ens18, ens20 */
  __u32 protected_ip, gateway_ip;
  /* + tabel prefix sah, daftar port refleksi, rentang lab yang diizinkan (3.3, G1) */
};
```

### 3.2 Paket terparse

Pakai `struct dd_packet` dari v1 (src, dst, length, flags, seq, ack, qhash, sport, dport, dnsid, icmpid, icmpseq, proto, tcpflags, icmptype, qr, qcomplete, arpop, toward, scope). Tambahkan: `smac[6]` (MAC sumber frame), `sha[6]`, `spa`, `tpa` (ARP), `ifidx`, `is_frag`, `first_frag`. Bidang tambahan ini yang dibutuhkan pemeriksaan DAI-style (MAC frame sama dengan SHA) dan kebijakan fragmen.

### 3.3 Klasifikasi paket ke kelas

| Paket | Kelas | Catatan |
| --- | --- | --- |
| ARP (ens18) | C\_ARP | Scope: target gateway |
| ICMP | C\_ICMP | Tipe diizinkan: 0, 3, 8, 11, 12 |
| TCP ke host terlindungi, atau balasan dari host | C\_TCP |  |
| UDP, bukan port 53 | C\_UDP |  |
| UDP **sport 53** menuju host terlindungi | C\_DNS | Respons; kunci pencocokan ke query keluar |
| UDP **dport 53** menuju host terlindungi | C\_UDP | Mode server DNS (E2), kebijakan svc\_policy |
| UDP dport 53 keluar dari host terlindungi (ens20) | tidak dihitung sebagai ancaman | Hanya mengisi `dns_q` |

Catatan v1: `dd_add` menghitung paket DNS sebagai udp **dan** dns sekaligus. LAPIS memakai kelas yang saling lepas; sistem A di v1 tetap memakai definisinya sendiri.

## 4. Peta (map)

| Map | Tipe | Kunci → nilai | Kapasitas | Catatan |
| --- | --- | --- | --- | --- |
| cfg, cfg\_idx | ARRAY | idx → lapis\_cfg; 0 → u32 aktif | 2; 1 | Tukar indeks dengan satu tulis u32 |
| epoch | ARRAY | 0 → {epoch u32, ws\_ns u64} | 1 | Ditulis timer, dibaca paket |
| cpu\_ep | PERCPU\_ARRAY | 0 → epoch terakhir CPU ini | 1 | Untuk reset malas dan validasi timer (6.5) |
| verified | LRU\_HASH | {ip, cls} → {exp\_ns, tat} | 32.768 | **\[Δ G5\]** hanya diisi oleh bukti (handshake, cookie valid, pasangan) |
| blocked | LRU\_HASH | {ip, cls} → {exp\_ns, strikes, ttl\_s} | 65.536 | **\[Δ G5\]** terpisah dari verified |
| unv\_bud | ARRAY | hash(ip,cls) mod 65536 → u64 TAT | 65.536 (512 KB) | **\[Δ G5\]** L1 unverified, tanpa eviction; tabrakan berbagi anggaran |
| pfx\_bud | ARRAY | hash(/24,cls) mod 16384 → u64 TAT | 16.384 | L2 |
| glob\_bud | PERCPU\_ARRAY | (cls, L3/L4) → {tat, T, tau} | 2·C\_N | Irisan per-CPU, diatur timer |
| svc\_policy | HASH | {ip, port, proto} → {peran, flags, gcra\_p} | 256 | Allow-list layanan; peran server/klien/keduanya |
| tcp\_hs | LRU\_HASH | tuple-4 → {seq\_synack, exp} | 65.536 | Diisi saat SYN-ACK server terlihat |
| dns\_q | LRU\_HASH | {cip, cport, sip, txid} → {qfp u32, exp} | 65.536 | Diisi query keluar (ens20) |
| icmp\_echo | LRU\_HASH | {remote, local, id} → exp | 16.384 | Reply wajib berpasangan |
| udp\_assoc | LRU\_HASH | tuple-5 → exp | 65.536 | Mode klien |
| arp\_mac | LRU\_HASH | mac → {tat, last\_ip\_ns, flags} | 16.384 | MAC dikenal = pernah kirim IPv4 yang lolos |
| cnt | PERCPU\_ARRAY | \[bank\]\[cls\]\[field\] → u64 | 2·C\_N·F | Offered (pra-aksi) dan per alasan |
| cms | PERCPU\_ARRAY | \[bank\]\[row 4\]\[col 4096\] → u32 | 2·4·4096 | Kunci hash memuat kelas |
| hll | PERCPU\_ARRAY | \[bank\]\[cls\]\[reg 1024\] → u8 | 2·C\_N·1024 | **\[Δ G10\]** per kelas; v2.0 hanya satu set padahal fitur 5 dan 6 per kelas |
| szh, sub | PERCPU\_ARRAY | \[bank\]\[cls\]\[8\]; \[bank\]\[cls\]\[16\] → u32 | kecil | Histogram ukuran dan burst |
| cand | LRU\_HASH | src → est u32 | 1.024 | Kandidat heavy hitter |
| evidence | ARRAY | \[cls\]\[slot 64\] → E | 5·64 | Ring evidence, penulis tunggal timer |
| mode, baseline | ARRAY | cls → {mode, since, stable}; cls → ewma | 5 | **\[Δ G3\]** baseline dibekukan saat mode bukan NORMAL |
| timer\_ctrl | ARRAY | 0 → bpf\_timer | 1 |  |
| events | RINGBUF | transisi mode, blokir, ringkasan window | 4 MiB | Tidak pernah per paket |

Total memori: ukur dengan `bpftool map show`; perkiraan v2.0 (35 MiB pada 16 CPU) harus dihitung ulang setelah pemisahan verified/blocked/unv\_bud. **\[V\]**

## 5. Jalur paket (Jalur A)

Pseudo-code dengan urutan yang mengikat. `drop_reason` menaikkan `cnt[bank][cls][alasan]` lalu mengembalikan XDP\_DROP.

```c
SEC("xdp") int lapis_in(struct xdp_md *ctx) {
  struct lapis_cfg *c = cfg_active();                  /* 2 lookup ARRAY */
  if (!c) return XDP_PASS;
  struct pkt p = {};
  int r = parse(ctx, &p);                              /* parser v1 */
  if (r < 0)  return drop_reason(C_N, W_DROP_MALFORMED);
  if (r == 0) { stat_unsupported(); return XDP_PASS; } /* IPv6 dll: dihitung, tidak dilabeli normal */
  if (!in_scope(&p, c)) return XDP_PASS;

  __u64 now = bpf_ktime_get_ns();
  __u32 ep = epoch_get(), bank = ep & 1;
  lazy_reset(bank, ep);                                /* 6.5 */
  __u32 cls = classify(&p);
  offered(bank, cls, &p);                              /* PRA-AKSI: dipakai fitur E [Δ G2] */

  /* S1 */
  int w = s1_check(&p, c);                             /* 5.1 */
  if (w) return drop_reason(cls, w);

  /* S2 */
  struct skey k = { p.src, cls };
  if (blocked_hit(&k, now)) return drop_reason(cls, W_DROP_BLOCKED);
  int ver = verified_hit(&k, now);

  /* S3: guard inline. Dapat memajukan ver, membalas (XDP_TX), atau menjatuhkan. */
  int g = guard(cls, &p, c, now, &ver, ctx);           /* Bagian 7 */
  if (g == GV_DROP) return drop_reason(cls, W_DROP_GUARD);
  if (g == GV_TX)   return XDP_TX;

  /* S4: anggaran hierarkis, 5.2 */
  int why = budget(cls, &p, c, now, ver, bank);
  if (why) return drop_reason(cls, why);

  /* S5: telemetri sketch hanya untuk paket yang lolos S1 */
  sketch_update(bank, cls, &p, c, now, ver);
  return XDP_PASS;
}
```

Catatan urutan: `offered()` ada **sebelum** S1 agar fitur E tidak bergantung pada apa yang ditegakkan. `sketch_update` ada setelah S4 sehingga CMS dan HLL hanya melihat paket yang diterima sistem; ubah bila ternyata sumber yang ditolak perlu terlihat sebagai kandidat (keputusan \[R\], dicatat sebagai parameter `sketch_pre_budget`).

### 5.1 S1: sanity dan anti-spoofing **\[Δ G1\]**

Rancangan v2.0 menulis 'ens18 hanya 192.168.10.0/24' dan membuang special-purpose dari luar. Reflektor DNS di lab memakai 198.18.0.0/24 (`reflector.py`, `README.md` v1), rentang 198.18.0.0/15 terdaftar sebagai special-purpose benchmarking di RFC 6890. Akibatnya: respons DNS reflektor dan juga respons DNS **sah** untuk probe node3 (yang menanyakan 198.18.0.2) akan dibuang S1, bukan dinilai guard DNS. Aturan yang dipakai:

| Antarmuka | Aturan sumber |
| --- | --- |
| ens18 (luar) | Jatuhkan jika sumber ada di prefix **terlindungi** (192.168.20.0/24), loopback, multicast, 0.0.0.0 (kecuali probe ARP/DHCP), atau special-purpose **di luar daftar izin lab**. Daftar izin lab: 192.168.10.0/24 dan 198.18.0.0/24. Tidak ada kewajiban sumber berada di satu prefix. |
| ens20 (dalam) | Sumber harus 192.168.20.0/24 (ingress filtering sebenarnya: ini sisi pelanggan). |

Pemeriksaan lain tetap: kombinasi flag TCP mustahil (NULL, SYN+FIN, SYN+RST), panjang UDP/IP konsisten dengan panjang frame, ICMP allow-list tipe, redirect (5) dari luar dijatuhkan. Setiap drop S1 punya alasan sendiri sehingga tidak tercampur dengan drop guard saat analisis.

### 5.2 S4: anggaran

```c
static __always_inline int budget(cls, p, c, now, ver, bank) {
  if (ver) {
    int r = gcra_v(&verified_tat, now, &c->l1v[cls]);          /* L1 verified */
    if (r == 0) return W_DROP_L1;                              /* r == -1: fail-open */
  } else {
    if (gcra_a(&unv_bud[idx(p->src,cls)], now, &c->l1u[cls]) == 0) return W_DROP_L1;
    if (gcra_a(&pfx_bud[idx24(p->src,cls)], now, &c->l2[cls]) == 0) return W_DROP_L2;
    if (gcra_slice(L3, cls, now) == 0)                         return W_DROP_L3;
  }
  if (gcra_slice(L4, cls, now) == 0) return W_DROP_L4;
  return 0;
}
```

Aturan prioritas v2.0 dipertahankan: verified melewati L2 dan L3 tetapi tunduk pada L1 dan L4. Kontensi CAS habis (r = -1): unverified diperlakukan nonconforming, verified fail-open, keduanya dihitung di `W_FAILOPEN_CAS`. Tidak ada refund token saat level atas menolak; sumber yang ditolak tidak mendapat kredit ulang.

**Invarian konfigurasi yang wajib diperiksa loader \[Δ G6\]:** `L3_nominal + cadangan_verified <= L4` untuk tiap kelas. Tanpa itu, L4 yang bersama bisa dihabiskan trafik unverified dan klaim 'kapasitas verified terlindungi' tidak berlaku. Loader menolak cfg yang melanggarnya.

### 5.2.1 Irisan per-CPU dan pembagian dinamis (amandemen 2026-11-10)

Anggaran global per kelas dan level (L3 dan L4) dibagi ke tiap CPU setiap window. Pembagian statis `1/ncpu` tidak lagi dipakai, karena limit efektifnya menjadi `1/ncpu` setiap kali trafik masuk ke satu antrean. Pada VM 2 vCPU dengan VirtIO single-queue, itu membuat burst 40 menjadi 20. Aturannya:

- Setiap CPU mendapat minimal `1/(4n)` anggaran sebagai batas bawah, supaya CPU yang sepi tidak kelaparan.
- Sisanya dibagi proporsional terhadap `cpu_pkts[i] + base`, dengan `base = off_pkts / n / 4 + 1`.
- Total irisan tepat 65536, dan tidak ada irisan yang melebihi 65536. Sisa pembulatan diberikan ke CPU 0, yang selalu aktif.
- Implementasi: `alloc_shares()` di `include/lapis_prim.h`, dipanggil dari `rebal_one()` (tahap t2d). Hasilnya disimpan di `tstate.share`, bukan di stack, karena stack BPF terbatas 512 byte.
- Jalur async (`tick_rebal`) memanggil `ph_rebal()`. Sebelumnya stub.
- Loop `alloc_shares` tidak memakai cabang per CPU (`share_mask`). Pola dengan cabang melampaui batas verifier.

Invarian yang diuji: jumlah irisan = 65536; setiap irisan minimal batas bawah; total burst irisan tidak melebihi burst global dengan toleransi pembulatan; CPU yang menerima beban mendapat `T` lebih kecil. Pengujian: `prim_test` dan `test_prim.py` untuk fungsi murninya; `kern_test` (multi-CPU) dan `e2e` (per-CPU dengan pengirim di-pin ke CPU 1) untuk jalurnya.

Batasan: window 1 s, sehingga keterlambatan rebalance paling lama satu window. Counter per window diasumsikan di bawah 2^32; `alloc_shares` menjepit nilai di atas itu.

## 6. Primitif integer

### 6.1 Hash dan GCRA

```c
static __always_inline __u64 mix64(__u64 x) {          /* finalizer splitmix64 */
  x ^= x >> 30; x *= 0xbf58476d1ce4e5b9ULL;
  x ^= x >> 27; x *= 0x94d049bb133111ebULL;
  return x ^ (x >> 31);
}

/* 1 = conforming, 0 = nonconforming, -1 = kontensi habis (4 percobaan) */
static __always_inline int gcra(__u64 *tat, __u64 now, const struct gcra_p *g) {
  #pragma unroll
  for (int i = 0; i < 4; i++) {
    __u64 old = *(volatile __u64 *)tat;
    if (now + g->tau_ns < old) return 0;               /* ta < TAT - tau, tanpa underflow */
    __u64 base = old > now ? old : now;
    if (__sync_val_compare_and_swap(tat, old, base + g->T_ns) == old) return 1;
  }
  return -1;
}
```

GCRA ekuivalen dengan token bucket tetapi hanya satu nilai 64-bit per kunci. TAT tidak diperbarui saat nonconforming. **\[V\]** CMPXCHG pada nilai map di XDP kernel 6.8; bila ditolak, cadangan: `__sync_fetch_and_add` pada hitungan bucket per jendela kecil (kurang presisi).

### 6.2 CMS dan HLL

- **CMS**: satu hash 64-bit `h = mix64(((u64)ip << 8 | cls) ^ seed)`; kolom baris r = `(h >> (12*r)) & 0xFFF`, r = 0..3. Empat penambahan per paket unverified. Penggabungan lintas CPU: **jumlahkan sel per baris lintas CPU dulu, baru ambil minimum antar baris**.
- **HLL**, p = 10 (1024 register): `h2 = mix64(ip ^ seed2)`, `idx = h2 >> 54`, `w = (h2 << 10) | (1ULL << 9)`, `rho = clz64(w) + 1`, register = max. Sentinel bit menjamin rho <= 55. **\[V\]** `__builtin_clzll` diterima backend BPF; bila tidak, hitung rho dengan loop berbatas.
- Estimasi (di timer, bukan jalur paket), semua integer:

```c
/* M[j] = max lintas CPU (dan lintas kelas untuk estimasi global) */
__u64 S = 0; __u32 zeros = 0;
for (j = 0; j < 1024; j++) { m = M[j] > 32 ? 32 : M[j]; S += 1ULL << (32 - m); zeros += (m == 0); }
__u64 E = (755542ULL << 32) / S;                       /* alpha*m^2 = 0.72054 * 1024^2 */
if (E <= 2560 && zeros) E = LN_TAB[zeros];             /* round(1024 * ln(1024/zeros)), 1025 entri const */
```

**\[T\]** Konstanta 755542 dan skema ini saya uji di Python terhadap himpunan acak: galat relatif -4,0% (n=100), -1,9% (1.000), -3,4% (5.000), +0,6% (50.000), +3,3% (500.000), sesuai galat baku HLL p=10 sekitar 3,25%. Ini hanya menguji aritmetika integer, bukan versi BPF.

### 6.3 Log terkuantisasi untuk masukan model

```c
static __always_inline __u32 q_log2(__u32 x) {          /* monoton, 8 langkah per oktaf */
  if (x < 8) return x;
  __u32 l = 31 - __builtin_clz(x);
  return (l - 2) * 8 + ((x >> (l - 3)) & 7);            /* x=8 -> 8, x=2^30 -> 224 */
}
```

**\[T\]** monoton diuji pada 0 sampai 100.000 dan di sekitar tiap pangkat dua sampai 2^31. Dipakai di timer untuk fitur berskala besar (Bagian 9).

### 6.4 Lain-lain

- EWMA baseline: `b += ((s64)(x) - (s64)b) >> 3`, hanya dipanggil saat mode NORMAL dan window VALID (G3).
- Akar bilangan bulat (untuk koefisien variasi): `isqrt` dengan loop 32 iterasi, hanya di timer.
- Indeks sub-interval burst: `idx = ((now - ws) * recip_sub) >> 32`, dijepit ke 15. Tanpa pembagian di jalur paket.

### 6.5 Reset malas per CPU **\[Δ G9\]**

Rancangan v2.0 membuat timer mengosongkan bank lama lintas semua CPU. Itu ratusan ribu penulisan di softirq dan bisa menahan CPU yang juga melayani antrean RX (G9). Ganti dengan reset malas oleh CPU pemilik:

```c
static __always_inline void lazy_reset(__u32 bank, __u32 ep) {
  __u32 *mine = bpf_map_lookup_elem(&cpu_ep, &zero);
  if (mine && *mine != ep) { zero_bank_this_cpu(bank); *mine = ep; }   /* bpf_loop 8-byte store, sekali per window per CPU */
}
```

`zero_bank_this_cpu` memakai `bpf_loop` (kernel 5.17) karena `memset` besar tidak bisa di-inline di BPF. Dengan CMS 4x4096 u32 per bank (64 KB) ini sekitar 8.192 iterasi, **\[V\]** harus terukur di bawah sekitar 100 µs. Konsekuensi untuk timer: ia hanya menjumlahkan CPU yang `cpu_ep == epoch_lama`. CPU yang tidak menerima paket pada epoch itu masih memegang data epoch lebih tua dan harus dilewati, kalau tidak data basi masuk ke E.

## 7. Guard protokol (S3)

Setiap guard memberi tiga keluaran: verdict (GV\_DROP, GV\_TX, GV\_CONT), pembaruan `ver` (bukti kepemilikan), dan counter bukti untuk evidence E. Semua dikerjakan inline.

### 7.1 DNS (reflection)

- **Isi `dns_q`** dari ens20: UDP dport 53 dari host terlindungi. Kunci `{cip, cport, sip, txid}`, nilai `{qfp, exp = now + 5 s}`. `qfp` = hash 32-bit dari (qname huruf kecil, qtype, qclass); parser v1 sudah menghasilkan `qhash` dan `qcomplete` (nama tanpa kompresi, maksimal 128 byte). Karena `txid` ada di kunci, beberapa query paralel pada satu tuple tidak saling menimpa. Ini memperbaiki keterbatasan v1 (satu transaksi terbaru per tuple).
- **Respons** dari ens18 (sport 53, menuju host terlindungi): cari `{dst, dport, src, dnsid}`.
  - MATCH: entri ada, belum kedaluwarsa, `qfp == qhash`. `ver = 1` untuk paket ini saja (melewati L2 dan L3, tetap kena L1 dan L4). Entri dipertahankan sampai kedaluwarsa supaya duplikat sah lewat.
  - PARTIAL: `qcomplete == 0` (nama terkompresi atau terlalu panjang). Diperlakukan sebagai unverified dengan anggaran biasa, bukan MATCH.
  - UNMATCHED: tidak ada entri. Masuk anggaran terpisah `dns_unmatched` (nilai awal 20 pps global **\[R\]**, dikalibrasi pada respons terlambat benign). Melebihi itu: `GV_DROP`.
- **Fragmen non-pertama** menuju host terlindungi tidak punya header L4: dihitung di kelas C\_UDP dengan `is_frag`, dijatuhkan saat mode UDP atau DNS = ATTACK.
- **Counter bukti:** `dns_match`, `dns_unmatched`, `dns_partial`. `verif_success = match / (match + unmatched)` (fitur 4).
- **Batas:** `qfp` 32-bit bukan autentikasi; penyerang yang bisa melihat query keluar bisa memalsukannya. Di lab ini bukan ancaman. DNS server mode (query flood ke node3) adalah ekstensi E2, bukan inti.

### 7.2 TCP (SYN flood)

**Mode NORMAL (tracker pasif).**

1. ens20: SYN-ACK dari host terlindungi. Simpan `tcp_hs[{cip,cport,sip,sport}] = {seq_synack, exp = now + 5 s}`. Laju penulisan dibatasi oleh laju SYN-ACK server, yang sendiri dibatasi S4.
2. ens18: ACK murni dari klien dengan `ack == seq_synack + 1`: handshake selesai. Promosikan sumber ke `verified[{ip, C_TCP}]` dengan `exp = now + ttl_ver` dan simpan **MAC sumber** di nilainya (dipakai guard ARP, 7.5). Paket ACK itu lolos (`ver = 1`).
3. SYN dari sumber unverified: anggaran L1u, L2, L3 (S4). SYN dari verified: L1v.
4. Paket TCP non-SYN dari sumber unverified masuk anggaran unverified yang sama. ACK/RST flood tanpa handshake di luar cakupan (E1).

**TTL verified bergeser \[Δ G6\].** v2.0 menetapkan TTL 300 s tanpa perpanjangan. Sesi panjang (SSH lebih dari 5 menit) tidak membuat handshake baru sehingga sumbernya kembali unverified dan, saat kolam jenuh, sesi itu ikut terjatuh. Perpanjang `exp` saat paket sumber verified lolos S4, tetapi hanya bila sisa TTL kurang dari `ttl_ver - 1 s` (satu tulis per detik per sumber, bukan per paket).

**Mode ATTACK (tantangan RST-cookie, hanya bila `F_CHALLENGE`).**

1. SYN dari sumber unverified, tidak blocked, dan anggaran tantangan (per /24 dan global) masih ada: bangun SYN-ACK di tempat. Tukar MAC, IP, port; `flags = SYN|ACK`; `ack = cookie`, dengan `cookie != syn.seq + 1`; `seq` bebas; checksum IP dan TCP dihitung ulang (segmen tanpa payload, paling banyak 60 byte); `XDP_TX`.
2. `cookie = SipHash-2-4(secret[epoch & 1], ip_klien | ip_server | port_klien | port_server | epoch)` dipotong 32 bit **\[R\]**. Alasan SipHash: kernel memakai SipHash untuk SYN cookie; hash lemah yang bisa dibalik membuat penyerang dengan IP asli (yang melihat cookie untuk tuple-nya sendiri) bisa memalsukan cookie untuk alamat lain. Biaya SipHash sekitar seratus-an instruksi, hanya di jalur tantangan. **\[V\]** harus masuk target 600 ns. **[Implementasi 2026-11-11]** Kode memakai HalfSipHash-2-4 dengan kunci 64 bit (`chal_k[2]`, rotasi tiap 60 window, kunci lama tetap berlaku) dan tanpa epoch di dalam pesan. SipHash-2-4 dengan kunci 128 bit seperti tertulis di atas belum diimplementasikan; sebelumnya kode memakai finalizer splitmix64, yang melanggar alasan di atas. Lihat STATUS.md.
3. Klien normal menjawab ACK tak dapat diterima dengan RST yang `seq`-nya sama dengan nilai ACK tersebut dan tetap di SYN-SENT. Itu perilaku yang dituliskan RFC 9293 untuk state SYN-SENT; Linux klien yang saya ingat berperilaku sama, tetapi **belum saya uji**, jadi uji dengan klien lab di fase 5.
4. ens18: RST dengan `seq == cookie(tuple)` untuk epoch sekarang atau sebelumnya: promosikan sumber ke verified, **jatuhkan** RST itu, naikkan `rst_cookie_ok`. RST tak valid: jatuhkan, hitung.
5. Klien mengirim ulang SYN setelah RTO awal sekitar 1 detik (RFC 6298) dan lolos sebagai verified.

**Batas yang harus tertulis di laporan:** penyerang dengan IP asli yang stack-nya membalas RST otomatis lolos verifikasi dan hanya terkena L1v. Penyerang yang menebak cookie 32-bit pada banyak paket RST spoofed punya peluang kecil per paket; pada puluhan Mpps peluang per detik untuk satu tuple tidak nol, tetapi akibatnya hanya satu sumber menjadi verified dan tetap terkena L1v.

**Evidence TCP \[Δ G2\]:** `syn_new` = SYN dari unverified yang ditawarkan; `hs_done` = **hanya** penyelesaian handshake pasif (langkah 2 di atas). Tantangan dan cookie tidak masuk evidence, karena bila masuk, distribusi fitur berbeda antara observe dan enforce.

### 7.3 ICMP

- **Echo request ke host terlindungi:** anggaran L1/L2/L3 kelas C\_ICMP. Nilai awal 10 pps per sumber, burst 20 **\[R\]**, dikalibrasi pada benign lab.
- **Echo reply:** ens20 type 8 dari host terlindungi mengisi `icmp_echo[{remote, local, id}] = now + 5 s`. Reply di ens18 yang cocok: `ver = 1` untuk paket itu. Tidak cocok: anggaran kecil 'tak berpasangan'.
- **Error (tipe 3, 11, 12):** anggaran sendiri, melewati kolam L3, tetap tunduk pada L4. **Tipe 3 kode 4 tidak dijatuhkan oleh anggaran apa pun selain L4** (Path MTU Discovery bergantung padanya, RFC 1191). Redirect (5) dari luar dijatuhkan di S1.
- **Echo ke node2 sendiri** tidak lewat jalur ini (bukan trafik yang diteruskan); jika dibutuhkan, anggaran control-plane terpisah.

### 7.4 UDP

- **Allow-list layanan:** `svc_policy[{dst ip, dport, 17}]`. Tidak terdaftar: `GV_DROP` (alasan `W_DROP_GUARD`) bila `udp_default_drop` aktif. **Catatan evaluasi:** UDP flood ke port tertutup hanya menguji allow-list, bukan anggaran, dan hasilnya terlihat sempurna tanpa arti. Skenario UDP harus menuju port yang terbuka (lab: 9000, 9001, 9002 di node3).
- **Mode server:** anggaran L1u, L2, L3, L4. **Tidak ada status verified untuk UDP server mode, ICMP request, dan ARP \[Δ G4\].** Tidak ada bukti protokol yang bisa menghasilkannya. 'Goodput benign' pada kelas itu diukur dari **ground truth manifest** (sumber benign yang diketahui lab), bukan dari status VERIFIED sistem. Ekstensi E3 (opsional): status ASSOC lemah dari balasan layanan yang terlihat di ens20, dengan L1 lebih besar tetapi tetap lewat L2/L3.
- **Mode klien:** `udp_assoc[tuple-5]` diisi saat host terlindungi mengirim keluar (ens20), `exp` mengikuti kebijakan layanan (nilai awal 120 detik; RFC 4787 mensyaratkan timer UDP tidak kurang dari 2 menit kecuali port terkenal). Datagram masuk wajib cocok.
- **Port refleksi dikenal** (53, 123, 161, 1900, 11211, dst.) menuju host terlindungi: perlakukan sebagai mode klien ketat. Tabelnya array kecil di cfg yang dicek dengan loop ter-unroll; menambah protokol = menambah baris.

### 7.5 ARP

- **Validasi bentuk:** htype 1, ptype 0x0800, hlen 6, plen 4, op 1 atau 2, dan `smac == sha` (jika tidak, `W_DROP_SPOOF`). Probe (spa = 0.0.0.0) dan announcement (spa == tpa) dianggarkan, tidak dilarang (RFC 5227).
- **MAC dikenal \[Δ G10\].** v2.0 mendefinisikannya dari paket IPv4 yang lolos dalam 5 menit; itu menuntut tulis ke `arp_mac` untuk setiap paket IPv4, padahal jalur panas dirancang 1 sampai 3 lookup. Ganti: MAC dikenal bila `verified[{spa, C_TCP | C_ICMP | C_DNS}]` ada **dan MAC yang tersimpan sama dengan `smac`** (MAC disimpan saat promosi, 7.2). Hanya paket ARP yang melakukan lookup tambahan.
- **Anggaran:** per MAC dikenal 15 pps burst 15 (default DAI Cisco untuk port tak tepercaya); MAC tak dikenal berbagi satu kolam kecil; plafon L4 untuk kelas ARP. Balasan ARP tak diminta ke gateway dianggarkan lebih ketat.
- **Jalur minimum:** satu hash `arp_mac` dan satu GCRA, karena banjir ARP cenderung menumpuk di satu antrean RX **\[V\]**.
- Klaim sebatas melindungi pemrosesan gateway node2; broadcast yang sudah diterima host lain tidak bisa ditarik.

## 8. Jalur periodik (Jalur B)

### 8.1 Menjalankan timer

Loader memanggil program `lapis_admin` lewat `BPF_PROG_TEST_RUN` dari proses yang di-pin ke satu CPU (`taskset`). Program itu menjalankan `bpf_timer_init`, `bpf_timer_set_callback(t1)`, `bpf_timer_start(window_ns)`. Timer hrtimer diantrekan di CPU pemanggil dan menjalankan callback di softirq CPU itu **\[V\]**. Karena itu: **pilih CPU yang bukan CPU RX** (di VM 2 vCPU dengan antrean tunggal, pakai vCPU yang tidak menerima IRQ virtio; periksa `/proc/interrupts`). Pola `dd_admin` v1 dipertahankan, termasuk `bpf_timer_cancel` saat shutdown.

### 8.2 Dua tahap dan pemecahan kerja **\[Δ G9\]**

```
t1 (akhir window):  ep = epoch + 1; ws_old = ws; ws = now; tulis epoch (satu u32); start t2 setelah settle_ns (2 ms)
t2a (per kelas, 5 panggilan, jarak 1 ms):
    jumlahkan cnt lintas CPU yang cpu_ep == ep_lama (bpf_map_lookup_percpu_elem)   [kernel 5.19]
    cek konservasi; hitung E (kecuali HLL dan kandidat); jalankan mesin keputusan; tulis mode, skala L3, flag tantangan
t2b (per kelas, 5 panggilan): gabung HLL lintas CPU (1024 x ncpu pembacaan), estimasi, new_src_rate
t2c (per 128 kandidat): estimasi CMS per kandidat, aturan heavy hitter, tulis blocked
t2d: seimbangkan irisan L3 dan L4 antar CPU dengan alloc_shares (5.2.1); update baseline bila NORMAL dan window VALID; start t1 dengan
     delay = ws + window_ns - now (dijepit 1 ms .. window_ns)
```

`bpf_map_lookup_percpu_elem` (kernel 5.19) wajib untuk menjumlahkan salinan per-CPU dari dalam BPF; `bpf_for_each_map_elem` pada map per-CPU hanya memberi salinan CPU yang sedang berjalan. Fungsi ini belum ada di tabel 9.3 v2.0 **\[Δ G10\]**; kernel 6.8 memilikinya.

**Anggaran per panggilan.** Satu panggilan timer menahan CPU-nya. Paket yang datang selama itu menumpuk di ring RX; ring penuh berarti paket hilang. Batas atas lama tahan = `ring / pps_per_antrean`. Dengan ring 512 (default ixgbe, **\[V\]** `ethtool -g`): 8 antrean pada 10G min-frame = 1,86 Mpps/antrean → 275 µs; 16 antrean → 550 µs. Aturannya: tiap callback di CPU RX ≤ setengah nilai itu, dan timer sebaiknya di CPU non-RX. Di lab VM (laju jauh lebih rendah) batasnya longgar, tetapi pemecahan ini murah sehingga tetap dipasang dari awal. Ukur waktu tiap callback dengan `bpf_stats` dan catat maksimumnya.

### 8.3 Konservasi dan window INVALID

Jumlah `off_pkts` seluruh kelas harus sama dengan `off_total` per-CPU (counter terpisah yang diincrement di `offered()`), dengan toleransi `0,1% + 16`. Selisih lebih besar: window INVALID. Mode tidak berpindah, `invalid_window` naik, E tidak ditulis ke ring evidence. Ini melanjutkan konsep window valid/invalid dari v1.

### 8.4 Mesin keputusan

- **Aturan R:** tabel ambang v2.0 (SYN, DNS, dan ICMP/ARP/UDP), masuk ATTACK setelah 2 window berturut-turut, keluar setelah 5 window di bawah 50% ambang masuk. Perbandingan memakai integer permil.
- **Model M:** `model_sel[cls] != 0` memanggil model kelas itu pada vektor masukan (Bagian 9), keluaran biner. SUSPECT diturunkan dari persistensi: satu window ATTACK dari model = SUSPECT, dua berturut-turut = ATTACK.
- **Pagar pengaman (berlaku untuk R maupun M):** G1 naik maksimum satu tingkat per window; G2 ATTACK hanya bila `pps_total >= floor_pps[cls]`; G3 turun butuh 5 window stabil; G4 mode akhir = maksimum(keluaran, R\_hard). R\_hard: `off_unver / L3_nominal >= 950 permil` atau plafon L4 tercapai pada window itu.
- **Aktuator per mode:** NORMAL: tantangan mati, L3 = 1000 permil, blocklist mati, fragmen dibiarkan. SUSPECT: L3 = 500, tantangan disiapkan. ATTACK: L3 = 250, tantangan aktif, blocklist aktif, fragmen UDP/DNS dijatuhkan. Skala dituliskan ke irisan per-CPU `glob_bud`.
- **Baseline \[Δ G3\]:** `baseline[cls]` hanya diperbarui dari window VALID dengan mode NORMAL pada awal dan akhir window. Selama SUSPECT atau ATTACK ia dibekukan, kalau tidak serangan yang naik perlahan menaikkan baseline dan `baseline_ratio` turun, sehingga aturan keluar tidak bermakna. Awal dingin: `baseline` diinisialisasi ke `floor_pps` kelas itu sampai 10 window NORMAL terkumpul.
- **Blocklist heavy hitter (aturan R):** untuk tiap kandidat `{ip, cls}` unverified dengan estimasi paket per window melebihi 4x `fair_share = pps_unverified / max(1, uniq_unverified)`: tulis `blocked` dengan `ttl = 10 s`, dua kali lipat tiap pelanggaran sampai 300 s. Setelah TTL habis dan `strikes > 0`, entri berstatus PROBATION (L1u separuh) selama `probation_s`; pelanggaran lagi menggandakan TTL. Sumber verified tidak masuk blocklist dan tetap dibatasi L1v.

## 9. Vektor evidence dan masukan model

Pembagian memakai durasi window nyata `dt = ws - ws_old`. Semua integer. Dimensi **13** (bukan 14) **\[Δ G2\]**: `drop_ratio_pm` dikeluarkan dari masukan model karena ia hasil penegakan (post-aksi); ia tetap dicatat sebagai metrik dan dipakai R\_hard.

| # | Fitur | Rumus integer | Pra-aksi? | Encoding masukan model (u16, maks 32767) |
| --- | --- | --- | --- | --- |
| 1 | pps\_total | off\_pkts · 1e9 / dt | ya | q\_log2 |
| 2 | pps\_unverified | off\_unver · 1e9 / dt | ya | q\_log2 |
| 3 | unver\_ratio\_pm | off\_unver · 1000 / off\_pkts | ya | langsung |
| 4 | verif\_success\_pm | sukses · 1000 / percobaan; bila percobaan < 8 maka 1000 | ya\* | langsung; **kelas TCP: konstan 0 pada masukan model** (nilai asli tetap di raw dan dipakai aturan R) |
| 5 | new\_src\_rate | E\_hll(union(prev,now)) − E\_hll(prev), per detik | ya | q\_log2 |
| 6 | uniq\_src | E\_hll(now) | ya | q\_log2 |
| 7 | top1\_share\_pm | est(top1) · 1000 / off\_pkts | ya | langsung (dijepit 1000) |
| 8 | top8\_share\_pm | Σ est(top8) · 1000 / off\_pkts | ya | langsung (dijepit 1000) |
| 9 | avg\_size | off\_bytes / off\_pkts | ya | langsung |
| 10 | size\_mode\_share\_pm | max(szh) · 1000 / off\_pkts | ya | langsung |
| 11 | burst\_cov\_pm | isqrt(var16) · 1000 / mean16 | ya | langsung (dijepit 32767) |
| 12 | baseline\_ratio\_pm | pps\_total · 1000 / max(baseline, floor) | ya | langsung (dijepit 32767) |
| 13 | pool\_util\_pm | off\_unver / L3\_**nominal** · 1000 | ya | langsung (dijepit 32767) |

\* Fitur 4 bergantung pada guard yang hidup. Definisi percobaan dan sukses per kelas: TCP `syn_new` dan `hs_done` pasif; DNS `match` dan `match + unmatched`; ICMP reply berpasangan per reply; ARP MAC dikenal per total ARP; UDP datagram mode klien yang cocok per total mode klien (tanpa mode klien: 1000).

**Catatan.**

- `off_unver` dicatat di S2, **sebelum** drop BLOCKED, supaya sumber yang sudah diblokir tetap terhitung. Pseudo-code Bagian 5 perlu satu panggilan `offered_unver()` di antara `verified_hit` dan `blocked_hit`.
- Fitur 13 memakai kapasitas L3 **nominal**, bukan yang sudah diskalakan mode, supaya tidak berubah sendiri ketika mode berubah (umpan balik).
- Fitur 5: selisih dua estimasi HLL bergalat sekitar 3% dari N, jadi ia bermakna bila sumber baru lebih dari sekitar 10% N. Gunakan union registri window lalu dan sekarang, bukan selisih dua estimasi terpisah.
- Fitur 7 dan 8 berbasis CMS (menaksir berlebih) dan kandidat terbatas (bisa terlewat): bias berlawanan arah, jadi jangan menyebut keduanya 'batas atas' atau 'batas bawah' di laporan.
- Semua fitur muat di int16. Ini disengaja **\[Δ G7\]**, lihat 10.4.

## 10. Pipeline ML: data, latih, ekspor, pasang

### 10.1 Pengumpulan data harus closed-loop **\[Δ G2\]**

Rancangan v2.0 membangkitkan dataset dengan mode observe (guard menghitung, tidak menegakkan). Itu menghasilkan pergeseran distribusi: di mode enforce, tantangan, blocklist, dan skala kolam mengubah apa yang teramati (misalnya `verif_success`, `uniq_src`). Model yang dilatih di observe lalu dipasang di enforce membaca distribusi yang tidak pernah dilihatnya. Cara yang benar:

1. Kumpulkan data **dengan enforce aktif dan aturan R sebagai pengendali**. Label tetap dari manifest fase kampanye (bukan dari keluaran R), jadi tidak ada kebocoran label dari pengendali.
2. R\_hard dan pagar G1 s.d. G4 membuat pengumpulan ini aman walaupun R salah.
3. Observe hanya untuk awal dingin dan debugging. Tiap baris menyimpan `enforce` dan `mode_at_window`; pelatihan hanya memakai baris `enforce = 1`.
4. Setelah M terpasang, kumpulkan satu putaran lagi dengan M sebagai pengendali dan periksa apakah distribusi fitur bergeser dibanding putaran R (uji KS per fitur, atau cukup bandingkan kuantil). Bila bergeser, latih ulang dengan gabungan kedua putaran.

### 10.2 Baris dan label

Baris `L1-ABI1`: `{schema, cls, f[13], label, group, intensity, mode, enforce, valid, ignore}`. Sampel per kelas adalah satu window; tiap kampanye menghasilkan satu baris per detik per kelas.

- `label = 1` bila fase serangan kelas itu aktif pada window tersebut menurut manifest, selain itu 0. Window dalam jarak satu window dari batas fase: `ignore = 1`. Window `INVALID`: dibuang.
- Pada kampanye serangan kelas X, label kelas lain tetap 0 kecuali manifest menyatakan fase serangan lain aktif (mixed).
- **Stratum intensitas \[Δ G4\].** Pada sapuan 1x persentil ke-99 benign, laju serangan per sumber sama dengan benign terbesar; fitur E untuk window itu tidak terpisahkan secara desain. Memberinya label ATTACK memasukkan derau label yang sengaja. Simpan `intensity` di tiap baris; **latih tanpa stratum 1x** (parameter `--min-intensity 3`), dan laporkan stratum 1x terpisah sebagai bukti batas informasi, tidak dicampur ke F1 utama.

### 10.3 Split dan seleksi

- Grup = kampanye (seed x profil benign x intensitas). Pakai `StratifiedGroupKFold` seperti `training.py` v1. Set uji akhir berisi intensitas dan profil benign yang tidak pernah muncul saat pengembangan, dan tidak dibuka sebelum model dibekukan.
- Per kelas, tiga keluarga: DT (kedalaman ≤ 6), RF (10 pohon, kedalaman ≤ 6), MLP **13→8→8→2** (argmax dua keluaran). v2.0 menulis keluaran 3 padahal label biner; **\[Δ G10\]** pakai 2.
- Seleksi: kendala FPR benign ≤ 1% (`--max-fpr 0.01`), objektif macro-F1 biner per kelas, lalu kompleksitas. Ukuran efektif data adalah **jumlah kampanye**, bukan jumlah window: satu run 90 detik menghasilkan 90 baris yang sangat berkorelasi. Rencanakan minimal puluhan kampanye per kelas; bila kurang, MLP akan overfit dan itu harus dilaporkan, bukan disembunyikan.

### 10.4 Ekspor: emlearn dan batasnya **\[Δ G7\]**

Proposal dan v2.0 menyebut emlearn. Kode v1 **tidak memakai emlearn sama sekali**: `training.py` punya pengekspor integer sendiri (DT if/else, RF probabilitas daun terkuantisasi, MLP satu lapis Q14). Saya mencoba emlearn 0.23.2 (versi yang dikutip proposal) di sandbox **\[T\]**:

- `emlearn.convert(dt, method='inline')` menghasilkan if-else dengan ambang integer, tetapi tipe fitur `const int16_t *features`. Pada percobaan saya ambang mencapai 79.977 (di atas 32.767): perbandingan `int16 < 79977` selalu benar, jadi **kode diam-diam salah** bila fitur tidak dijamin muat di int16. Fitur mentah seperti pps atau byte count (v1 menjepit sampai 1e9) tidak muat. Encoding Bagian 9 dirancang agar semua fitur ≤ 32767 untuk alasan ini.
- Berkas hasil juga memuat `*_predict_proba` berbasis float dan loop `votes[]`. Untuk BPF, ambil hanya fungsi pohon `static inline` (atau bungkus tiap pohon sebagai fungsi global `__noinline`), buang fungsi float.
- `method='loadable'` memakai struktur data dan `eml_trees_predict` (loop dinamis): tidak cocok untuk verifier.
- MLP: bobot dan bias **float** (`eml_net.h`). Kuantisasi manual ke int32 dengan faktor pembesaran (pendekatan Zhang dkk.) tetap wajib, seperti yang proposal sendiri tulis.
- RF: kode menjumlahkan suara kelas per pohon (majority vote), sedangkan `RandomForestClassifier.predict` di sklearn merata-ratakan probabilitas. Keduanya bisa berbeda pada kasus mepet. Jangan menganggap sama; ukur.

**Rekomendasi:** DT dan RF lewat emlearn inline (selaras dengan proposal dan penguji) dengan encoding int16 Bagian 9; MLP lewat kuantisasi sendiri; sebagai cadangan, pengekspor v1 yang sudah punya parity host. Apa pun jalurnya, kriteria go/no-go: **Prediction Agreement terhadap sklearn pada seluruh set uji** (bukan sampel), DT 100%, RF dan MLP ambang yang ditetapkan sebelum melihat hasil (usul ≥ 99,5% **\[R\]**), ditambah uji keluaran kernel lewat `BPF_PROG_TEST_RUN` (pola `dd_model_test` v1) yang sama dengan keluaran host.

### 10.5 Pemasangan dan verifier

- Semua model per kelas ter-link dalam satu program; `model_sel[cls]` memilih lewat sakelar (0=R, 1=DT, 2=RF, 3=MLP). Ganti model = tulis cfg, tanpa reload.
- Tiap pohon RF sebagai fungsi global `__noinline`. Verifier memeriksa fungsi global sekali, sehingga sepuluh pohon berurutan tidak mengalikan jumlah jalur yang dijelajah. Pola ini sudah dipakai v1 untuk parser dan flow.
- Perkiraan ukuran: DT kedalaman 6 paling banyak 127 simpul; RF 10 pohon paling banyak 1.270 simpul; MLP 13·8 + 8·8 + 8·2 = 184 perkalian-akumulasi, loop berbatas konstan. Jauh di bawah batas satu juta instruksi, tetapi angka sebenarnya diambil dari `bpftool prog show` **\[V\]**.
- Inferensi hanya di timer: 5 inferensi per window, tidak per paket. Biaya satu inferensi diukur dengan `ktime` di sekitar pemanggilan (batas pada cfg debug), tidak diasumsikan.

## 11. Memasang model proposal (sistem A) di dalam LAPIS

### 11.1 Tiga cara dan apa bedanya

| Cara | Unit sampel | Fitur | Label | Keputusan |
| --- | --- | --- | --- | --- |
| A di v1 (pembanding terpisah) | sumber per window | 9 count | 6 kelas | THROTTLE/BLACKLIST/DROP per sumber |
| **LAPIS-M** (ML pada E13) | kelas protokol per window | 13 evidence | biner per kelas (lima model) | mode dan anggaran |
| **LAPIS+A** (A sebagai modul) | sumber per window, hanya kandidat | 9 count, definisi sama dengan A | 6 kelas | masukan blocklist, bukan verdict paket |

LAPIS+A bisa diwujudkan, dan itu pemakaian model proposal yang paling jujur di dalam LAPIS. Model 6 kelas **tidak** diubah; hanya tempatnya yang berpindah dari 'penentu aksi' menjadi 'sumber saran blocklist' yang dibatasi pagar pengaman.

### 11.2 Desain teknis

Hot path memakai pola hash-ke-slot supaya tidak bergantung pada perilaku inisialisasi nilai map per-CPU **\[V\]**:

- `a_slots`: HASH `src_ip → slot (u32)`, 256 entri, **hanya ditulis timer**. Di jalur paket hanya dibaca.
- `a_cnt`: PERCPU\_ARRAY `[bank][slot 128] → struct {packets, bytes, arp, syn, udp, icmp, dns}` (7 u64).
- Jalur paket, hanya bila `F_A_MODULE`: `slot = lookup(a_slots, src)`; bila ada, tambahkan ke `a_cnt` dengan **fungsi `dd_add` v1** (semantik yang sama: paket DNS menaikkan udp dan dns). Biaya: satu lookup hash tambahan per paket (gagal untuk sumber non-kandidat), sekitar belasan sampai puluhan ns; **\[V\]** ukur.
- Timer (t2c): pilih sampai 128 kandidat dengan estimasi CMS terbesar dari window sebelumnya (seleksi berbatas, tanpa sort penuh; satu panggilan memproses 128 entri `cand`), tulis ulang `a_slots`. Counter slot dijumlahkan lintas CPU dengan `bpf_map_lookup_percpu_elem`, fitur A dihitung dengan **`dd_features` dan `dd_rate` v1 apa adanya**, `unique_src` = estimasi HLL gabungan lintas kelas (union register dengan max, valid untuk HLL). Model A dipanggil per slot.
- **Konsekuensi:** kandidat ditentukan dari window sebelumnya, jadi sumber yang baru muncul tidak diklasifikasi A pada window pertamanya. Itu berbeda dari proposal (yang menghitung semua sumber di window berjalan), dan harus ditulis sebagai perbedaan, bukan disembunyikan.
- **Data latih A:** dari pipeline v1 (`lab.py export --engine a`, skema `A1-ABI4`). Definisi fitur identik, jadi `training.py --engine a` dan model A yang sudah ada di rencana dipakai tanpa diubah. Header model A di paket v1 masih `READY=0`: dataset berlabel, pelatihan, ekspor, dan parity harus dikerjakan dulu.

### 11.3 Cara A mempengaruhi keputusan

- Sumber `ip` unverified yang diberi label ≠ Normal oleh A pada `escalate_windows` (2) window berturut-turut: masukkan `blocked[{ip, cls}]` untuk kelas yang dipetakan dari label (1→ARP, 2→ICMP, 3→TCP, 4→UDP, 5→DNS), dengan TTL dan backoff yang sama seperti aturan heavy hitter. Pada arm LAPIS+A, ini **menggantikan** aturan heavy hitter 4x fair share; selain itu semuanya sama.
- Sumber verified tidak pernah diblokir oleh A; ia tetap terkena L1v. Jadi bila A salah pada matched-load, kolateralnya dibatasi oleh status verified.
- Label DNS dari A tidak dipakai sebagai verdict; guard DNS yang memutuskan.
- Untuk matriks konfusi 6 kelas yang sebanding dengan proposal, label A per sumber diturunkan ke satu label window (kelas dominan menurut `pps_unverified`).

### 11.4 Lengan eksperimen dan ekspektasi jujur

| Lengan | Keputusan | Untuk menjawab |
| --- | --- | --- |
| A-v1 | model A, aksi per sumber | Pembanding proposal |
| C0-v1 | ambang count (kalibrator v1) | Apakah ML menambah informasi di atas ambang pada fitur yang sama |
| LAPIS-R | aturan pada E13 | Garis dasar LAPIS |
| LAPIS-M | ML pada E13 | RQ3 |
| LAPIS+A | blocklist dari A | Apakah klasifikasi per sumber menambah nilai di atas E |

Karena fitur A hanyalah count, ia tidak bisa memisahkan matched-load, sehingga hasil yang wajar adalah LAPIS+A ≈ LAPIS-R pada keluarga H dan lebih baik dari A-v1 karena status verified membatasi kolateral. Itu hipotesis, bukan hasil; bila terbalik, laporkan terbalik.

### 11.5 Catatan keadilan untuk skalabilitas

Engine A di v1 memakai satu spin lock global di jalur paket, sedangkan proposal menetapkan `ip_window_stats` bertipe LRU\_PERCPU\_HASH. Untuk membandingkan **klasifikasi**, A-v1 cukup. Untuk membandingkan **skalabilitas** (S4: biaya timer terhadap jumlah sumber), buat varian A-percpu yang setia pada proposal: LRU\_PERCPU\_HASH kunci `src_ip`, tujuh counter, timer iterasi dengan `bpf_for_each_map_elem` dan penjumlahan lintas CPU dengan `bpf_map_lookup_percpu_elem` per kunci. Di VM, kapasitas pps tetap tidak boleh diklaim; yang bisa diklaim hanya bentuk kurva biaya terhadap jumlah sumber. Tanpa varian ini, penguji bisa menilai A sengaja dirugikan.

## 12. Pengujian dan gate per tahap

Setiap guard punya program fixture `BPF_PROG_TEST_RUN` tanpa NIC (pola `dd_parser_test`, `dd_state_test` v1) sehingga logikanya teruji sebelum ada trafik.

| Tahap | Gate (harus lulus sebelum lanjut) |
| --- | --- |
| 1. Kerangka data plane | Termuat O2/O3 di kernel node2; 28 fixture parser lulus; jumlah instruksi dari `bpftool`; konservasi `off_pkts` vs `off_total` pada beban 2 CPU; **uji reset malas**: CPU tanpa paket pada satu epoch tidak menyumbang data basi ke E |
| 2. Anggaran GCRA | Fungsi `gcra()` dibandingkan dengan implementasi referensi Python pada barisan kedatangan acak: keputusan identik (single thread). Uji kontensi: fungsi yang sama dijalankan multi-thread di host (CAS) dan lewat `BPF_PROG_TEST_RUN` dengan `repeat` di dua CPU **\[V\]**. Loader menolak cfg yang melanggar `L3_nominal + cadangan ≤ L4` |
| 3. DNS, ICMP, UDP klien | Fixture MATCH, PARTIAL, UNMATCHED; tes regresi S1: respons dari 198.18.0.x **lolos S1** (G1); skenario reflektor lab: respons serangan jatuh di guard DNS (alasan `W_DROP_GUARD`), probe benign lolos |
| 4. Tracker SYN dan ARP | Handshake pasif memicu promosi; SYN-ACK retransmit tidak membuat entri ganda; ARP: `smac ≠ sha` jatuh, probe dan announcement tidak jatuh; TTL verified bergeser pada sesi panjang |
| 5. Tantangan RST-cookie | Cookie valid dan tidak valid; checksum SYN-ACK hasil XDP\_TX benar menurut `tshark`; klien Linux lab menjawab RST dengan seq = cookie lalu SYN ulang sekitar 1 detik **\[V\]**; biaya jalur tantangan terukur terhadap target 600 ns; laju tantangan terbatas |
| 6. Evidence dan R | **Ekuivalensi pra-aksi:** kampanye yang sama dijalankan di observe dan enforce; fitur pra-aksi (1 sampai 3, 5 sampai 13 kecuali yang bergantung guard) harus berdistribusi sama. Perbedaan hanya boleh pada fitur 4 dan harus bisa dijelaskan |
| 7. Latih, ekspor, pasang | Prediction Agreement penuh (DT 100%, RF/MLP sesuai ambang yang ditetapkan lebih dulu); keluaran kernel sama dengan host; instruksi dan waktu inferensi tercatat |
| 8. Kampanye | Keluarga R dan H, sapuan 1x/3x/10x/100x, lima lengan (11.4); semuanya memakai manifest dan scorer lab yang sama. Hasil v1 dan LAPIS tidak dicampur |
| 9. Bare metal | Ulangi S1 sampai S6; di VM hanya peringkat biaya dan bentuk kurva yang boleh diklaim |

Metrik tambahan di luar Bab 2.2.9: goodput benign dari manifest, kolateral benign, serangan lolos, Time-to-Mitigation per kelas, laju flapping mode per menit, jumlah window INVALID, jumlah fail-open dan eviction.

## 13. Celah rancangan v2.0 dan perlakuannya di spesifikasi ini

Daftar ini sengaja pendek. Setiap baris punya bukti yang bisa ditunjuk pada dokumen atau kode, atau saya tandai sebagai penalaran. Hal yang sudah ada di daftar \[V\] v2.0 tidak diulang.

| Kode | Celah | Bukti | Tingkat | Perlakuan |
| --- | --- | --- | --- | --- |
| G1 | S1 membuang sumber di luar 192.168.10.0/24 pada ens18 dan special-purpose. Reflektor lab di 198.18.0.0/24 | v2.0 §5 S1; `reflector.py` dan README v1 | Tinggi | 5.1: daftar izin lab, bukan satu prefix |
| G2 | Fitur post-aksi (`pool_util`, `drop_ratio`); dataset dari observe lalu dipasang di enforce; fitur 4 bergantung tantangan | v2.0 §7.3, §7.6 | Tinggi | Pra-aksi; `drop_ratio` keluar dari masukan model; data closed-loop (9, 10.1) |
| G3 | Baseline EWMA ikut naik saat serangan; aturan keluar memakai baseline | v2.0 §7.3 fitur 12, §7.4 | Sedang | Baseline dibekukan di luar NORMAL (8.4) |
| G4 | 'Verified' tak punya mekanisme untuk ICMP request, UDP server, ARP, padahal metrik RQ1 'goodput verified' dan klaim deteksi tiga kelas tidak konsisten (§2 vs §7.8 dan §12); label ATTACK pada intensitas 1x tak terpisahkan | v2.0 §2, §7.8, §12 | Sedang sampai tinggi | Ground truth manifest untuk metrik; stratum 1x dilaporkan terpisah (7.4, 10.2) |
| G5 | `src_state` satu LRU: banjir banyak sumber mengusir entri VERIFIED | v2.0 §5 S2, §8 | Rendah di lab (sumber spoof lab hanya sekitar 128 alamat, tidak akan memicu eviksi 131.072 entri); tinggi untuk klaim 10G dan sumber acak | Pisah `verified`, `blocked`, `unv_bud` (Bagian 4). Tidak terdeteksi oleh eksperimen lab saat ini, jadi ini risiko klaim, bukan risiko hasil |
| G6 | L4 bersama tanpa invarian cadangan untuk verified; TTL verified tetap 300 s membuat sesi panjang turun status | v2.0 §5 S4, §6.3 | Sedang | Invarian dicek loader (5.2); TTL bergeser (7.2) |
| G7 | emlearn: fitur int16 (ambang bisa di luar jangkauan), MLP float, v1 tidak memakai emlearn; MLP v1 satu lapis, proposal dua | \[T\] percobaan emlearn 0.23.2; `training.py` v1 | Tinggi untuk narasi TA | Encoding int16 (9), jalur ekspor (10.4) |
| G8 | Lingkup terlalu besar untuk sisa waktu: sembilan tahap, enam guard, sketch, ML, bare metal; v2.0 sengaja tanpa jadwal; proposal menetapkan Juli 2027 | v2.0 §14; proposal Tabel 3.12 | Tinggi (risiko jadwal) | Garis potong (Bagian 14) |
| G9 | Kerja timer tanpa angka batas; pengosongan bank lintas CPU di softirq; timer bisa berada di CPU RX | v2.0 §9.1 | Sedang (VM rendah; bare metal tinggi) | Reset malas (6.5), callback dipecah dan dibatasi dari ring/pps (8.2) |
| G10 | Inkonsistensi kecil: tail call vs inline; `hll` satu set padahal fitur per kelas; keluaran MLP 3 padahal label biner; `bpf_map_lookup_percpu_elem` tak terdaftar; 'MAC dikenal' butuh tulis tiap paket IPv4 | v2.0 §6.6, §8, §7.5, §9.3, §6.1 | Rendah | Masing-masing diperbaiki di bagian terkait |

**Yang saya periksa dan tidak saya anggap celah.** Logika tantangan RST-cookie sesuai RFC 9293 untuk state SYN-SENT (perilaku Linux saya ingat sama, belum diuji). Rumusan GCRA, irisan global per-CPU yang diseimbangkan timer, epoch dua bank, dan timer dua tahap secara logika konsisten. Sisa risiko ada pada daftar \[V\] v2.0 dan harus dijawab oleh pengukuran, bukan oleh penalaran lagi.

## 14. Garis potong untuk sisa waktu (G8)

Urutan di bawah mempertahankan klaim yang diminta dosen (ML di kernel, di dalam loop keputusan) sambil membuang bagian dengan risiko teknis tertinggi yang paling sedikit menambah klaim.

| Tingkat | Isi | Alasan |
| --- | --- | --- |
| 1. Inti | S0 sampai S2 (dengan G1), anggaran L1, L2, L3, L4, guard DNS, tracker SYN pasif, evidence E13, aturan R, model M (DT, RF, MLP), timer dua tahap dengan pemecahan kerja, pengumpulan data closed-loop, keluarga R dan H, A-v1 dan C0-v1 sebagai pembanding | Menjawab RQ1 sampai RQ3 dan memuat seluruh klaim ML in-kernel |
| 2. Lanjutan | Guard ICMP (pasangan echo), UDP (allow-list, mode klien), ARP; probation dan backoff; LAPIS+A | Melengkapi lima serangan dan menjawab pertanyaan 'bagaimana model proposal di LAPIS' |
| 3. Opsional | Tantangan RST-cookie (XDP\_TX), opsi SYNPROXY, bare metal S1 sampai S6 lengkap, nftables/Suricata/Snort 3, ekstensi E1 sampai E3 | Risiko terbesar (XDP\_TX di virtio, checksum, SipHash di BPF) dan paling sedikit mengubah klaim ML |

Tanpa tantangan RST-cookie, klaim SYN menjadi: handshake yang terverifikasi pasif ditambah anggaran; SYN spoofed dalam prefix hanya dibatasi anggaran, tidak diverifikasi. Itu klaim yang lebih sempit tetapi jujur, dan bisa dinaikkan bila tahap 5 sempat dikerjakan.

Keputusan yang menunggu dosen pembimbing: (1) apakah pengekspor ML boleh pengekspor sendiri bila emlearn tidak lolos, (2) apakah klaim deteksi pada ARP, ICMP, UDP boleh dinyatakan sebagai deteksi anomali volume, (3) apakah perubahan judul dan fitur dari sempro diterima sebagai temuan.

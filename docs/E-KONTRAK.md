# Kontrak Evidence Vector E (LAPIS ABI 8)

Sumber spesifikasi: `include/lapis.h`, `bpf/timer.h::feat_calc`, `bpf/pktpath.h`, `include/lapis_prim.h::q_log2`, dan `docs/Spesifikasi-Teknis-Implementasi.md`.

## Dua Representasi di `struct lapis_event` (`EV_WINDOW`)

- **`raw`** (`ev->raw[14]`, `u64`): 13 fitur pra-aksi ditambah `drop_ratio_pm` (`F_DROP`). Dikeluarkan setiap window (`EV_WINDOW`) untuk telemetri, uji paritas, dan bahan pelatihan.
- **`enc`** (`ev->enc[16]`, `u16`): vektor masukan model Machine Learning (`LAPIS-M`). `enc[0..12]` aktif ($\le 32767$, aman untuk perbandingan `int16_t` pada ekspor inline [emlearn](https://emlearn.org)). `enc[13]` (`F_DROP`), `enc[14]`, dan `enc[15]` bernilai `0`.

## Aturan Kontrak Fitur

1. **Dimensi masukan model = 13 (`enc[0..12]`).** `drop_ratio_pm` (`F_DROP`, indeks 13) adalah metrik post-aksi dan hanya disimpan di `raw[13]`; pagar keselamatan `R_hard` memakai `pool_util_pm >= 950` permil (terhadap kapasitas `l3_rate` nominal) atau `l4hit > 0`. `enc[F_DROP] = 0`.
2. **Fitur 4 (`verif_success_pm`, `F_VS`) untuk kelas TCP bernilai `0` pada masukan model (`enc[F_VS] = 0`).** Pada mode `enforce`, SYN yang ditantang (`XDP_TX` RST-cookie) atau dijatuhkan anggaran tidak menyelesaikan handshake pasif pada percobaan pertama, sehingga `enc[F_VS]` TCP dikunci ke `0` agar distribusi masukan model konsisten. Nilai asli tetap tercatat di `raw[F_VS]` untuk aturan `LAPIS-R`.
3. **Evidence TCP menghitung handshake pasif.** `try_[C_TCP]` menghitung paket SYN tanpa ACK dari sumber unverified yang mencapai `g_tcp`. `ok_[C_TCP]` bertambah saat ACK handshake pasif cocok dengan `tcp_hs` (dikonsumsi satu kali via CAS). Bukti RST-cookie (`W_CHALLENGE_OK`) memberikan grant sementara di `chal_verified` tanpa mengubah `ok_[C_TCP]`.
4. **Pencocokan DNS (`C_DNS`) memakai pertanyaan kanonik 132-byte (`struct dnsq_key`) dan konsumsi satu kali (CAS).** Sesuai [RFC 5452 §9.1](https://www.rfc-editor.org/rfc/rfc5452.html#section-9.1), respons DNS memperoleh `W_PASS_DNS_MATCH` hanya bila `qcomplete == 1` dan seluruh `{cip, sip, cport, txid, question[132]}` cocok serta berhasil dikonsumsi via CAS. Pertanyaan parsial (`qcomplete == 0`) dan respons tanpa pasangan masuk ke kolam `LV_DNSU`.
5. **Batas bawah percobaan `try_ < 8` menghasilkan `verif_success_pm = 1000`.** Window sepi (<8 percobaan verifikasi) dianggap sehat (`1000` permil) untuk mencegah false alarm pada trafik rendah.
6. **Fitur 7 (`F_TOP1`) dan 8 (`F_TOP8`) berbasis Set-Associative Space-Saving (`32 sets x 4 ways` per-CPU) + tabel `cand` (`512` slot).** Setiap slot melacak `(key, cnt, err)` ([Metwally et al., ICDT 2005](https://doi.org/10.1007/978-3-540-30570-5_27)). Pemblokiran di `ph_block` memakai batas bawah konservatif `est - err > thr[k]`.

## Tabel Definisi 14 Fitur

| # | Indeks | Konstanta | Nama Fitur | Rumus Integer `raw[i]` | Encoding `enc[i]` (`u16`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | 0 | `F_PPS` | `pps_total` | `off_pkts * 1e9 / dt_ns` | `q_log2(clamp32(pps))` |
| 2 | 1 | `F_PPSU` | `pps_unverified` | `off_unver * 1e9 / dt_ns` | `q_log2(clamp32(ppsu))` |
| 3 | 2 | `F_UNVR` | `unver_ratio_pm` | `off_unver * 1000 / off_pkts` (maks `1000`) | langsung (`0..1000`) |
| 4 | 3 | `F_VS` | `verif_success_pm` | `try_ >= 8 ? (ok_ * 1000 / try_) : 1000` (maks `1000`) | langsung (`0..1000`); **`C_TCP = 0`** |
| 5 | 4 | `F_NEWSRC` | `new_src_rate` | `new_src * 1e9 / dt_ns` (`|HLL(prev U cur)| - |HLL(prev)|`) | `q_log2(clamp32(newsrc))` |
| 6 | 5 | `F_UNIQ` | `uniq_src` | Estimasi HyperLogLog ($p=10$, $m=1024$ register) | `q_log2(uniq)` |
| 7 | 6 | `F_TOP1` | `top1_share_pm` | `top1 * 1000 / off_pkts` (maks `1000`) | langsung (`0..1000`) |
| 8 | 7 | `F_TOP8` | `top8_share_pm` | `top8 * 1000 / off_pkts` (maks `1000`) | langsung (`0..1000`) |
| 9 | 8 | `F_AVG` | `avg_size` | `off_bytes / off_pkts` (maks `32767`) | langsung (`0..32767`) |
| 10 | 9 | `F_SZMODE` | `size_mode_share_pm` | `max(szh[0..7]) * 1000 / off_pkts` (maks `1000`) | langsung (`0..1000`, `0` saat ablasi) |
| 11 | 10 | `F_BURST` | `burst_cov_pm` | `1000 * isqrt64(sum((sub[i]*16 - off)^2)) / (4 * off)` (maks `32767`) | langsung (`0..32767`, `0` saat ablasi) |
| 12 | 11 | `F_BASE` | `baseline_ratio_pm` | `pps * 1000 / base` (maks `32767`, `base = max(floor_pps, baseline_pps)` bila `ncold >= 10`) | langsung (`0..32767`) |
| 13 | 12 | `F_POOL` | `pool_util_pm` | `ppsu * 1000 / l3_rate` (nominal, maks `32767`) | langsung (`0..32767`) |
| 14 | 13 | `F_DROP` | `drop_ratio_pm` | `drops * 1000 / off_pkts` (maks `32767`) | **`0` (bukan masukan model)** |

## Ekstraksi Dataset (`generator/lapis_campaign.py`)

Perintah `extract-dataset` mendukung opsi `--mode observe|enforce|any` (default `observe`) dan `--ablate-generator-features`. Ekstraktor menolak window yang memotong batas fase serangan, mewajibkan 5 record kelas (`cls = 0..4`) yang sinkron per epoch, dan menyimpan metadata `enforce` serta `mode_at_window`.

# Laporan Konsolidasi Audit 6 Peran: Sistem LAPIS (`/home/fxz/lapis`)

Dokumen ini mengompilasi seluruh temuan, bukti kode, skenario kegagalan/bypass, dan rekomendasi perbaikan dari **6 log audit independen** yang dijalankan pada repositori LAPIS saat ini.

| # | Peran Auditor | Fokus Utama | Sumber Log |
| :---: | :--- | :--- | :--- |
| 1 | **Kernel / eBPF Auditor** | Verifier, race condition, lock/seqlock/epoch, overhead hot-path, kompatibilitas kernel/driver | [Log 1 — Kernel/eBPF](conversation://d306580c-3cff-4b8d-8468-4b8dcbfc6498) |
| 2 | **NIPS/HIPS Security Auditor** | Celah evasion L2–L4, collateral damage/FP, batas HIPS mode `--host`, state exhaustion | [Log 2 — NIPS/HIPS Security](conversation://a28a577f-b83b-46ac-bd67-9dc9bcf59518) |
| 3 | **ML / Edge AI Auditor** | Fitur E13 vs 9-fitur `LAPIS+A`, generalisasi, kuantisasi/skala Gbps, interaksi controller | [Log 3 — ML/Edge AI](conversation://5d3e6e5c-4f6c-4210-874b-48f46bc6759b) |
| 4 | **Control-Plane / Systems Auditor** | Crash recovery, transaksi `STAGE/CONFIRM/ROLLBACK`, bottleneck I/O & telemetri, WebUI/RBAC | [Log 4 — Control Plane](conversation://6030b373-81cb-482a-bf50-38b72ac8678e) |
| 5 | **Threat / Research Auditor** | Realisme trafik lab, bias pelabelan/CV, shortcut model C beku, threat coverage, preregistrasi | [Log 5 — Threat & Research](conversation://070ee39b-9df9-4545-98bb-22dfb8d51e9c) |
| 6 | **Red Team / QA Auditor** | Gap stress benchmark, bug/mock test suite, skenario red-team `RT-1..RT-7`, kejujuran metrik | [Log 6 — Red Team & QA](conversation://2da9eeb1-a835-453a-96cd-f3c5da703f24) |

---

## Konsensus Lintas-Auditor (Temuan Konvergen Paling Kritis)

Beberapa cacat ditemukan dan dikonfirmasi secara independen oleh lebih dari satu auditor:

1. **Bug Konkurensi & Jalur Egress Kernel ([Log 1](conversation://d306580c-3cff-4b8d-8468-4b8dcbfc6498)):** Fallback `window_enter()` memutus protokol Dekker/seqlock, `slice_ok()` tidak memiliki retry saat `PH_REBAL` maupun `gres()` pada shared slice, update `BPF_ANY` menimpa in-place terhadap pembacaan/CAS lockless, dan `parse_egress()` memaksa linearisasi payload TSO/GSO serta gagal mem-parse BIG TCP.
2. **Amplifikasi Grant TCP via `dport` & Flood Non-SYN ([Log 2](conversation://a28a577f-b83b-46ac-bd67-9dc9bcf59518), [Log 6](conversation://2da9eeb1-a835-453a-96cd-f3c5da703f24)):** `lapis_tcp_grant_key()` mengikat `(src, dst, dport)`. Penyerang bisa memanen `chal_verified` di banyak `dport` (termasuk port tertutup) atau membuka 1 koneksi lalu membanjiri ACK/RST/FIN — melewati `L1u`, `L2`, `L3`, `off_unver`, `ss_update`, dan menghabiskan `LV_L4`.
3. **Kesenjangan IPv6 & Fragmentasi IPv4 ([Log 1](conversation://d306580c-3cff-4b8d-8468-4b8dcbfc6498), [Log 2](conversation://a28a577f-b83b-46ac-bd67-9dc9bcf59518), [Log 5](conversation://070ee39b-9df9-4545-98bb-22dfb8d51e9c), [Log 6](conversation://2da9eeb1-a835-453a-96cd-f3c5da703f24)):** Jalur IPv6 melewati S2–S4 tanpa per-source limit dan mencampur verified vs unverified dalam 1 pool `LV_IPV6_L4`; fragmentasi IPv4 menembus `blocked`, cek flag TCP (`pl=8`), dan `F_UDP_DEFDROP` (`sport=53`).
4. **Shortcut Learning & Kuantisasi di Model ML ([Log 3](conversation://5d3e6e5c-4f6c-4210-874b-48f46bc6759b), [Log 5](conversation://070ee39b-9df9-4545-98bb-22dfb8d51e9c)):** Model C beku [models.h](file:///home/fxz/lapis/models/models.h) untuk `C_UDP` hanya belajar `F_UNIQ <= 8` / `top8_share <= 998` (nol node memakai `F_UNVR`/`F_VS`); `C_DNS RF` punya cabang `avg_pkt_size > 742 -> Normal`; `C_TCP DT` buta karena `F_VS=0`; MLP hanya beresolusi Q4 pada layer pertama dan jenuh >45 Mbps (`PROP_MLP_CLIP_MAX`) atau meledak pada ribuan sumber unik (`C_DNS`/`C_ARP`).
5. **Controller Menetralisir ML & `escalate_windows` Mati ([Log 2](conversation://a28a577f-b83b-46ac-bd67-9dc9bcf59518), [Log 3](conversation://5d3e6e5c-4f6c-4210-874b-48f46bc6759b), [Log 5](conversation://070ee39b-9df9-4545-98bb-22dfb8d51e9c), [Log 6](conversation://2da9eeb1-a835-453a-96cd-f3c5da703f24)):** `c->escalate_windows` adalah dead config (`streak_atk < 2` hardcoded); `R_hard` aktif di `19 pps` ARP (< `floor_pps=200`); `sketch_factor > 1` mematikan seluruh ML dan `ph_block`; `baseline_pps` EWMA rentan slow-ramp poisoning.
6. **Bug Terkonfirmasi pada Test Suite & Control Plane ([Log 4](conversation://6030b373-81cb-482a-bf50-38b72ac8678e), [Log 6](conversation://2da9eeb1-a835-453a-96cd-f3c5da703f24)):** Gagalnya [tests/e2e.c#L177](file:///home/fxz/lapis/tests/e2e.c#L177) berasal dari bug indeks slot 0 pada [tests/e2e.c#L132](file:///home/fxz/lapis/tests/e2e.c#L132); `xdp_bench.c` `"verified_tcp_pass"` sebenarnya mengukur `XDP_DROP`; `lapisd --standby` mengalami crash-loop pasca-attach; role `observer` WebUI dapat membaca secret `/api/confirm-probe`; polling 2s `/api/snapshot` memicu full walk `GET blocked`.

---

## 1. Audit Dataplane Kernel & eBPF

Sumber: [Log 1](conversation://d306580c-3cff-4b8d-8468-4b8dcbfc6498) | Profil terukur [lapis.bpf.o](file:///home/fxz/lapis/build/lapis.bpf.o): **97 subprogram**, **27.969 instruksi total** (`clang-18`, `-mcpu=v3`, Linux `6.8`), puncak stack **424 / 512 B** (`lapis_in -> guard_ipv6 -> valid_ptb`).

| ID | Keparahan | Lokasi & Simbol | Inti Masalah & Dampak | Perbaikan Minimal |
| :--- | :--- | :--- | :--- | :--- |
| **K-C1** | **Critical** | [pktpath.h#L1396-L1435](file:///home/fxz/lapis/bpf/pktpath.h#L1396-L1435) (`window_enter`), [timer.h#L69-L116](file:///home/fxz/lapis/bpf/timer.h#L69-L116) (`ph_rotate`) | Jalur fallback setelah 8× spin membaca `ep` dan `ws` tanpa mengecek `e->seq` dan menaikkan `w->active[bank]` tanpa re-check Dekker `e->epoch == ep`. Membuka write/read race pada `pcb`/`hll`/`ss`, merusak `valid`, dan bisa memicu watchdog eskalasi palsu ke `M_ATTACK`. | Wajib re-check `e->epoch == ep` setelah `atomic_inc(w->active[bank])`; jika meleset, decrement dan ulangi sekali atau set `unpinned=1` (skip accounting bank). |
| **K-C2** | **Critical** | [lapis.bpf.c#L30-L60](file:///home/fxz/lapis/bpf/lapis.bpf.c#L30-L60) (`parse_egress`), [ipv6.h#L123-L141](file:///home/fxz/lapis/bpf/ipv6.h#L123-L141) (`observe_ipv6`), [lapis_parse.h#L146-L147](file:///home/fxz/lapis/include/lapis_parse.h#L146-L147), [lapis_ipv6.h#L40-L41](file:///home/fxz/lapis/include/lapis_ipv6.h#L40-L41) | `parse_egress()` menarik 234 B **sebelum** cek protokol/port (memaksa linearisasi skb TSO/GSO) dan memicu pull kedua 512 B pada IPv6. BIG TCP (`iph->tot_len == 0` / IPv6 `payload_len == 0`) ditolak `-1`. | Tarik bertahap (L2+IPv4 <= 82 B, L4 20 B; pull 234 B **hanya** untuk UDP port 53); teruskan flag `gso` agar panjang BIG TCP dihitung dari `skb->len`. |
| **K-H1** | **High** | [pktpath.h#L538-L558](file:///home/fxz/lapis/bpf/pktpath.h#L538-L558), [L678-L756](file:///home/fxz/lapis/bpf/pktpath.h#L678-L756), [L1273-L1343](file:///home/fxz/lapis/bpf/pktpath.h#L1273-L1343), [timer.h#L632-L660](file:///home/fxz/lapis/bpf/timer.h#L632-L660) | Update `BPF_ANY` pada `LRU_HASH` menimpa value **in-place** (non-atomik) saat `g_tcp`/`admit_tcp`/`pk_admit`/`pk_s2` membaca & CAS. `pk_reverse` RST delete juga bisa kalah balap dengan `admit_tcp` -> zombie `tcp_flow` 3.600s. | Gunakan `L_WRITE_ONCE` / `bpf_spin_lock` saat update entri existing di `tcp_hs`/`dns_q`/`icmp_echo`/`blocked`; gunakan `L_READ_ONCE` pada `blocked_ent`. |
| **K-H2** | **High** | [pktpath.h#L83-L110](file:///home/fxz/lapis/bpf/pktpath.h#L83-L110) (`slice_ok`), [lapis.h#L436](file:///home/fxz/lapis/include/lapis.h#L436), [lapis_cfg.h#L151-L167](file:///home/fxz/lapis/include/lapis_cfg.h#L151-L167) | (1) `slice_ok()` drop langsung tanpa retry saat `PH_REBAL` menyetel `s->seq` ganjil; (2) shared slice (`LV_MGMT`, `LV_L4`, slice burst kecil di ≥ 32 core) tidak melewati `gres()` -> fail-closed diam-diam saat CAS kontensi; (3) `struct slice` = 40 B (*false sharing*); (4) `unverified_source_ok()` & `ver_bud` tetap menjalankan `gcra_cas` saat `T_ns == 0`. | Tambah retry seqlock 3×, gunakan `gres(r, lv == LV_L4 \|\| lv == LV_MGMT \|\| x->ver, cls)`, pad `struct slice` ke 64 B, cek `if (!T_ns) return 1`. |
| **K-H3** | **High** | [lapis_parse.h#L32-L70](file:///home/fxz/lapis/include/lapis_parse.h#L32-L70), [ipv6.h#L154-L223](file:///home/fxz/lapis/bpf/ipv6.h#L154-L223), [timer.h#L229-L290](file:///home/fxz/lapis/bpf/timer.h#L229-L290) | Unroll 128 iterasi di `dns_question()` membuat `lapis_parse_xdp` (4.029 insns) & `parse_egress` (4.040 insns). Stack 424/512 B di jalur IPv6 PTB. Nested `bpf_loop` di `ph_hll`/`ph_rebal` & call depth 8 pada ML. | Pakai `unroll(disable)` + masking `[i & 127]` di `dns_question()`, pindahkan `struct lapis_v6` dari stack ke `pctx_scratch`, hapus nested `bpf_loop`. |
| **K-H4** | **High** | [pktpath.h#L375-L489](file:///home/fxz/lapis/bpf/pktpath.h#L375-L489), [L1484-L1488](file:///home/fxz/lapis/bpf/pktpath.h#L1484-L1488), [maps.h#L74-L113](file:///home/fxz/lapis/bpf/maps.h#L74-L113) | 11 lookup `HASH` kosong di setiap paket TCP/UDP sah (`ingress_blocked` + `manual_blocks`), double `memset` (576 B/paket), lookup berulang (`host_scope`, `pcb`, `win_cpu`), serta kontensi `common_lru.lock` pada semua `LRU_HASH` + false sharing `unv_bud`/`ver_bud`/`pfx_bud`. | Tambah 1-entry `ARRAY` `block_gate` (pangkas 11 hash lookup -> 0 saat tabel kosong), hapus double-`memset`, pertimbangkan `BPF_F_NO_COMMON_LRU`. |
| **K-H5** | **High** | [lapis.bpf.c#L62-L75](file:///home/fxz/lapis/bpf/lapis.bpf.c#L62-L75), [loader.c](file:///home/fxz/lapis/user/loader.c), [lapis_attach.c](file:///home/fxz/lapis/user/lapis_attach.c), [netif_xdp.c#L632](file:///home/fxz/lapis/user/netif_xdp.c#L632) | `TCX_NEXT` + `SEC("tcx/egress")` gagal kompilasi/load di Linux 6.1 LTS; `pin_host_links()` tidak mem-pin XDP `rx` jika `tx < 0` (clsact); ketiadaan `xdp.frags` memaksa fallback Generic XDP pada MTU 9000. | Tambah `#ifndef TCX_NEXT`, matikan autoload `lapis_egress` di 6.1 secara seragam, izinkan pin XDP saat clsact, dan dukung `xdp.frags` + `bpf_xdp_get_buff_len()`. |
| **K-M1** | **Medium** | [bundle.h#L22-L74](file:///home/fxz/lapis/bpf/bundle.h#L22-L74), [timer.h#L932](file:///home/fxz/lapis/bpf/timer.h#L932), [lapis_bundle.h#L258-L260](file:///home/fxz/lapis/include/lapis_bundle.h#L258-L260) | Kegagalan `bundle_select()` setelah 3 retry berakibat `XDP_DROP` dan **`tc->running = 0`** (timer mati permanen). `ARRAY_OF_MAPS` melepas inner map secara asinkron (`call_rcu`), bukan sinkron. | Bedakan `!b` (reschedule) vs `F_PASSIVE` di `TICK_SETUP()`; tambah retry/lock fallback di `bundle_select()`; tunggu RCU grace period sebelum reuse slot pensiun. |
| **K-M2** | **Medium** | [pktpath.h#L822-L838](file:///home/fxz/lapis/bpf/pktpath.h#L822-L838), [L915-L933](file:///home/fxz/lapis/bpf/pktpath.h#L915-L933) | `tcp_rst_peek()` menjalankan `slice_ok(LV_PROOF)` + 2× SipHash-2-4 di setiap TCP RST saat `M_NORMAL`; `lookup_service()` memanggil 2× `bpf_loop` meski `service_count == 0` / tanpa wildcard. | Jalankan `tcp_rst_peek()` hanya saat mode != `M_NORMAL` / `stale` (+ grace window); skip `lookup_service()` bila `service_count == 0`. |
| **K-M3** | **Medium** | [lapis_ipv6.h#L13-L26](file:///home/fxz/lapis/include/lapis_ipv6.h#L13-L26), [pktpath.h#L199-L245](file:///home/fxz/lapis/bpf/pktpath.h#L199-L245), [L785-L786](file:///home/fxz/lapis/bpf/pktpath.h#L785-L786) | Frame 3-tag VLAN: IPv4 `DROP`, IPv6 `W_UNSUPPORTED -> PASS`. `bank_zero()` menulis ~8 KiB sinkron di hot path tiap 1 detik. `tcp_challenge()` mengecilkan frame 60 B -> 54 B. | Tolak VLAN 3-tag konsisten pada `lapis_v6_offset()`; pindahkan zeroing bank ke timer pasca-`PH_HH`; jaga frame TX minimal 60 B. |
| **K-L1** | **Low** | [lapis.h#L456-L458](file:///home/fxz/lapis/include/lapis.h#L456-L458), [ipv6.h#L314](file:///home/fxz/lapis/bpf/ipv6.h#L314), [lapis_run.c#L292](file:///home/fxz/lapis/user/lapis_run.c#L292) | `L_BARRIER()` hanya aman di x86-TSO (tidak aman di ARM64); pembacaan `v6_attack`/`ve->exp_ns` tanpa `L_READ_ONCE`; `lapis_egress` dan `lapis_egress_tc` di-JIT ganda pada Linux >= 6.6. | Guard arsitektur non-x86, bungkus `L_READ_ONCE`, matikan autoload `lapis_egress_tc` bila TCX dipakai. |

---

## 2. Audit Keamanan NIPS/HIPS, Evasion, Collateral Damage & State Exhaustion

Sumber: [Log 2](conversation://a28a577f-b83b-46ac-bd67-9dc9bcf59518)

### 2.1 Celah Evasion & Protocol Gaps
- **Verified-Source Non-SYN Flood & Multi-`dport` Grant Amplification ([pktpath.h#L560-L589](file:///home/fxz/lapis/bpf/pktpath.h#L560-L589), [L1151-L1183](file:///home/fxz/lapis/bpf/pktpath.h#L1151-L1183)):**
  - `lapis_tcp_grant_key(src, dst, dport)` hanya mengikat IP tujuan dan `dport` (tanpa `sport`), sementara `tcp_challenge()` menerbitkan `chal_verified` ke sembarang `dport` (termasuk port tertutup).
  - Begitu `verified` (atau `chal_verified`) didapat, `pk_s2` melewati `off_unver` & `ss_update()`, dan `ver_syn_abuse()` hanya mengecek `tcp_syn == 1`. Satu sumber dapat mengirim 2.000 pps ACK/RST/FIN (1 `dport`) atau 45 pps × 400 `dport` = 18.000 pps ke `LV_L4` tanpa pernah terblokir.
- **Bypass Berlapis via Fragmentasi IPv4 ([lapis_parse.h#L162-L182](file:///home/fxz/lapis/include/lapis_parse.h#L162-L182), [pktpath.h#L519-L559](file:///home/fxz/lapis/bpf/pktpath.h#L519-L559), [L941-L951](file:///home/fxz/lapis/bpf/pktpath.h#L941-L951)):**
  - `blocked` LRU mencari kunci dengan `k = C_UDP` (karena semua fragmen diklasifikasikan `C_UDP`), sehingga IP terblokir di `C_TCP`/`C_ICMP` tetap lolos saat mengirim fragmen.
  - Tiny TCP first-fragment (`pl = 8`) melewati cek flag ilegal S1 (`tcpflags = 0`); fragmen pertama UDP dengan `sport == 53` lolos dini sebelum `F_UDP_DEFDROP` & `F_STRICT_SOCKETS`; fragmen non-first & fragmen ICMP langsung lolos sampai batas L3.
- **Kesenjangan IPv6 & Celah `::1` ([ipv6.h#L225-L335](file:///home/fxz/lapis/bpf/ipv6.h#L225-L335), [pktpath.h#L1127-L1133](file:///home/fxz/lapis/bpf/pktpath.h#L1127-L1133)):**
  - IPv6 L4 & fragmen tidak punya `L1u`, `L2`, `L3`, Space-Saving, auto-block, SYN challenge, maupun `F_UDP_DEFDROP`.
  - Di mode `--host` (`scope != NULL`), `v6_unspec_or_loopback()` terlewati sehingga sumber `::` / `::1` lolos pada `outside_if`.
  - Sesi IPv6 terverifikasi (`x->ver = 1`) dan flood unverified berbagi satu ember `LV_IPV6_L4` (50.000 pps), sementara `v6_source_blocked` hanya mendukung `/128` dan `/64`.
- **TCP Corner Cases ([pktpath.h#L676-L726](file:///home/fxz/lapis/bpf/pktpath.h#L676-L726), [L1451-L1463](file:///home/fxz/lapis/bpf/pktpath.h#L1451-L1463)):** `tcp_challenge()` memotong `LV_CHAL` (2.000 pps) sebelum L1u/L2 -> mudah dibuat starve + memantulkan backscatter; `host_tcp_tier1` menerima ACK pada `BPF_TCP_ESTABLISHED`/`NEW_SYN_RECV` tanpa cek `seq`/`ack` dalam jendela; `g_tcp` menolak `ACK+FIN` dan TFO SYN-ACK dengan data.
- **Spoofed ICMP Type 3 Code 4 & PMTUD GSO IPv6 ([pktpath.h#L990-L996](file:///home/fxz/lapis/bpf/pktpath.h#L990-L996), [L1143-L1149](file:///home/fxz/lapis/bpf/pktpath.h#L1143-L1149), [lapis_ipv6.h#L97-L98](file:///home/fxz/lapis/include/lapis_ipv6.h#L97-L98)):** ICMP Frag-Needed melewati `LV_ICMPE` & `LV_L3`, tidak mengecek `quoted_tcp_seq` untuk `tcp_flow`, dan `udp_quote` menerima spoof PMTU = 68B untuk UDP. Pada IPv6 GSO TCP, `l4[4..7]` menyimpan `base_seq` saja sehingga PTB segmen ke-2+ gagal cocok.
- **DNS & UDP Association:** `dns_question` menolak kompresi/QNAME >128B dan fragmen DNSSEC; rentan pre-emption race pada `dns_q`; query DNS masuk ke `SVC_SERVER` UDP/53 tidak divalidasi (`QR=0`). `udp_assoc` memberi `l1v = 5.000 pps` selama **120 detik** tanpa konsumsi per paket; `refl_port` hanya 4 port (`123,161,1900,11211`); `host_dhcp_reply` melewati `bogon_src` dan `F_STRICT_SOCKETS` tanpa budget khusus.

### 2.2 Collateral Damage & False Positive Dunia Nyata
- **Layanan UDP `SVC_SERVER` (QUIC/HTTP3, WireGuard, DNS, VoIP):** Tidak ada jalur yang mempromosikan `C_UDP` ke `verified`, dan `pk_reverse` melarang `udp_assoc` pada `SVC_SERVER` -> klien sah selamanya tercekik di **40 pps (`l1u[C_UDP]`)** dan masuk `blocked` bila melewati 50 pps saat `M_ATTACK`.
- **CGNAT & Asimetri Routing:** Satu pengguna bermasalah di balik IP CGNAT memicu `blocked` bagi seluruh pengguna baru dari IP publik yang sama; saat `M_ATTACK`, `l2` (/24) menyusut ke `1/8`. Di jaringan asimetris/ECMP, `udp_assoc`/`dns_q`/`icmp_echo`/`ipv6_tx` gagal terisi -> `F_UDP_DEFDROP` & `C_DNS` langsung false-positive `M_ATTACK`.
- **MAC Gateway Terblokir Otomatis ([pktpath.h#L594-L604](file:///home/fxz/lapis/bpf/pktpath.h#L594-L604), [timer.h#L622-L625](file:///home/fxz/lapis/bpf/timer.h#L622-L625)):** `mark_mac_known()` hanya dipanggil di `admit_tcp` (TTL 60s). Jika trafik didominasi long-lived TCP/UDP/IPv6 lalu terjadi burst ARP/GARP >20 pps saat `M_ATTACK`, **MAC default gateway sendiri bisa masuk `blocked`** meskipun `local_scope.gateway_mac` sudah tersedia di [lapis.h#L50](file:///home/fxz/lapis/include/lapis.h#L50).
- **Jump 1-Window ke `M_ATTACK` & Cold-Start Trap ([timer.h#L487-L515](file:///home/fxz/lapis/bpf/timer.h#L487-L515)):** `a->l4hit > 0` (cukup 1 paket drop L4 di CPU berslice sempit) langsung melompatkan `NORMAL -> ATTACK` dan butuh >=10 window tenang untuk pulih. Start daemon pada trafik sibuk (>500 pps TCP saat `ncold < 10`) langsung masuk `SUSPECT/ATTACK` dan tidak pernah mempelajari `baseline_pps`.

### 2.3 Cakupan Host vs Network (HIPS Gap pada Mode `--host`)
- **`lapis_sockops` & `sk_born` ([lapis.bpf.c#L109-L148](file:///home/fxz/lapis/bpf/lapis.bpf.c#L109-L148)):** `sk_born` adalah dead state (tidak pernah dibaca); `lapis_sockops` opsional (`--observer-cgroup`), 1 cgroup saja, dan mengabaikan IPv6 murni.
- **`lapis_egress` Tanpa Filter/Konteks Proses:** `lapis_egress` selalu `TCX_NEXT`/`TC_ACT_PIPE` dan tidak memeriksa UID/PID/binary/cgroup; proses host terkompromi (C2/reverse shell/DNS exfiltration) justru memperoleh verifikasi otomatis untuk trafik baliknya.
- **Kesimpulan Arsitektur:** Mode `--host` adalah **Host-Attached L3/L4 DDoS & Admission Shield**, bukan HIPS penuh (buta terhadap payload L7/TLS/QUIC, syscall/LSM proses, serta trafik `lo`/bridge container/VPN).

### 2.4 Ketahanan terhadap State Exhaustion (LRU Churning)
- **Reset Burst `proof_bud` ([pktpath.h#L491-L509](file:///home/fxz/lapis/bpf/pktpath.h#L491-L509)):** Key `{source, grant}` mengonsumsi >=2 entri/IP dan setiap eviction + `BPF_NOEXIST` me-reset `tat = 0` (fail-open + burst penuh baru).
- **Kapasitas Kecil / Churn Tinggi:** `chal_verified` (`8.192` entri) habis dalam ~4 detik pada 2.000 pps challenge; `tcp_flow` (`131.072`, TTL 3.600s) tidak dihapus oleh FIN/RST klien -> 2.500 koneksi idle/detik mengeviksi koneksi sah dalam ~52 detik; `ipv6_tx` (`32.768`) menulis 2 entri/paket >1.240 B; `CAND_N = 512` + `ss` (`32 × 4`) + kill-switch `ph_block()` saat `sketch_factor > 1` melumpuhkan auto-blocking pada botnet terdistribusi.

---

## 3. Audit Machine Learning & Edge AI In-Kernel

Sumber: [Log 3](conversation://5d3e6e5c-4f6c-4210-874b-48f46bc6759b)

### 3.1 Keruntuhan Fitur E13 & Keterbatasan 9-Fitur `LAPIS+A`
- **Pohon C Produksi E13 Runtuh ke Stump & Shortcut ([models.h](file:///home/fxz/lapis/models/models.h), [models.json](file:///home/fxz/lapis/models/models.json)):**
  - `C_ARP DT`: hanya `F_BASE <= 115` (`pps > 23`).
  - `C_ICMP DT`: hanya `F_BASE <= 120` (`pps > 24`).
  - `C_DNS DT`: hanya `F_BASE <= 590` (mengabaikan `F_VS`), sementara `C_DNS RF` (`t1`) mengembalikan `0 (Normal)` jika `avg_pkt_size > 742`.
  - `C_TCP DT`: tidak memakai `F_VS` (`0` di [timer.h#L455](file:///home/fxz/lapis/bpf/timer.h#L455)) dan jatuh ke `F_BASE`/`F_POOL <= 30` (`>30 pps` unverified = Attack) -> Leave-Arm-Out `single_syn` **recall `0.00%`**, `flash` **FPR `72.50%`**.
  - **`C_UDP DT` & `RF`**: `lapis_dt_c3` hanya `f[5] <= 8U` (`uniq_src <= 8`); RF hanya memakai `uniq_src <= 8` dan `top8_share <= 998` — **`F_UNVR` dan `F_VS` tidak dipakai di satu pun node**.
- **Overhead Sisa Ablasi:** `feat_calc()` tetap menjalankan `f_szmode()` dan `f_burst()` (loop + `isqrt64`) pada setiap kelas setiap detik meski `f[9]`/`f[10]` dinolkan.
- **`LAPIS+A` (9-Fitur) ([amod.h](file:///home/fxz/lapis/bpf/amod.h), [models_prop.h](file:///home/fxz/lapis/models/models_prop.h)):**
  - Single-head `ts->a_pred` buta terhadap serangan multi-vektor simultan (*Decoy Masking*: mengirim 152 pps SYN + 10 Gbps UDP/DNS flood mengunci `prop_dt` ke kelas `3 SYN` sehingga UDP/DNS lolos dengan `pred = 0`).
  - Identik 100% dengan `Thresh-PPS` di holdout (`0.997784`), `FPR 22.64%` di 5-fold CV `seed=1001`, dan `FPR 89.55%` pada `benign_crowd` (MLP).

### 3.2 Kelemahan Pelatihan, Dead ReLU, & Kuantisasi di Skala Gbps
- **Oversampling Leakage & Dead ReLU:** `train_and_export_9feat.py` menduplikasi sampel `~30x` *sebelum* `early_stopping=True`; pada E13 MLP (`hidden=8`), separuh lebih neuron memiliki `w2 == 0` (hanya 3–5/8 aktif).
- **Resolusi Bobot Sebenarnya Hanya Q4 (bukan Q14):** Karena `X_q` diskalakan Q10, `W1`/`W0` dikuantisasi dengan `round(W * 16)` (step `0.0625`), mematikan bobot `< 0.03125` dan memberi error 12.5%–50% pada hampir setengah bobot `C_DNS`/`C_ICMP`.
- **Saturasi & Ekstrapolasi Fatal pada Trafik Gbps:**
  - `PROP_MLP_CLIP_MAX` jenuh pada ~44.7 Mbps / 23 IP unik — simulasi eksak bobot [models_prop.json](file:///home/fxz/lapis/models/models_prop.json) pada trafik benign 100 Mbps–1 Gbps salah mengklasifikasikan trafik normal menjadi **`4 (UDP Flood)`** dengan **FPR 100%**.
  - E13 MLP tidak memakai input clamping dan `scale_q14` pada `C_DNS`/`C_ARP` melonjak ke 4M–8M (karena `uniq_src` lab maks 4–16), meledakkan skor ReLU ke 15x–83x lipat.
  - `F_BASE` dan `F_POOL` di-clamp datar pada `32767` (~655 pps ARP, ~32.8 kpps TCP/UDP); di `struct lapis_prop_mlp`, `clip`/`mean` bertipe `__u32` (overflow di >= 40 Gbps) dan `output` `__s16` tidak dicek saat ekspor.
  - `a_unique` / `F_UNIQ` tidak diskalakan saat jitter `dt_ns` (berbeda dari fitur laju lain).

### 3.3 Interaksi Controller (`mode_step`) & Peluang Kapasitas Verifier
- **Inversi `R_hard` vs `floor_pps`:** `0.95 * l3_rate` (1 jendela) lebih kecil daripada `floor_pps` pada `C_ARP` (`19 < 200`), `C_ICMP` (`190 < 200`), dan `C_DNS` (`95 < 100`) -> `R_hard` mendahului ML, sementara di bawah `floor_pps` model ML terkunci di `M_SUSPECT` selamanya.
- **Recovery Lock-In 10 Detik & `sketch_factor` Fallback:** ML dipaksa biner (`0` atau `2`) tanpa skor kepercayaan/`SUSPECT`, butuh 10 window tenang berturut-turut untuk pulih, dan dimatikan total saat `sketch_factor > 1`.
- **Catatan Penting Edge AI:** Evaluator array E13 di [lapis_ml.h](file:///home/fxz/lapis/include/lapis_ml.h) sudah memakai subprogram `__noinline` berukuran konstan (`MAX_NODES=63, ML_RF_TREES=7, ML_HIDDEN=16`), sehingga peningkatan kualitas fitur, kuantisasi Q12, dan output skor voting **tidak menambah kompleksitas eBPF verifier**.

---

## 4. Audit Control Plane User-Space, Telemetri & WebUI

Sumber: [Log 4](conversation://6030b373-81cb-482a-bf50-38b72ac8678e)

| ID | Prioritas | Lokasi | Inti Masalah & Opsi Remediasi |
| :--- | :--- | :--- | :--- |
| **CP-1.1** | **Critical** | [lapis_run.c#L272-L291](file:///home/fxz/lapis/user/lapis_run.c#L272-L291), [lapisd.service](file:///home/fxz/lapis/deploy/systemd/lapisd.service#L18-L35) | Default systemd memakai `--standby`. Setelah operator `ATTACH`, jika daemon crash/restart, keberadaan pin `links/xdp` atau `inline_links/` membuat startup menolak boot -> *restart crash-loop* permanen. **Perbaikan:** auto-adopt link ter-pin saat startup `--standby` jika `ifindex` valid. |
| **CP-1.2** | **Critical** | [netif_xdp.c#L815](file:///home/fxz/lapis/user/netif_xdp.c#L815), [lapis_run.c#L64-L72](file:///home/fxz/lapis/user/lapis_run.c#L64-L72) | Crash saat `first_attach` mode `--host` mundur ke `F_PASSIVE` (`outside_if=0`); `apply_startup_topology()` melewatinya -> `recover_host_links()` gagal `-ESTALE` permanen. **Perbaikan:** samakan pengecualian `TX_EXPIRED && first_attach && F_PASSIVE` dengan inline recovery. |
| **CP-3.2** | **Critical** | [server.py#L471-L501](file:///home/fxz/lapis/ui/lapis_ui/server.py#L471-L501) | Role read-only `observer` diizinkan memanggil `GET /api/confirm-probe` dan membaca token secret 128-bit. Plus: `_verify_login()` menjalankan `scrypt` loop per user di bawah `BoundedSemaphore(1)` (global login DoS), FIFO session eviction 128 entri, spoofing `Tailscale-User-Login` lokal, `/api/set` tanpa `generation`, dan `webui_uid` boleh `IMPORT-ML <path>` / `DETACH`. |
| **CP-1.3** | **High** | [ctl_server.c#L1486-L1526](file:///home/fxz/lapis/user/ctl_server.c#L1486-L1526), [cfg_store.c#L1524-L1533](file:///home/fxz/lapis/user/cfg_store.c#L1524-L1533) | Rollback batch `STAGE` (mis. setelah `SET restore`) melupakan `save/restore_staged_ml_snapshot()` (saat ini dead code) -> silent downgrade ke model default. |
| **CP-2.1** | **High** | [lapis_run.c#L544-L547](file:///home/fxz/lapis/user/lapis_run.c#L544-L547), [async_log.h#L6-L8](file:///home/fxz/lapis/user/async_log.h#L6-L8) | `ring_buffer__consume()` menguras backlog 4 MiB tanpa batas batch ke antrean user-space yang hanya 256 slot FIFO tanpa prioritas -> banjir `EV_BLOCK` menggusur `EV_MODE`/`EV_WINDOW`. |
| **CP-2.3** | **High** | [async_log.c#L72-L106](file:///home/fxz/lapis/user/async_log.c#L72-L106), [telemetry.c#L627-L640](file:///home/fxz/lapis/user/telemetry.c#L627-L640) | Single worker menggabungkan `disk_sample()` (`config_dir`), `event`, & `audit` -> stall disk log/config membuat `lag_ms >= 2000` dan menolak `CONFIRM` transaksi darurat. |
| **CP-3.1** | **High** | [ctl_server.c#L1662-L1714](file:///home/fxz/lapis/user/ctl_server.c#L1662-L1714), [daemon_state.c#L177-L205](file:///home/fxz/lapis/user/daemon_state.c#L177-L205) | Single active `ctl_client`, `listen(fd, 4)`, `ctl_reply()` blocking 200ms, dan eksekusi pipelining tanpa batas per tick -> rentan head-of-line blocking terhadap `ROLLBACK`/`CONFIRM`. |
| **CP-4.1** | **High** | [app.js#L143-L171](file:///home/fxz/lapis/ui/static/js/app.js#L143-L171), [ctl_server.c#L445-L514](file:///home/fxz/lapis/user/ctl_server.c#L445-L514), [L204-L216](file:///home/fxz/lapis/user/ctl_server.c#L204-L216) | Polling WebUI tiap 2s menembak `GET blocked` -> copy `bundle` 50 KiB + full walk 65k entri LRU `blocked` & `manual_blocks` sinkron di main loop; `reap_manual_blocks()` restart iterasi `O(N^2)`. **Perbaikan:** ganti dengan `GET blocked-count` + `bpf_map_lookup_batch()`. |
| **CP-4.4** | **High** | [local_scope.c#L268-L298](file:///home/fxz/lapis/user/local_scope.c#L268-L298) | `local_scope_tick()` tanpa filter `ifindex`/debounce memicu `bpf_map_create` + 4 Netlink dump sinkron (200ms timeout) tiap event `RTMGRP_NEIGH`. |
| **CP-Med** | **Medium** | `cfg_store.c`, `telemetry.c`, `egress.c`, `confirm_probe.c`, `daemon_client.py`, `lapis_exporter.py` | `stop_confirmation_writer()` melewatkan update `abi_meta`; `fflush()`/`wake_worker()` per-baris; stale `GET running` pasca-`TX_EXPIRED`; silent truncation `GET blocked` di 32 KiB; `_parse_flags_bitmask` hanya mendekode 4 dari 9 flag; `LAPIS_CONFIRM_PEERS=8` pada interface outside rentan slowloris; `lapis_exporter.py` melakukan `rglob` tiap 3s, SSH fork tiap 2s, dan lock per-baris tanpa isolasi cgroup. |

---

## 5. Audit Validitas Ilmiah, Threat Intelligence & Praregistrasi

Sumber: [Log 5](conversation://070ee39b-9df9-4545-98bb-22dfb8d51e9c)

### 5.1 Artefak Lab vs Realitas Internet (`testbed/node1/`)
- **Homogenitas L2–L4 & Payload Nol Entropi:** [frames.py](file:///home/fxz/lapis/testbed/node1/frames.py#L25-L66) selalu menyetel `TTL=64, TOS=0, DF=0, Window=8192`, `IP ID = index`, trik checksum `65000 - sport`, serta payload 1 byte berulang (`b"B"`, `b"R"`, `b"A"`).
- **Satu `/24` & 8 Klien Benign Skala Kecil:** Semua serangan non-DNS dan benign terkumpul di `192.168.10.0/24` (reflektor DNS hanya 4 IP di `198.18.0.{2,6,10,14}`), membuat `pfx_bud` L2 dan `HLL` tampak jauh lebih efektif daripada botnet ribuan `/24`. Trafik benign default hanya 8 IP (5 HTTP/s, 2 HTTPS/s), tanpa distribusi ukuran Pareto/heavy-tail, tanpa QUIC/HTTP3, dan jadwal slot grid kaku.
- **CGNAT di Skenario (`host_2vm_security_scenarios.py`):** `ALICE` dan `BOT` memakai IP berbeda — belum mereplikasi CGNAT RFC 6269 sebenarnya di mana banyak pengguna sah berbagi 1 IP publik dengan bot.

### 5.2 Bias Pelabelan, Kebocoran CV, & Kelemahan Praregistrasi
- **Pelabelan Sirkular (`STIM_ACTIVE_MIN_PPS` & `floor_by_label`):** Membuang jendela low-rate, straddle, & cooldown menciptakan margin buatan antara Normal dan Attack sehingga `Thresh-PPS` menyamai 9-feat DT (`99.78%`).
- **Pseudo-OOD & Kebocoran Grup CV:** `seed 1001 -> 2002` mengulang konfigurasi identik (i.i.d. replication, bukan OOD); `train_and_export.py` memisahkan `StratifiedGroupKFold` berdasarkan `arm` mentah sehingga pasangan klon (`arp`/`morearp`, `matched`/`ramp`) bisa terbelah ke train & val; `pcap_to_9feat.py` menggandakan observasi (`calibrate` + `lapis`).
- **Daya Statistik & Blind Spot Gate:**
  - `challenge_preregistration.json`: $n=6$/step (Wilson 95% CI `6/6` selebar `[0.610, 1.000]`), `chal_benign_busy` $n=31$ berkorelasi (batas atas 95% CI 11% > batas 5%), `pooled FPR` menyamarkan error kelas tunggal, dan *kedua model primary* (`lapis-rf` di DNS 160 pps `6/7 = 85.7%`; `lapis-prop-rf` di SYN 240 pps `5/6 = 83.3%`) gagal memenuhi kriteria 90%.
  - `eval_suite_preregistration.json`: kriteria `parameter_and_wan_sensitivity` tidak memiliki batas numerik (*non-falsifiable*), tanpa batas atas `TTM` dan `P99` benign, membandingkan XDP L2–L4 melawan inline NFQ L7 DPI (`Suricata/Snort3`), dan tidak menguji multi-vektor pada model ML.
  - `host_2vm_security_scenarios.py`: **`cgnat_shared_24_sr_pct` dan `drop_v6_l4` dihitung namun tidak diperiksa dalam gate**, sehingga keduanya boleh 0% sambil skenario tetap `LULUS`; `syn_evasion_tfo` tidak memverifikasi TFO cookie aktif.

### 5.3 Pemisahan Cakupan Desain vs Cacat Wajib Revisi
- **Keterbatasan Wajar Desain XDP (Akui Eksplisit di Threat Model):** Tidak mendekripsi TLS/QUIC/HTTP2 (Rapid Reset, Slowloris), tidak melakukan reassembly fragmen penuh, keterbatasan membedakan benign vs bot di balik 1 IP CGNAT publik tanpa sinyal L7, serta trade-off batas memori LRU/sketch.
- **Celah Validitas Wajib Diperbaiki (P0–P1):** Hapus shortcut `uniq_src <= 8` & `avg_pkt_size` dengan variasi skala klien benign di pelatihan; ubah pelabelan train/holdout ke jadwal generator murni & normalisasi *base arm* pada CV; masukkan `cgnat_shared_24_sr_pct` dan rasio `drop_v6_l4` ke gate skenario; tambah batas TTM/P99 & perbanyak sampel challenge; lengkapi cek IPv6 RH0 (RFC 5095) & perjelas posisi asimetri vs L7 IDS.

---

## 6. Audit Red Team, QA Performa & Kejujuran Telemetri Uji

Sumber: [Log 6](conversation://2da9eeb1-a835-453a-96cd-f3c5da703f24)

### 6.1 Bug Terkonfirmasi pada Test Suite & Baseline
1. **`tests/e2e.c#L132` (Akar Kegagalan Baris 177):** `e2e.c` membaca `glob_bud` di indeks slot `0` (`C_UDP * LV_N + LV_L3`), padahal `env_cfg_write` kedua mempublikasikan generasi aktif ke `e->slot = 1` ([lapis_bundle.h#L261-L288](file:///home/fxz/lapis/include/lapis_bundle.h#L261-L288)). Selain itu pada host dengan `ncpu >= 24`, `LV_L3` `C_UDP` otomatis dipindah ke `shared_budget_mask` (hanya CPU 0).
2. **`tests/xdp_bench.c#L161`:** Case `"verified_tcp_pass"` mengirim frame TCP SYN `0x02`; 1.000 warmup reps menghabiskan burst `l1u` (100), sehingga ~99,9% iterasi ukur menempuh `XDP_DROP` (`W_DROP_L1`), bukan `XDP_PASS`.
3. **`eval_suite/baselines.py#L388-L416` & NFQ:** Baseline `xdpfw` meng-hardcode `srcip = "192.168.10.1"` (tidak pernah cocok dengan IP serangan); `xdp-filter` memakai oracle static IP blacklist; Suricata/Snort dijalankan lewat **1 NFQUEUE tunggal**.
4. **Mock Tidak Realistis di `tests/security_host.c` & Single-CPU `kern_test.c`:** `security_host.c` memodelkan `LRU_HASH` sebagai array statis 128 entri tanpa eviksi, `bpf_skc_lookup_tcp` mengabaikan tuple, `bpf_skb_pull_data` selalu gagal, dan `L_BOOT() == L_NOW()`; `kern_test.c` hanya memakai CPU 0 (`ncpu=1`) dengan timer sinkron.
5. **Generator Stres & Skenario Terbatas:** `burst_sender.py` memakai pool statis 8 IP / 256 frame (sehingga uji berubah menjadi microbenchmark hit tabel `blocked`); `multi_attack_gen.py` terkurung di 1 `/24` (185 IP) dan `multi_attack_bench.py` tidak meneruskan `--include-evasion`; `soak_live.py`, `challenge_evasion_live.py`, & `overload_mgmt_live.py` melonggarkan ambang uji.

### 6.2 Katalog Skenario Red-Team Adversari Spesifik LAPIS (`RT-1` – `RT-7`)
1. **RT-1 (Kritis) — Multi-`dport` `chal_verified` Amplification:** Selesaikan challenge di 400 `dport` dari 1 IP -> kirim 45 pps per `dport` (= 18.000 pps total) -> lolos penuh ke `LV_L4` dengan `off_unver = 0` dan `ss = 0`.
2. **RT-2 (Tinggi) — Starvation `LV_CHAL` & Eviksi `chal_verified` (8.192):** Flood SYN port acak menghabiskan `2.000 pps` challenge atau >9.000 tuple valid mendorong eviksi `chal_verified` sebelum SYN retry klien sah (RTO 1–3s) tiba.
3. **RT-3 (Tinggi) — Pulsed Attack 50% Duty-Cycle & Window-Boundary Straddling:** Kirim burst `~90% l3_rate` (850–900 pps) 0.9s ON / 1.1s OFF -> `streak_atk` berosilasi `1 -> 0` tanpa pernah menyentuh `M_ATTACK`/`ph_block`/`tcp_challenge`.
4. **RT-4 (Tinggi) — Slow-Ramp EWMA Baseline Poisoning:** Naikkan laju bertahap <2x baseline di `M_NORMAL` (termasuk 10s cold-start) untuk menarik `baseline_pps` dan menumpulkan `F_BASE`.
5. **RT-5 (Tinggi) — Bypass IPv6 L4 & Dual-Stack Cross-Interference:** Banjiri >50.000 pps IPv6 UDP/SYN + 15×6 pps NS valid -> menghabiskan `LV_IPV6_L4` bersama (termasuk flow IPv6 sah) dan membuat ND starve.
6. **RT-6 (Menengah-Tinggi) — Space-Saving Camouflage (`32×4`), `CAND_N` Overflow, & Kill-Switch Overload:** Padukan 5 heavy hitter dengan 2.000 IP spray agar `est - err <= thr`, atau picu `cpu_overload_pps` di 1 RSS CPU untuk mematikan `ph_block()` & ML di semua 5 kelas.
7. **RT-7 (Menengah) — `proof_bud` LRU Reset & `STALE_WINDOWS` Asymmetry:** Eviksi `proof_bud` mengulang burst penuh; `x->stale = 1` hanya mengaktifkan TCP challenge sementara kelas UDP/ICMP/ARP/DNS membeku.

### 6.3 Bias Telemetri Evaluasi (`eval_suite/`)
- **TTM (`ttm_ms`):** `first_activity_ns` mengabaikan window awal yang `<50/100` pps maupun window `valid == 0`, serta memakai timestamp `EV_MODE` (`PH_DECIDE`) sebelum `PH_BLOCK`/`PH_REBAL` selesai.
- **Mitigation Ratio:** Dihitung lintas pass (`calibrate` vs `lapis`) sehingga drop NIC/vhost di antara Node 1 dan Node 2 dikreditkan ke LAPIS; `timeseries[1:-1]` di `breaking_point.py`/`multi_attack_bench.py` membuang detik pertama saat spike onset.
- **Benign SR & P99:** Pre-warming benign 2.5s sebelum serangan membuat 8 IP sudah `verified` (tidak menguji *cold-client* baru saat `M_ATTACK`); `p99_success_ms` hanya menghitung transaksi sukses (mengabaikan timeout 3.000 ms).
- **Softnet/RX Drops:** `softnet_stat` tidak melihat drop di NIC RX ring / tap bridge sebelum XDP dan menjumlahkan semua CPU (menyembunyikan skew 1 core RSS penuh).

---

## 7. Matriks Prioritas Remediasi Terpadu

| Gelombang | Target Komponen | Item Prioritas | Risiko Implementasi |
| :--- | :--- | :--- | :--- |
| **P0 — Kritis & Segera** *(Correctness, Security, Test Bug)* | Dataplane, WebUI, Control Plane, Test | 1. Re-check Dekker di `window_enter()` (**K-C1**) & seqlock retry + `gres()` + pad 64B di `slice_ok()` (**K-H2**).<br>2. Perbaikan `parse_egress()` incremental pull + BIG TCP (**K-C2**).<br>3. Tutup **RT-1** & non-SYN flood: meter `chal_verified` & `verified` non-SYN tanpa `dport` / wajib cocok `tcp_flow`.<br>4. Tutup RBAC `observer` di `/api/confirm-probe` (**CP-3.2**), auto-adopt `--standby` & fix `recover_host_links()` (**CP-1.1/1.2**), serta fix rollback `g_staged_ml` (**CP-1.3**).<br>5. Perbaiki bug [tests/e2e.c#L132](file:///home/fxz/lapis/tests/e2e.c#L132) & [tests/xdp_bench.c#L161](file:///home/fxz/lapis/tests/xdp_bench.c#L161). | Rendah–Menengah |
| **P1 — Keamanan & Skalabilitas** *(Multi-Queue, Eviction, Host Mode)* | `bpf/`, `include/`, `user/`, `ui/` | 1. Fix fragmentasi IPv4 (`blocked`, `pl<20`, ICMP frag, `sport=53`) + guard `::1` & RH0 IPv6 + pisahkan budget IPv6 verified vs unverified (**RT-5**).<br>2. Pin `gateway_mac` agar kebal `blocked`; jalur verified `SVC_SERVER` UDP; per-IP pre-limiter `LV_CHAL` + perbesar `chal_verified`; gabungkan `{l1v, syn}_tat` tanpa `grant` di key `proof_bud`.<br>3. Eliminasi 11 hash lookup via `block_gate` (**K-H4**), `unroll(disable)` `dns_question` + pindah `lapis_v6` ke scratch (**K-H3**), eliminasi `BPF_ANY` race (**K-H1**), kompatibilitas 6.1/jumbo (**K-H5**).<br>4. Ganti polling `GET blocked` di `/api/snapshot` dengan `GET blocked-count`, debounce Netlink `local_scope_tick()`, batch `ring_buffer__consume_n` + headroom `EV_MODE` di `async_log.c`, dan bebaskan `CONFIRM` dari lag disk event (**CP-2.1/2.3/4.1/4.4**). | Menengah |
| **P2 — ML, Controller & Validitas Ilmiah** *(Deteksi & Benchmark)* | `bpf/timer.h`, `ml_*/`, `testbed/`, `eval_suite/` | 1. Hubungkan `c->escalate_windows` + leaky-bucket anti-pulsed (**RT-3**); selaraskan `floor_pps` vs `R_hard`; bekukan EWMA baseline saat anomali; tetap jalankan ML & `ph_block` terkoreksi saat `sketch_factor > 1`.<br>2. Ganti `enc[F_VS]` di `C_TCP` ke `syn_ratio_pm`; tingkatkan kuantisasi `W1` dari Q4 ke Q12; log-encode `F_BASE`/`F_POOL` + `clip` skala Gbps (dan perbaiki `LAPIS+A` multi-label); latih dengan variasi >8–500 klien benign lintas `/24` agar bebas shortcut `uniq_src <= 8`.<br>3. Ganti pelabelan train/holdout ke jadwal generator, normalisasi base-arm CV, perketat gate `cgnat_shared_24_sr_pct` & `drop_v6_l4`, tambah uji cold-client, censored P99, conservation gap $\Delta_{\text{wire}}$, dan generator C multi-`/24` 64B. | Menengah–Tinggi *(memerlukan retrain & re-eval)* |

# LAPIS Clean-Slate Programmable ACL & NGFW/Anti-DDoS Architecture (Draft v1.0)

**Status Dokumen:** Rancangan Arsitektur v1.0 (Pre-Release Clean-Slate, Target Kernel `6.8.0` / `clang -target bpf -mcpu=v3`).  
**Kontrak Internal:** Tanpa beban kompatibilitas ABI historis; menggunakan auto `schema_hash` check antara `lapis_run` (control plane) dan `lapis.bpf.o` dengan pinning path `/sys/fs/bpf/lapis/`.  
**Dokumen Terkait:** [LAPIS-V5-ARCHITECTURE.md](LAPIS-V5-ARCHITECTURE.md), [CONTROL-PLANE.md](CONTROL-PLANE.md).

---

## 1. Tujuan & Posisi Arsitektur

Dokumen ini merancang perluasan LAPIS dari **eBPF/XDP Anti-DDoS + ML Admission Engine** menjadi **High-Speed Programmable eBPF ACL + Anti-DDoS Edge Firewall** yang:

1. **Mematuhi model data standar IETF** (RFC 8519, RFC 9899, RFC 10065) pada lapisan Control Plane, konfigurasi, dan API.
2. **Mengeksekusi filtering & policing langsung di kernel via BPF Maps** sesuai batasan ISA eBPF (RFC 9669) dan eBPF Verifier pada Linux `6.8+`.
3. **Menjaga keamanan interaksi ACL ↔ Anti-DDoS/ML** agar rule `ACCEPT` tidak tanpa sengaja membypass mitigasi DDoS.
4. **Menggunakan arsitektur observabilitas Hybrid:**
   - **WebUI Native (LAPIS Command Center):** Cockpit operasional sub-detik/1 detik + kontrol konfigurasi aman (`Stage -> Diff -> Commit -> Probe -> Auto-Rollback`) + aksi mitigasi langsung (`Block`/`Unblock`/`Whitelist`).
   - **Grafana + Prometheus (`lapis_exporter.py`):** Deep historical telemetry, metrik internal eBPF/ML, tren hit ACL, dan forensik multi-hari.

---

## 2. Referensi Standar & Teknis (Terverifikasi)

### 2.1 Standar IETF (Tersimpan di `reference/`)
- **[RFC 8519](../reference/rfc8519.txt) — YANG Data Model for Network Access Control Lists (ACLs):** Struktur ACL, ACE terurut (`user-ordered`), `acl-type` (`ipv4`, `ipv6`, `eth`, `mixed-*`), `attachment-points` (`ingress`/`egress` per interface), match L2/L3/L4, aksi dasar (`accept`/`drop`/`reject`), logging, dan statistik (`matched-packets`, `matched-octets`). Appendix A.2 membahas pemetaan ke Linux `nftables`.
- **[RFC 9899](../reference/rfc9899.txt) — Extensions to the YANG Data Model for ACLs:** Menambahkan `defined-sets` (`ipv4-prefix-sets`, `ipv6-prefix-sets`, `port-sets`, `protocol-sets`, `icmpv4-type-sets`, `icmpv6-type-sets`, dan `aliases`), TCP `flags-bitmask`, `fragments`, IPv6 `extension-header`, `vlan-filter` (`frame-type`, range/operator), `isid-filter` (802.1ah PBB I-SID), `mpls`, `payload-match` (`offset`, `length`, `operator`, `pattern`), aksi `rate-limit`, `acl-complementary-actions` (`log-action`, `counter-action`), serta device-wide ACL binding (Appendix A.3).
- **[RFC 10065](../reference/rfc10065.txt) — Policy-Based Network Access Control (UCL):** Menambahkan `endpoint-groups` (`user-group`, `device-group`, `application-group`), atribut RADIUS `User-Access-Group-ID`, dan `effective-schedule` berbasis `ietf-schedule` (`period` & `recurrence`).
- **[RFC 9669](../reference/rfc9669.txt) — BPF Instruction Set Architecture (ISA):** Spesifikasi instruksi eBPF portable (register 64-bit, ALU32/64, `BPF_JMP`/`BPF_JMP32`, `BPF_ATOMIC`, wide `BPF_LD` untuk map pointer, `BPF_END` endianness, conformance groups).

### 2.2 Referensi Non-RFC Kernel & Open-Source (Terverifikasi Langsung di Web)
- **Linux Kernel BPF Documentation** (`https://docs.kernel.org/bpf/`): Referensi resmi tipe map (`maps.html` — termasuk `BLOOM_FILTER`, `DEVMAP_HASH`, `CPUMAP`, `XSKMAP`, `LPM_TRIE`, `RINGBUF`, `PERCPU_ARRAY`), `verifier.html`, `libbpf`, `kfuncs`, `signing.html`, dan BPF standardization (`https://www.kernel.org/doc/html/latest/bpf/standardization/instruction-set.html`).
- **Meta `bpfilter`** (`https://github.com/meta/bpfilter`, `https://bpfilter.io/`): Aktif; acuan pola modern `bpf_dynptr_from_xdp()` + `bpf_dynptr_slice()` untuk `xdp.frags` & stack < 512 B, *named/anonymous hashed sets* komposit, 14 kernel hooks (`XDP`, `TC`, `NF`, `CGROUP`), serta atomic chain replacement.
- **Cilium eBPF Documentation & Repo** (`https://docs.cilium.io/en/stable/network/ebpf/`, `https://github.com/cilium/cilium`): Aktif; acuan `LPM_TRIE`, conntrack berbasis map dengan *hard capacity limits* (`maps/`), dan sinkronisasi map berskala besar. *(Catatan: URL lama `.../bpf_and_xdp/` sudah tidak berlaku / 404).*
- **`xdp-tutorial`** (`https://github.com/xdp-project/xdp-tutorial`): Aktif; acuan parsing L2–L4 yang aman bagi verifier, packet rewriting, dan `XDP_REDIRECT`/`AF_XDP`.
- **Polycube** (`https://github.com/polycube-network/polycube`): Dormant sejak Maret 2023; relevan sebatas studi kasus algoritma klasifikasi aturan `pcn-firewall`/`pcn-iptables`, bukan pola kompilasi runtime BCC-nya.
- **IANA & IEEE 802:** IANA `yang-parameters` (`iana-icmpv4-types`, `iana-icmpv6-types`, `iana-ipv6-ext-types`, `RADIUS types`) dan IEEE `802.1Q` / `802.1ad` (QinQ) / `802.1ah` (PBB I-SID).

---

## 3. Arsitektur Besar & Alur Sistem

```mermaid
flowchart TB
    subgraph CP["Control Plane & Policy Compiler (User Space: lapis_run)"]
        CFG["Config Store & API\n(YANG/JSON: RFC 8519/9899/10065)"] --> COMP["Rule Compiler\n1. Resolve Aliases & Sets\n2. Compile TSS Tuples + Fallback\n3. Sync RADIUS / Endpoint Groups"]
        SCHED["Schedule Daemon\n(ietf-schedule -> u64 mask)"] --> MAPW["Atomic 2-Slot Writer\n(slot 0 <-> slot 1 + tx_ctrl)"]
        COMP --> MAPW
    end

    subgraph DP["Kernel eBPF Dataplane (RFC 9669 ISA, Linux 6.8+)"]
        direction TB
        XDP["lapis_in (xdp.frags)\n1. Parse via bpf_dynptr_slice\n2. Sets/Groups Lookup\n3. Pre-DDoS ACL\n4. Anti-DDoS + ML (S1-S7)\n5. Post-DDoS ACL / Redirect"]
        TC["lapis_egress (tcx/egress + tc)\n1. bpf_skb_pull_data + vlan_tci\n2. Egress ACL\n3. Reverse Observer (pk_reverse)"]
        SOCK["lapis_sockops (sockops)\nSocket Telemetry"]
    end

    subgraph OBS["Observability Hybrid"]
        WEB["LAPIS WebUI Cockpit\n(Live 1s, Unblock, ACL Hit/Log, Commit)"]
        EXP["lapis_exporter.py + Prometheus"] --> GRAF["Grafana\n(Historical Trends, ML/Kernel Deep Dive)"]
    end

    MAPW == "Atomic Slot Flip\n(/sys/fs/bpf/lapis/)" ==> DP
    DP -- "Socket Live Query (1s)" --> WEB
    DP -- "acl_stats + events RingBuf" --> EXP
    DP -- "events RingBuf (Rate-Limited)" --> WEB
```

---

## 4. Data Model Kebijakan (RFC 8519 + RFC 9899 + RFC 10065)

### 4.1 Metadata ACL & Attachment Points
| Komponen | Field & Nilai | Keterangan |
| :--- | :--- | :--- |
| **ACL Header** | `acl_id`, `acl_name`, `acl_type`, `default_action` (`accept` / `drop`) | `acl_type` mendukung penuh 6 identitas RFC 8519: `ipv4-acl-type`, `ipv6-acl-type`, `eth-acl-type`, `mixed-eth-ipv4-acl-type`, `mixed-eth-ipv6-acl-type`, `mixed-eth-ipv4-ipv6-acl-type`. |
| **ACE (Rule)** | `rule_idx`, `seq` (`10, 20, ...`), `name`, `description`, `enabled`, `ddos_mode` | `seq` menentukan prioritas mutlak (angka terkecil menang). `ddos_mode` membedakan `PERMIT_INSPECT` vs `PERMIT_BYPASS`. |
| **Attachment** | `ifindex` (`0` = device-global), `direction` (`ingress` / `egress`), `hook` (`xdp` / `tc`), `link_id` | Mendukung per-interface attachment (RFC 8519) dan device-wide binding (RFC 9899 Appendix A.3), dikunci dengan `bpf_link`. |

### 4.2 Defined Sets (RFC 9899) & Endpoint Groups / Schedule (RFC 10065)
1. **7 Defined Sets Resmi RFC 9899 + 1 Ekstensi L2:**
   - `ipv4-prefix-sets`: daftar prefix IPv4 (`/0`–`/32`) yang dapat direferensikan oleh `src` maupun `dst`.
   - `ipv6-prefix-sets`: daftar prefix IPv6 (`/0`–`/128`).
   - `port-sets`: kombinasi single port, operator (`eq`, `neq`, `lt`, `gt`), dan port range (`lower..upper`).
   - `protocol-sets`: himpunan nomor/nama protokol IP (`6`, `17`, `47`, `50`, dst.).
   - `icmpv4-type-sets` & `icmpv6-type-sets`: daftar `type`, opsional `code`, dan `rest-of-header`.
   - `aliases`: entitas komposit yang menggabungkan `vlan`, `prefix`, `port-range`, `protocol`, `fqdn`, dan `uri`. *(Control plane melakukan resolve `fqdn`/`uri` secara periodik menjadi IP prefix untuk kernel map).*
   - *Ekstensi L2:* `mac-sets` untuk daftar alamat MAC / OUI.
2. **Endpoint Groups (RFC 10065):**
   - `user-group`, `device-group`, dan `application-group` (`group-id`), yang dapat diisi secara lokal oleh admin maupun dinamis oleh controller/AAA via atribut RADIUS `User-Access-Group-ID`.
3. **Schedule / Time-Range (`effective-schedule`, RFC 10065):**
   - Mendukung rentang tanggal/jam (`period`) dan pengulangan mingguan (`recurrence` / hari & jam kerja). Dievaluasi di user-space menjadi bitmask aktif `u64` di kernel.

### 4.3 Kriteria Pencocokan Paket (Packet Matching Fields)
- **Layer 2:** `smac` / `dmac` (+ mask), `ethertype`, `vlan-filter` (`frame-type`, outer/inner VLAN ID, PCP, serta `skb->vlan_tci` di TC), `mpls` (`label` range, `traffic-class`, `label-position` BoS, `ttl`), dan `isid-filter` (802.1ah PBB I-SID, opsional).
- **Layer 3 (IPv4 & IPv6):** `src`/`dst` CIDR atau wildcard mask, `protocol`/`next-header`, `dscp`, `ecn`, `ttl`/`hop-limit` (`eq`/`neq`/`lt`/`gt`/`range`), `packet-length`.
  - *IPv4:* `ihl` (offset dinamis `ihl * 4`), IP flags (`DF`/`MF`), `frag_offset`, `identification`, `fragment-type` (`initial`, `non-initial`, `dont-fragment`, `is-fragment`).
  - *IPv6:* `flow-label` dan bitmask keberadaan `extension-header` (Hop-by-Hop, Routing, Fragment, ESP, AH, DestOpts).
- **Layer 4 (TCP / UDP / ICMP / ICMPv6):** `sport`/`dport` (`eq`, `neq`, `lt`, `gt`, `range`, atau `port-set`), `tcp flags-bitmask` (`value` + `mask` + operator `match-all`/`match-any`/`match-none` atas `SYN, ACK, FIN, RST, PSH, URG, ECE, CWR`), `data-offset`, `window`, serta ICMP `type`, `code`, `rest-of-header`.
- **Layer 7 Sederhana (`payload-match`, RFC 9899):** Pencocokan pola byte bertopeng (`anchor: L2|L3|L4`, `offset`, `length <= 32`, `pattern`, `mask`).

### 4.4 Aksi & Telemetri Aturan
- **Forwarding Actions:**
  - `PERMIT_INSPECT`: Lolos dari ACL dan **tetap melewati** proteksi Anti-DDoS/ML LAPIS.
  - `PERMIT_BYPASS`: Lolos langsung (`XDP_PASS` / `TC_ACT_OK`), melewati Anti-DDoS (khusus whitelist tepercaya / manajemen).
  - `DROP`: Buang diam-diam (`XDP_DROP` / `TC_ACT_SHOT`).
  - `REJECT`: Buang dan kirim ICMP Unreachable / TCP RST (`XDP_TX`, wajib lewat rate-limiter anti-amplification).
  - `REDIRECT`: Alihkan ke interface lain / CPU / AF_XDP socket (`XDP_REDIRECT` via `DEVMAP_HASH`/`CPUMAP`/`XSKMAP`).
- **Rate-Limiting / Policing (RFC 9899):** GCRA berbasis PPS atau BPS (`struct gcra_p` + atomic CAS).
- **Packet Modification (Opsional):** Remark `DSCP`/`ECN` atau VLAN PCP (+ update checksum inkremental).
- **Complementary Actions (RFC 9899):** `counter-action` (per-rule & named counter) dan `log-action` (`log-type`, `log-id` ke RingBuf dengan rate-limiter per rule).

---

## 5. Desain BPF Maps & `struct` C di Kernel (`bpf/`)

Seluruh tabel aturan dan set memakai **2-Slot Bank (`slot 0` & `slot 1`)** yang diaktifkan atomik oleh `tx_ctrl.cur_slot`, menggantikan `cfg->acl[32]` dan `ingress_multi` yang lama (`include/lapis.h`, `bpf/maps.h`).

### 5.1 Katalog BPF Maps ACL

| Nama Map | Tipe BPF Map | Key | Value | Perkiraan Kapasitas / Memori | Peran |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `acl_bind_map` | `HASH` | `{u8 slot, dir, hook, pad; u32 ifindex}` | `{u32 acl_id; u8 def_act, flags; u16 ntuples}` | 256 entri | Binding ACL per `(slot, ifindex, dir, hook)`; `ifindex=0` untuk global. |
| `acl_sched_map` | `ARRAY` | `u32 zero` | `u64 active_sched_mask` | 1 entri (8 B) | Mask jadwal aktif dari scheduler user-space (RFC 10065). |
| `set_bloom_v4` / `v6` | `BLOOM_FILTER` | `u32` / `u8[16]` | *(tidak ada)* | 128k–512k elemen | Pre-filter super cepat sebelum lookup set/blocklist besar. |
| `set_lpm_v4` | `LPM_TRIE` (`NO_PREALLOC`) | `{u32 prefixlen; u8 slot, pad[3]; u32 ip4}` | `u64 group_mask` | 64k prefix | 1 lookup mengembalikan bitmask keanggotaan 64 `ipv4-prefix-sets`. |
| `set_lpm_v6` | `LPM_TRIE` (`NO_PREALLOC`) | `{u32 prefixlen; u8 slot, pad[3]; u8 ip6[16]}` | `u64 group_mask` | 64k prefix | 1 lookup mengembalikan bitmask keanggotaan 64 `ipv6-prefix-sets`. |
| `set_port_bmp` | `ARRAY` | `u32 port` (`0..65535`) | `u64 slot_mask[2]` | 65.536 × 16 B = **1 MiB** | Lookup $O(1)$ untuk 64 `port-sets` di kedua slot tanpa loop. |
| `set_proto_bmp` | `ARRAY` | `u32 proto` (`0..255`) | `u64 slot_mask[2]` | 256 × 16 B = 4 KiB | Lookup $O(1)$ untuk 64 `protocol-sets`. |
| `set_icmp_bmp` | `ARRAY` | `u32 ((is_v6<<8)\|type)` | `u64 slot_mask[2]` | 512 × 16 B = 8 KiB | Lookup $O(1)$ untuk `icmpv4-type-sets` & `icmpv6-type-sets`. |
| `set_mac_map` | `HASH` | `{u8 slot, pad; u8 mac[6]}` | `u64 mac_mask` | 16k MAC | Lookup L2 `mac-sets`. |
| `ep_group_v4` / `v6` / `mac` | `LPM_TRIE` / `HASH` | IP / MAC + `slot` | `{u32 user_grp, dev_grp, app_grp}` | 32k–64k entri | Mapping Endpoint Groups & RADIUS ID (RFC 10065). |
| `acl_tuples` | `ARRAY` | `u32 (slot * MAX_TUPLES + i)` | `struct acl_tuple_def` | 2 × 32 tuple | Daftar tuple mask aktif untuk Tuple Space Search (TSS). |
| `acl_tss_hash` | `HASH` | `struct acl_tss_key` | `struct lapis_ace` | 16k rules | Evaluasi $O(1)$ per tuple; rule dengan `seq` terkecil menang. |
| `acl_complex_rules` | `ARRAY` | `u32 (slot * MAX_COMPLEX + i)` | `struct lapis_ace` | 2 × 64 rules | Fallback berurut (`bpf_loop` capped) untuk `range` port majemuk, `payload-match`, `MPLS`/`I-SID`. |
| `acl_rl_tat` | `ARRAY` | `u32 (slot * MAX_RULES + rule_idx)` | `u64 tat_ns` | 2 × 4.096 × 8 B = 64 KiB | State GCRA token bucket untuk `rate-limit` per rule. |
| `acl_frag_v4` | `LRU_HASH` | `{u32 src, dst; u16 id; u8 proto, slot}` | `{u8 action, pad[3]; u32 rule_idx; u64 exp_ns}` | 32k entri | Cache keputusan fragmen awal (`offset == 0`) untuk fragmen lanjutan. |
| `acl_devmap` / `cpumap` / `xskmap` | `DEVMAP_HASH` / `CPUMAP` / `XSKMAP` | `u32 target_id` | `u32 target` | 256 / CPU / 64 | Target aksi `REDIRECT` (`XDP_REDIRECT`). |
| `acl_stats` | `PERCPU_ARRAY` | `u32 rule_idx` | `struct lapis_acl_stats` | 4.096 × 32 B × NCPU | Counter `matched_packets`, `matched_bytes`, `rl_drops`, `last_hit_ns`. |
| `acl_log_tat` | `ARRAY` | `u32 rule_idx` | `u64 tat_ns` | 4.096 × 8 B = 32 KiB | Rate-limiter log per rule sebelum menulis ke `events` (`RINGBUF`). |

### 5.2 Layout `struct` C Inti (Stack-Safe via `PERCPU_ARRAY`)

Disimpan pada per-CPU scratch (`pctx_scratch` & `egress_scratch`, `bpf/maps.h:78-79`) agar ukuran stack tiap frame tetap jauh di bawah batas verifier `512 B`:

```c
struct lapis_pkt_meta {
    __u32 ifindex;
    __u8  dir;              /* 0 = ingress, 1 = egress */
    __u8  l3_proto;         /* 0 = other, 4 = IPv4, 6 = IPv6, 0x86 = ARP */
    __u8  l4_proto;
    __u8  is_frag;          /* IS_FRAG | NON_INITIAL | DF | MF */

    __u8  smac[6], dmac[6];
    __u16 ethertype;
    __u16 outer_vlan, inner_vlan;
    __u32 mpls_label;       /* label + TC + BoS */
    __u32 isid;             /* 802.1ah I-SID */

    __u32 src4, dst4;
    __u8  src6[16], dst6[16];
    __u8  dscp_ecn, ttl, ihl;
    __u16 pkt_len, ip_id;
    __u32 ipv6_flow_label;
    __u16 ipv6_ext_mask;    /* Hop-by-Hop, Routing, Frag, ESP, AH, DestOpts */

    __u16 sport, dport;
    __u8  tcp_flags;        /* SYN, ACK, FIN, RST, PSH, URG, ECE, CWR */
    __u8  tcp_doff;
    __u16 tcp_win;
    __u8  icmp_type, icmp_code;
    __u32 icmp_rest;

    /* Pre-resolved sets & groups (1x lookup per paket) */
    __u64 src_pfx_mask, dst_pfx_mask;
    __u64 sport_set_mask, dport_set_mask;
    __u64 proto_set_mask, icmp_set_mask, mac_set_mask;
    __u32 user_grp_id, dev_grp_id, app_grp_id;
    __u8  ct_state;         /* NEW | ESTABLISHED | RELATED | INVALID */
    __u16 l2_len, l3_off, l4_off, payload_off;
};

struct lapis_ace {
    __u32 rule_idx;
    __u32 seq;              /* urutan terkecil menang */
    __u64 sched_mask;       /* 0 = selalu aktif */

    __u64 src_pfx_req, dst_pfx_req;
    __u64 sport_set_req, dport_set_req;
    __u64 proto_set_req, icmp_set_req, mac_set_req;
    __u32 user_grp_req, dev_grp_req, app_grp_req;

    __u16 vlan_min, vlan_max;
    __u16 sport_min, sport_max, dport_min, dport_max;
    __u8  tcp_flags_val, tcp_flags_mask, tcp_flags_op; /* ALL | ANY | NONE */
    __u8  frag_req;         /* ANY | INITIAL | NON_INITIAL | DF */
    __u16 ipv6_ext_req;
    __u8  ttl_op, ttl_val, dscp_val, dscp_mask;
    __u8  ct_req;           /* 0 = stateless, 1 = established/related */

    /* Bounded payload match (RFC 9899) */
    __u8  pay_anchor;       /* L2 | L3 | L4 */
    __u8  pay_len;          /* 0 = off, maks 32 byte */
    __u16 pay_off;
    __u8  pay_pat[32];
    __u8  pay_mask[32];

    /* Action, policing & telemetry */
    __u8  action;           /* PERMIT_INSPECT, PERMIT_BYPASS, DROP, REJECT, REDIRECT */
    __u8  ddos_stage;       /* 0 = PRE_DDOS, 1 = POST_DDOS */
    __u8  log_mode;         /* 0 = none, 1 = ringbuf */
    __u8  rl_mode;          /* 0 = off, 1 = pps, 2 = bps */
    __u32 log_id;
    __u32 redirect_id;
    struct gcra_p rate_limit;
    __u8  remark_dscp;      /* 0xFF = tidak diubah */
};

struct lapis_acl_stats {
    __u64 matched_packets;
    __u64 matched_bytes;
    __u64 rl_drops;
    __u64 last_hit_ns;
};
```

### 5.3 Alur Eksekusi Paket (`lapis_in` & `lapis_egress`)
1. **Parsing Aman:**
   - Di `lapis_in` (`SEC("xdp.frags")`): gunakan `bpf_dynptr_from_xdp()` + `bpf_dynptr_slice()` (gaya `bpfilter`) dengan bounded loop untuk melewati VLAN/QinQ (maks 2 tag), MPLS (maks 4 label), IPv4 Options (`ihl * 4`), dan IPv6 Extension Headers (maks 6 header).
   - Di `lapis_egress` (`SEC("tcx/egress")` / `SEC("tc")`): panggil `bpf_skb_pull_data()` sebelum parsing header terenkapsulasi dan cek `skb->vlan_tci` untuk VLAN hardware offload.
2. **Pre-Lookup Sets & Conntrack:**
   - Isi `src_pfx_mask`/`dst_pfx_mask`, `sport_set_mask`/`dport_set_mask`, `proto_set_mask`, `icmp_set_mask`, `ep_group_*`, serta status koneksi dari `tcp_flow`/`udp_assoc` LAPIS atau `bpf_ct_lookup_tcp()`/`bpf_ct_lookup_udp()` (kernel `>= 5.18`).
   - Jika paket adalah fragmen lanjutan (`NON_INITIAL`), cek `acl_frag_v4` terlebih dahulu; jika fragmen pertama (`offset == 0`, `MF == 1`), simpan keputusannya ke `acl_frag_v4`.
3. **Stage ACL Pre-DDoS (`ddos_stage == 0`):**
   - Evaluasi `acl_tss_hash` pada tuple aktif + `acl_complex_rules`, pilih rule cocok dengan `seq` terkecil yang jadwalnya aktif di `acl_sched_map`.
   - Eksekusi `rate_limit`, catat `acl_stats`, dan kirim log ke `events` RingBuf jika lolos token bucket `acl_log_tat`.
   - `DROP` / `REJECT` langsung mengeksekusi verdict sebelum menyentuh state map DDoS. `PERMIT_BYPASS` langsung `XDP_PASS`. `PERMIT_INSPECT` meneruskan paket ke mesin Anti-DDoS & ML.
4. **Anti-DDoS & ML Shield (`S1–S7`):**
   - Berjalan normal (Tier 1 GCRA, SYN Challenge, Tier 2A Macro, Tier 2B `v5-PerSrc-LODA`).
5. **Stage ACL Post-DDoS & Egress (`ddos_stage == 1` / `lapis_egress`):**
   - Menjalankan aturan `POST_DDOS` atau aturan `EGRESS` (`remark_dscp`, `REDIRECT`, filter keluar, atau `default_action`).

---

## 6. Desain WebUI Kontrol + Grafana Hybrid

### 6.1 Pembagian Peran Monitoring
| Lapisan | Isi & Peran |
| :--- | :--- |
| **WebUI Native (Operational Cockpit, 1s live + aksi langsung)** | • **Command Center:** status engine, XDP mode (`drv`/`skb`), `pps` + `Mbps` (Outside & Inside), verdict ratio, Protected Service Probe SR%, Top Drop Reasons (DDoS vs ACL).<br>• **Live Threats & Active Attacks:** tabel IP di `Probation`/`Block`, LODA/CUSUM score, TTL, tombol 1-klik `Unblock`, `Permanent Block`, `Whitelist`.<br>• **ACL Hit Monitor:** hit counter & `last-hit` real-time per rule, indikator *unused rules*, stream log ACL rate-limited. |
| **Grafana + Prometheus (Deep Historical Analytics)** | • **Traffic & Flows (5m–30d):** throughput `bps`/`pps` multi-NIC, IPv4 vs IPv6, Ingress vs Egress.<br>• **DDoS & ML Internals:** state timeline, GCRA pool utilization %, HyperLogLog unique sources, distribusi skor LODA/CUSUM.<br>• **ACL & Kernel Internals:** Top-N hit ACL rules, `bpf_timer` overhead, per-CPU softirq skew, RingBuf drops, `nf_conntrack` usage. |

### 6.2 Struktur Kategori Konfigurasi WebUI (Ringkas, Tanpa Bloat)
1. **Network & Attachment:** Topology (`Inline`/`Host`/`Standby`), NIC (`Outside`/`Inside`), Hook (`XDP`/`TC`), Mode XDP (`auto`/`drv`/`skb`), Zone Addressing.
2. **Object Groups & Identities:** IPv4/IPv6 Prefix Sets, Port Sets, Protocol Sets, ICMPv4/v6 Type Sets, Aliases, Endpoint Groups (`User`/`Device`/`App` + RADIUS sync), Time-Range Schedules.
3. **Firewall / ACL Policies:** Multi-ACL per `(Interface, Direction, Hook)` atau Global, Priority/Sequence editor, Match L2/L3/L4/Payload, Actions (`PERMIT_INSPECT`/`PERMIT_BYPASS`/`DROP`/`REJECT`/`REDIRECT`/`RATE-LIMIT`/`REMARK`), Log toggle, Default Action.
4. **DDoS Protection & ML (v5):** Mode (`Observe`/`Enforce`), Presets (`Permissive`/`Balanced`/`Strict`), Fast-path flags, Per-vector budgets (`ARP/ICMP/TCP/UDP/DNS`), Global special pools, Reflection ports, `v5_mode`, `Rebaseline`.
5. **Access Safety & Admission:** Protected Services + Role, Per-Service TCP CPS, Management Plane Anti-Lockout (`SET management`), Bogon Allow-list (`SET allow`), Operational Timed Block.
6. **Change Management (Safe Commit):** `Stage -> Policy Diff -> Rule Conflict/Unused Check -> Timed Commit + Auto-Rollback Probe -> Revision Tree + Export/Import`.
7. **Integrations & System:** Grafana URL/Embed config, Alerting (`Webhook`/`Syslog`), RBAC (`Operator` vs `Observer`), BPF Map Memory Budget monitor.

### 6.3 Daftar Anti-Bloat (Sengaja Tidak Dimasukkan ke WebUI)
- **Collector/DB Plumbing ala FastNetMon:** `sFlow`, `NetFlow`, `psample`, `AF_PACKET`, `Kafka`, `ClickHouse`, `InfluxDB`, `Graphite`, `Redis`, `Traffic Buffer` (metrik ditangani oleh `lapis_exporter.py` → Prometheus → Grafana).
- **Router Mitigation Plumbing:** `BGP Peers`, `BMP`, `FlowSpec`, `Mikrotik`, `VyOS` (kecuali jika kelak LAPIS dijadikan BGP RTBH controller).
- **Enterprise L7 UTM Bloat:** `SSL Decryption`, `URL Filtering`, `App-ID`, `DLP`, `SD-WAN`, `IKEv2 VPN`, `WiFi Controller`, `LDAP/AD Sync`, `Theme Palette Editor`.

---

## 7. Audit Tahap 1 — Kesesuaian RFC & Analisis Gap Kode Eksisting

1. **Kelengkapan Terhadap RFC 8519, 9899, 10065:**
   - Memasukkan seluruh 6 `acl-type` resmi RFC 8519 + `device-global` binding RFC 9899 App. A.3.
   - Memperbaiki cakupan `defined-sets` RFC 9899 agar tepat memuat `icmpv4-type-sets`, `icmpv6-type-sets`, dan `aliases` (bukan sekadar MAC/IP/Port).
   - Memasukkan `isid-filter`, `vlan-filter` (`frame-type`), `tcp flags-bitmask`, `fragments`, `extension-header`, `payload-match`, `rate-limit`, dan `acl-complementary-actions`.
   - Memasukkan `endpoint-groups` (`user/device/application-group` + RADIUS `User-Access-Group-ID`) dan `effective-schedule` dari RFC 10065.
2. **Gap Terhadap Kode Eksisting (`bpf/`, `include/`):**
   - `cfg->acl[LAPIS_ACL_MAX]` (`include/lapis.h:128-138`) dan `ingress_multi` (`bpf/maps.h:112`) saat ini terbatas 32 aturan IPv4-only, drop-only, dievaluasi linear via `bpf_loop(32)` (`bpf/pktpath.h:509`), tanpa defined-sets, schedule, maupun statistik per-rule.
   - `lapis_egress` (`bpf/lapis.bpf.c:109`) saat ini hanya menjalankan `pk_reverse()` untuk observer DDoS dan belum memanggil `bpf_skb_pull_data()` atau menjalankan Egress ACL.

---

## 8. Audit Tahap 2 (Final Audit) — Keamanan, Verifier & Edge Cases

| Celah / Risiko Teknis | Status | Mitigasi Terverifikasi dalam Rancangan |
| :--- | :--- | :--- |
| **1. Bypass DDoS via ACL `ACCEPT`** | **CLOSED** | Pemisahan eksplisit `PERMIT_INSPECT` (lanjut ke DDoS/ML) vs `PERMIT_BYPASS` (whitelist khusus). |
| **2. Fragmentation Bypass (Offset > 0)** | **CLOSED** | `fragment-type` match (RFC 9899) + cache verdict fragmen awal di `acl_frag_v4` (`LRU_HASH`). |
| **3. Stateful Bypass (Spoofed TCP ACK)** | **CLOSED** | Integrasi `tcp_flow`/`udp_assoc` dan/atau `bpf_ct_lookup_tcp/udp()` kfunc (tidak memakai flag ACK saja). |
| **4. Race Condition Saat Update Rule** | **CLOSED** | 2-Slot Atomic Bank (`slot 0` vs `slot 1`) yang dikendalikan oleh `tx_ctrl` + auto-rollback probe. |
| **5. LPM Trie Melanggar Urutan Sequence** | **CLOSED** | Tuple Space Search (`acl_tss_hash`) + `min(seq)` selection, bukan LPM tunggal sebagai penentu final rule. |
| **6. Header Berlapis & IP Options** | **CLOSED** | Dynamic `ip->ihl * 4` + bounded loops untuk QinQ (max 2), MPLS (max 4), dan IPv6 Ext Headers (max 6). |
| **7. Non-Linear `sk_buff` & `xdp.frags` + VLAN Offload** | **CLOSED** | `bpf_dynptr_from_xdp()`/`bpf_dynptr_slice()` di XDP; `bpf_skb_pull_data()` + `skb->vlan_tci` di TC. |
| **8. Verifier Stack < 512B & Instruction Limit** | **CLOSED** | `lapis_pkt_meta` diletakkan di `PERCPU_ARRAY` (`pctx_scratch`/`egress_scratch`), loop dibatasi ketat, TSS $O(1)$ + `BLOOM_FILTER`. |
| **9. Map Exhaustion & RingBuf Log Flooding** | **CLOSED** | `LRU_HASH` (`BPF_F_NO_COMMON_LRU`) untuk state dinamis + GCRA `acl_log_tat` per rule sebelum menulis ke `events`. |
| **10. Persistence, Crash Recovery & Hook Conflict** | **CLOSED** | Pinning di `/sys/fs/bpf/lapis/`, `bpf_link` untuk mengunci XDP/TC dari gangguan `tc`/`NetworkManager`, dan `schema_hash` check saat startup. |
| **11. Wall-Clock Schedule di Kernel** | **CLOSED** | Evaluasi kalender/timezone/RRULE RFC 10065 dijalankan di user-space daemon dan dipush sebagai `u64` bitmask ke `acl_sched_map`. |

---

## 9. Saran Urutan Implementasi Bertahap

1. **Tahap 1 (Dataplane Core):** Definisikan `include/lapis_acl.h`, perbarui map di `bpf/maps.h` (`slot 0/1`, `set_lpm_*`, `set_port_bmp`, `acl_tss_hash`, `acl_stats`), bangun parser `dynptr` + evaluator Pre/Post-DDoS di `lapis_in` dan Egress ACL di `lapis_egress`, verifikasi lolos verifier `clang -mcpu=v3` & `loader --load-only`.
2. **Tahap 2 (Control Plane & Telemetry):** Buat rule compiler (TSS + Defined Sets + Aliases + Schedule daemon) di `user/`, integrasikan ke 2-slot commit/rollback, dan ekspor `acl_stats` + RingBuf log ke `lapis_exporter.py` + Grafana.
3. **Tahap 3 (WebUI & Integrasi):** Tambahkan editor **ACL Policies** & **Object Groups**, kolom Hit/Last-Hit real-time, expose fitur backend tersembunyi (`management`, `allow`, `refl-port`, `tcp-cps`, `v5-rebaseline`), dan aktifkan tab **Analytics (Grafana Hybrid)**.

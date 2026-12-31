# LAPIS access control list architecture

**Document Type:** Reference
**ABI Target:** LAPIS 0.x

This document specifies the implemented Access Control List (ACL) subsystem in LAPIS 0.x (`LAPIS_SCHEMA_VERSION == 1`). The subsystem delivers [RFC8519], [RFC9899], and [RFC10065] policy semantics across the eBPF dataplane and userspace control plane, using Tuple Space Search (TSS) with 64-bit bitmap intersection, dual-bank atomic A/B updates, and fail-closed fragment handling.

> The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown here.

For the broader packet pipeline, DDoS mitigation stages, and host topology model, see the [LAPIS 0.x Architecture Specification](architecture_spec.md). For the daemon lifecycle, configuration transactions, and commit-confirm mechanics, see the [LAPIS Control Plane Architecture](control_plane.md). For operator commands and HTTP endpoints that manage ACL policies, see the [CLI and API Reference](../reference/cli_and_api.md) and the [Reference Index](../reference/README.md).

## Architectural overview

The LAPIS ACL engine splits policy processing between a userspace compiler pipeline (`src/daemon/acl/`) and an eBPF dataplane (`src/bpf/acl/`). The dataplane never parses raw JSON rules or iterates linearly over unbounded rule tables. Instead, userspace compiles declarative policies into fixed-width structs, LPM tries, 64-bit set bitmaps, and TSS hash tables, then stages them into the inactive bank of a 2-slot (`LAPIS_BUNDLE_SLOTS = 2`) A/B buffer before flipping the active slot atomically.

```text
Userspace control plane (src/daemon/acl/)
  Policy JSON + Legacy cfg->acl[32]
    -> acl_validate.c   (schema, stage invariants, anti-lockout, shadow analysis)
    -> acl_compiler.c   (flattening, LPM propagation, TSS/Complex split, GCRA math)
    -> acl_map_writer.c (mmap bmp_pool/meters, HWM scrub, inactive-slot stage, bind flip)
    -> acl_dynamic.c    (1s tick: UTC schedules, async FQDN LPM swap, RADIUS/CoA endpoints)

eBPF dataplane (src/bpf/acl/ + src/bpf/policy/pipeline.h + src/bpf/lapis.bpf.c)
  XDP Ingress (SEC("xdp.frags"))
    -> parse.h (unified dynptr L2-L4 + MPLS + PBB + IPv6 ext headers + frag flags)
    -> Stage 0: PRE_DDOS  (before DDoS window_enter / pk_offered / v5_observe_fwd)
    -> DDoS Mitigation & Conntrack Pipeline
    -> Stage 1: POST_DDOS (on XDP_PASS exits when LAPIS_META_F_HAS_POST is set)

  TC Egress (SEC("tcx/egress") and SEC("tc"))
    -> parse.h (unified skb dynptr + VLAN offload + L2-L4 + frag flags)
    -> Stage 1: Egress ACL (before TOPOLOGY_HOST / outside_if / host_local_v4 filters)
    -> Reverse-path conntrack observation
```

### binary schema contract and clock domains

All shared ACL structures live in `include/lapis/acl.h` and `include/lapis/types.h`. Every shared structure uses explicit padding fields and compile-time `_Static_assert` checks compiled under `-Wall -Wextra -Werror` (`include/lapis/acl.h` structures are designed to be `-Wpadded`-clean while `include/lapis/types.h` is excluded via `#pragma`) so BPF and userspace binaries agree on exact byte layouts and alignment.

- **Schema identifier:** `LAPIS_SCHEMA_VERSION == 1`, `LAPIS_SCHEMA_HASH`, build profile `LAPIS_BUILD_PROFILE = "v5"`, pin base `LAPIS_PIN_BASE = "/sys/fs/bpf/lapis"`, and release version `LAPIS_VERSION_STR = "0.1.0"`.
- **Schema hash:** `LAPIS_SCHEMA_HASH` computes a non-commutative FNV-1a-style compile-time hash over core and ACL struct sizes, `METER_POOL_TOTAL`, `LAPIS_VERDICT_TOTAL_ENTRIES`, the ACL marker `0x61636c34ULL`, and `LAPIS_SCHEMA_VERSION`. The daemon MUST refuse to attach to pinned maps whose `lapis_runtime_meta` (40 B) reports a mismatched ABI or schema hash.
- **Clock domains:** All eBPF dataplane timestamps, fragment cache expirations, endpoint TTLs, and GCRA meter timestamps MUST use `CLOCK_BOOTTIME` (`L_NOW() = bpf_ktime_get_boot_ns()`). Userspace scheduler and resolver timers in `acl_compiler.c` and `acl_dynamic.c` use `CLOCK_MONOTONIC` (`clock_gettime(CLOCK_MONOTONIC, ...)`), while schedule wall-clock matching uses UTC calendar time.
- **Observability integration:** ACL audit logs share the 8 B `lapis_ev_hdr` prefix with `lapis_event` (296 B) inside the `events` ring buffer using event type `EV_ACL_LOG = 6`. Enforced and observed ACL drops increment the global `W_DROP_ACL` verdict counter in `enum why`.

## Shared data structures

All structs in `include/lapis/acl.h` use explicit padding and fixed-width kernel integer types. Multi-byte network fields inside match keys and packet metadata preserve network byte order where indexed against packet headers or LPM tries, while counters, sequence numbers, and bitmasks use host byte order.

| Struct | Size (B) | Alignment (B) | Role |
| :--- | :--- | :--- | :--- |
| `struct lapis_acl_bind_key` | 8 | 4 | Attachment lookup key: `slot`, `dir`, `hook`, `stage`, `ifindex` |
| `struct lapis_acl_bind` | 16 | 4 | Attachment descriptor: `acl_id`, `tuple_off`, `ntuples`, `complex_off`, `ncomplex`, `def_act`, `frag_miss_act`, `flags` |
| `struct lapis_acl_lpm_v4_key` | 8 | 4 | IPv4 LPM trie key: `prefixlen`, `ip4` |
| `struct lapis_acl_lpm_v6_key` | 20 | 4 | IPv6 LPM trie key: `prefixlen`, `ip6[16]` |
| `struct lapis_acl_ep_val` | 24 | 8 | Endpoint identity value: `user_grp_mask`, `dev_grp_mask`, `exp_ns` |
| `struct lapis_acl_aux_key` | 24 | 4 | Unified auxiliary lookup key: `slot`, `kind`, `l3_proto`, `l4_proto`, `port`, `data[16]` |
| `struct lapis_acl_aux_val` | 24 | 8 | Unified auxiliary lookup value: `mask0`, `mask1`, `exp_ns` |
| `struct lapis_acl_frag_key` | 44 | 4 | Fragment cache key: `dir_slot_stage`, `l3_proto`, `l4_proto`, `l2_tag_hash`, `ifindex`, `ip_id`, `src[16]`, `dst[16]` |
| `struct lapis_frag_val` | 32 | 8 | Cached first-fragment verdict: `gen_id`, `exp_ns`, `rule_idx`, `redirect_id`, `action`, `remark_dscp`, `ddos_stage`, `rl_mode`, `seq` |
| `struct lapis_acl_stats` | 32 | 8 | Per-CPU rule counters: `matched_packets`, `matched_bytes`, `rl_drops`, `last_hit_ns` |
| `struct lapis_acl_tuple_def` | 72 | 8 | TSS tuple definition: `acl_id`, `tuple_id`, `field_mask`, and 7 single-bit canonical set/group masks |
| `struct lapis_acl_tss_key` | 72 | 8 | TSS hash lookup key: `acl_id`, `tuple_id`, 7 masked set/group values, `ethertype`, `outer_vlan`, `l3_proto`, `l4_proto` |
| `struct lapis_acl_log_event` | 96 | 8 | Ring-buffer audit record (`EV_ACL_LOG = 6`) carrying full 5-tuple, L2/L3 metadata, rule identity, `enforced`, and `rl_exceeded` |
| `struct lapis_acl_meters` | 128 | 64 | Cache-line-isolated GCRA state: cache line 0 for rule rate limiting (`rl_tat_ns`, `rl_T_ns`, `rl_tau_ns`), cache line 1 for log throttling (`log_tat_ns`) |
| `struct lapis_ace_ext` | 168 | 8 | Extended match descriptor gated by 24 `LAPIS_EXT_F_*` flags (VLAN/QoS/PBB/MPLS, L3 ranges, TCP options, ICMPv4/v6 codes, DSCP/ECN) |
| `struct lapis_pkt_meta` | 232 | 8 | Per-packet parsed metadata: `vlan_tpid`, 32-bit `pkt_len`, 32-bit `ip_id`, `meta_flags`, 13 pre-resolved `__u64` set/group bitmasks, `eq_class_id`, `tcp_ack` |
| `struct lapis_ace` | 256 | 8 | Compiled Access Control Entry: 13 `__u64` `*_req` masks, 16 B `struct gcra_p rate_limit`, native L2/L3/L4 fields, `frag_mask`, `match_flags`, `op_flags`, `pay_pat[32]`, `pay_mask[32]` |

### Capacity limits and operational constants

`include/lapis/acl.h` defines compile-time bounds that keep eBPF verifier complexity bounded across all Linux kernels supporting [RFC9669] eBPF instructions:

- **Policy capacity:** `LAPIS_ACL_MAX_RULES = 4096`, `LAPIS_ACL_MAX_BINDS = 512`, `LAPIS_ACL_MAX_TUPLES = 256` (`16` per attachment), `LAPIS_ACL_MAX_COMPLEX = 256` (`32` per attachment), `LAPIS_ACL_MAX_EXT = 1024`, `LAPIS_ACL_MAX_REDIRECT = 64`.
- **Prefix and identity capacity:** `LAPIS_ACL_MAX_LPM_V4 = 65536`, `LAPIS_ACL_MAX_LPM_V6 = 65536`, `LAPIS_ACL_MAX_EP_V4 = 16384`, `LAPIS_ACL_MAX_EP_V6 = 8192`, `LAPIS_ACL_MAX_AUX = 8192`.
- **Fragment and payload bounds:** `LAPIS_ACL_MAX_FRAG_CACHE = 32768`, `LAPIS_ACL_FRAG_TTL_NS = 5 s`, `LAPIS_ACL_V6_EXT_MAX = 6` extension headers, `LAPIS_ACL_PAY_OFF_MAX = 4096` B, `LAPIS_ACL_PAY_LEN_MAX = 32` B, `LAPIS_ACL_REJECT_QUOTE_MAX = 1232` B.
- **Metering and rate-limit constants:** `LAPIS_ACL_RL_BPS_SHIFT = 12` (Q12 fixed-point nanoseconds per byte), `LAPIS_ACL_REDIRECT_INGRESS_F = 0x80000000U`, `LAPIS_ACL_LOG_INTERVAL_NS = 100 ms` (10 logs/s per rule, `tau = 900 ms` / burst 10 events), `LAPIS_ACL_REJECT_GLOB_T_NS = 1 ms` (1,000 pps, `tau = 199 ms` / burst 200 packets), and `LAPIS_ACL_REJECT_SRC_T_NS = 50 ms` (20 pps per source bucket, `tau = 450 ms` / burst 10 packets; ITU-T I.371 $\tau = (B - 1) T$).

## eBPF map inventory

`src/bpf/maps.h` declares 15 active ACL maps enabled in default builds and 2 compile-gated XDP maps disabled by default. Dual-bank maps either use `BPF_MAP_TYPE_ARRAY_OF_MAPS` with 2 outer slots or partition a flat array into two contiguous banks of equal stride.

| Map name | BPF map type | Key -> Value (B) | Max entries | Banked | Purpose |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `acl_bind_map` | `HASH` | `8 -> 16` | `512` | Keyed by `slot` | Binds `(slot, dir, hook, stage, ifindex)` to an attachment |
| `acl_bmp_pool` | `ARRAY` (`MMAPABLE`) | `4 -> 8` | `132,610` (`2 * 66,305`) | 2 banks | Port, protocol, ICMP wildcard-code bitmaps, and `active_sched_mask` |
| `acl_lpm_v4_slots` | `ARRAY_OF_MAPS` -> `LPM_TRIE` | `8 -> 8` | `65,536` / slot | 2 slots | IPv4 prefix-set bitmasks (`BPF_F_NO_PREALLOC`) |
| `acl_lpm_v6_slots` | `ARRAY_OF_MAPS` -> `LPM_TRIE` | `20 -> 8` | `65,536` / slot | 2 slots | IPv6 prefix-set bitmasks (`BPF_F_NO_PREALLOC`) |
| `acl_tuples` | `ARRAY` | `4 -> 72` | `512` (`2 * 256`) | 2 banks | Per-attachment TSS tuple definitions |
| `acl_tss_slots` | `ARRAY_OF_MAPS` -> `HASH` | `72 -> 256` | `4,096` / slot | 2 slots | Exact-match TSS rule table |
| `acl_complex_rules` | `ARRAY` | `4 -> 256` | `512` (`2 * 256`) | 2 banks | Linear fallback rules (ranges, multi-bit sets, `frag=lf`, collisions) |
| `acl_ext_match` | `ARRAY` | `4 -> 168` | `2,048` (`2 * 1,024`) | 2 banks | Extended match descriptors referenced by `lapis_ace.ext_idx` |
| `acl_frag_cache` | `LRU_HASH` (`NO_COMMON_LRU`) | `44 -> 32` | `32,768` | Keyed by `dir_slot_stage` | Per-CPU-partitioned cache of first-fragment ACL verdicts |
| `acl_meters` | `ARRAY` (`MMAPABLE`) | `4 -> 128` | `9,217` | Mixed | `[0..8191]` 2-slot rule meters; `[8192..9216]` cross-slot `REJECT` limiters |
| `acl_stats` | `PERCPU_ARRAY` | `4 -> 32` | `8,192` (`2 * 4,096`) | 2 banks | Lock-free per-rule hit, byte, drop, and timestamp counters |
| `acl_ep_v4_slots` | `ARRAY_OF_MAPS` -> `LPM_TRIE` | `8 -> 24` | `16,384` / slot | 2 slots | IPv4 endpoint user-group and device-group masks with TTL |
| `acl_ep_v6_slots` | `ARRAY_OF_MAPS` -> `LPM_TRIE` | `20 -> 24` | `8,192` / slot | 2 slots | IPv6 endpoint user-group and device-group masks with TTL |
| `acl_aux_hash` | `HASH` (`NO_PREALLOC`) | `24 -> 24` | `8,192` | Keyed by `slot` | Multiplexed MAC sets, endpoint app profiles, and ICMP `(type, code)` |
| `acl_devmap` | `DEVMAP_HASH` | `4 -> 4` | `64` | Ref-counted | Target interface index table for XDP `REDIRECT` |

### Compile-gated XDP maps

Two additional XDP redirection maps exist in `src/bpf/maps.h` and remain disabled unless explicitly enabled at build time:

- `acl_cpumap`: `BPF_MAP_TYPE_CPUMAP` (`4 -> sizeof(struct bpf_cpumap_val)`, `128` entries), gated by `#if CONFIG_LAPIS_ACL_XDP_CPUMAP` (default `0`).
- `acl_xskmap`: `BPF_MAP_TYPE_XSKMAP` (`4 -> 4`, `128` entries), gated by `#if CONFIG_LAPIS_ACL_XDP_XSKMAP` (default `0`).

### Partitioned map layouts

Three active maps use fixed internal index layouts shared between `src/bpf/acl/` and `src/daemon/acl/acl_map_writer.c`:

- **`acl_bmp_pool` (`2 * 66,305` `u64` entries, ~1.01 MiB):** Each slot occupies a stride of `66,305` entries: `[0..65535]` holds port-set bitmasks indexed by L4 port, `[65536..65791]` holds protocol-set bitmasks indexed by IP protocol, `[65792..66047]` holds ICMPv4 wildcard-code masks, `[66048..66303]` holds ICMPv6 wildcard-code masks, and `[66304]` (`SCHED_OFF`) holds the 64-bit `active_sched_mask`.
- **`acl_meters` (`9,217` cache-line-aligned entries, ~1.13 MiB):** Entries `[0..4095]` serve slot 0 rules and `[4096..8191]` serve slot 1 rules; the writer scrubs the inactive bank during staging. Entry `[8192]` holds the cross-slot global `REJECT` GCRA limiter, and entries `[8193..9216]` hold 1,024 cross-slot per-source `REJECT` GCRA buckets. The tail `[8192..9216]` is NEVER scrubbed during policy reloads so active `REJECT` rate limits remain continuous across A/B swaps.
- **`acl_aux_hash` (`8,192` entries):** Multiplexes three key kinds via `lapis_acl_aux_key.kind`: `LAPIS_AUX_MAC_SET = 1` (6-byte Ethernet MAC to source/destination MAC-set masks), `LAPIS_AUX_EP_APP = 2` (endpoint address, L3/L4 protocol, and port to application-group masks), and `LAPIS_AUX_ICMP_TC = 3` (L3 protocol, ICMP type, and ICMP code to exact ICMP-set masks).

## Pipeline execution stages

The ACL engine executes at three hook points across `src/bpf/lapis.bpf.c` and `src/bpf/policy/pipeline.h`. All three hooks share the same rule evaluation core in `src/bpf/acl/eval.h` while enforcing stage-specific invariants.

### Stage 0: `PRE_DDOS` on XDP ingress

`lapis_in` (`SEC("xdp.frags")`) runs `PRE_DDOS` (`dir=0, hook=0, stage=0`) on both `outside_if` and inline `inside_if` **before** the non-IPv4 early return and **before** `window_enter`, `pk_offered`, and `v5_observe_fwd`. This placement enforces strict Pre-Action Invariance: traffic dropped or bypassed by `PRE_DDOS` NEVER pollutes DDoS rate estimators, SYN-cookie triggers, or behavioral telemetry.

`PRE_DDOS` applies specific `def_act` and verdict rules:

- **`def_act` semantics:** When no rule matches an attached `PRE_DDOS` policy, the evaluator honors operator-configured `DROP`, `REJECT`, or `PERMIT_INSPECT`. The compiler and validator MUST reject `PERMIT_BYPASS` as `def_act` on `stage=0`. As a defense-in-depth runtime guard, the dataplane downgrades any unset or `PERMIT_BYPASS` `def_act` or `frag_miss_act` on `stage=0` to `PERMIT_INSPECT` so unmatched packets always enter DDoS inspection rather than bypassing it.
- **`PERMIT_BYPASS` under `F_ENFORCE`:** An explicit rule match with `PERMIT_BYPASS` remarks DSCP if configured, preserves inline `inside_if` reverse-path observation (`pk_reverse` and `observe_ipv6_inline`), and immediately returns `XDP_PASS`.
- **`REDIRECT` under `F_ENFORCE`:** XDP redirects strictly through `acl_devmap`. If `LAPIS_ACL_REDIRECT_INGRESS_F` (bit 31) is set or the target interface is absent from `acl_devmap`, the dataplane fails closed with `XDP_DROP`.
- **Observe mode:** When `F_ENFORCE` is clear, `DROP` and `REJECT` increment `W_DROP_ACL`, emit an `EV_ACL_LOG` event with `enforced=0`, and allow the packet to continue through the pipeline.

### Stage 1: `POST_DDOS` on XDP ingress

When an attachment exists for `(slot, dir=0, hook=0, stage=1, ifindex)`, the ingress path sets `LAPIS_META_F_HAS_POST` in `lapis_pkt_meta.meta_flags`. Every `XDP_PASS` exit from the DDoS pipeline invokes `acl_post_ddos_verdict()`, which refreshes native conntrack state (reflecting connections just established or updated by the pipeline) and evaluates the `POST_DDOS` ruleset.

Under `F_ENFORCE`, `POST_DDOS` applies the final `def_act`, remarks DSCP, drops on `DROP`, redirects via `acl_devmap`, or synthesizes an RFC-compliant response on `REJECT`. For non-TCP `REJECT` responses, `acl_reject_response_source_ok()` verifies that the packet's destination IP is a valid local interface address before transmitting an ICMP error; if the check fails, the packet falls back to `XDP_DROP`.

### Egress ACL on `tcx/egress` and `tc`

Egress policy enforcement (`dir=1, hook=1, stage=1`) runs in both `lapis_egress` (`SEC("tcx/egress")`) and the legacy `lapis_egress_tc` (`SEC("tc")`) attachment via `run_egress_acl_and_observe()`. The hook executes **before** `TOPOLOGY_HOST`, `outside_if`, and `host_local_v4` filters so both `TOPOLOGY_HOST` and `TOPOLOGY_INLINE` deployments enforce egress ACLs consistently.

- **Hook return codes:** `lapis_egress` maps verdicts to `TCX_NEXT (-1)`, `TCX_DROP (2)`, and `TCX_REDIRECT (7)`. `lapis_egress_tc` maps verdicts to `TC_ACT_PIPE`, `TC_ACT_SHOT`, and `TC_ACT_REDIRECT`.
- **`REJECT` downgrade:** On TC egress, `REJECT` is downgraded to `DROP` **before** emitting `EV_ACL_LOG` so audit records accurately reflect the enforced action without attempting TX-side ICMP/RST synthesis.
- **Egress `REDIRECT` and loop prevention:** TC egress redirects through `bpf_redirect(target_ifindex, rflags)` where bit 31 (`LAPIS_ACL_REDIRECT_INGRESS_F`) enables `BPF_F_INGRESS`. Redirecting a packet back onto the same egress interface without `BPF_F_INGRESS` is rejected at compile time with `E_ACL_REDIRECT_LOOP` and blocked at runtime as a fail-closed drop.

## Packet parsing, evaluation, and dataplane actions

### Unified dynptr parser

`src/bpf/acl/parse.h` implements a single packet parser shared across XDP (`bpf_dynptr_from_xdp`), TC (`bpf_dynptr_from_skb`), and userspace host-emulation tests. Before parsing begins, the parser explicitly zeroes `x->acl_meta` (`struct lapis_pkt_meta`, 232 B) to guarantee deterministic match keys.

- **L2 encapsulation:** Parses Ethernet, 802.1Q/802.1ad VLAN and QinQ tags (reading hardware-offloaded `skb->vlan_present`, `vlan_tci`, and `vlan_proto` on TC, and rejecting frames with 3 or more VLAN tags), Provider Backbone Bridging (PBB, EtherType `0x88E7`, extracting the 24-bit I-SID while retaining the outer B-MAC), and MPLS (`0x8847` and `0x8848`, up to 4 label stack entries with strict inner IPv4/IPv6 header bounds checks).
- **IPv4 validation:** Enforces `ihl >= 5` and packet bounds, rejects the reserved evil bit (`0x8000`), rejects packets carrying both DF and fragment bits/offset, rejects non-8-byte-aligned trailing length when MF is set, and flags tiny or overlapping fragments (`TINY`) per [RFC1858] and [RFC3128].
- **IPv6 validation:** Walks up to `LAPIS_ACL_V6_EXT_MAX` (6) extension headers inside a bounded `bpf_loop`. Rejects Routing Header Type 0 per [RFC5095], rejects duplicate extension headers (allowing at most 2 Destination Options headers per [RFC8200]), rejects Hop-by-Hop headers outside the initial position, flags split-header fragments (`SPLIT`) per [RFC7112], and normalizes atomic fragments per [RFC6946].

### Pre-lookups, fragment security, and bitmap-intersection evaluation

Before rule matching, `src/bpf/acl/eval.h` populates all 13 `__u64` set and group bitmasks inside `lapis_pkt_meta`:

1. **Prefix and port/protocol bitmaps:** Queries `acl_lpm_v4_slots[slot]` or `acl_lpm_v6_slots[slot]` for source and destination prefix-set masks, and reads `acl_bmp_pool` for port, protocol, ICMP wildcard-code, and `active_sched_mask`.
2. **Endpoint identity and lazy expiry:** Queries `acl_ep_v4_slots[slot]` or `acl_ep_v6_slots[slot]` for `user_grp_mask` and `dev_grp_mask`. If a matched `/32` or `/128` dynamic entry has `exp_ns > 0` and `now >= exp_ns`, the dataplane lazily deletes the expired host entry and retries the LPM lookup so stale host entries NEVER shadow active parent prefixes.
3. **Auxiliary hash and native conntrack:** Queries `acl_aux_hash` for MAC sets (`LAPIS_AUX_MAC_SET`), direction-aware endpoint application groups (`LAPIS_AUX_EP_APP`), and exact ICMP `(type, code)` masks (`LAPIS_AUX_ICMP_TC`). Derives conntrack state (`NEW`, `ESTABLISHED`, `RELATED`, `INVALID`) directly from native LAPIS flow maps (`tcp_flow`, `tcp_hs`, `udp_assoc`, `udp_server`, `udp_quote`, `icmp_echo`, and `ipv6_tx`).

Fragment handling follows a strict security order:

1. **Mandatory malformed-fragment drop:** Any packet flagged with `TINY` or `SPLIT` MUST drop fail-closed **before** consulting `acl_frag_cache`, per [RFC5722] and [RFC7112].
2. **Trailing fragments (`LF`):** Evaluates explicit `frag=lf` complex rules first. If no explicit rule matches, looks up `acl_frag_cache`, verifying both `gen_id` and `exp_ns`. On a cache hit, the dataplane runs `acl_apply_meter_and_log()` against the cached `rule_idx` and enforces the cached verdict; on a miss, it enforces `frag_miss_act`.
3. **First fragments (`FF`):** Evaluates the full policy normally and writes the resulting verdict into `acl_frag_cache` with a 5-second TTL (`LAPIS_ACL_FRAG_TTL_NS`), downgrading cached `REJECT` verdicts to `DROP` per [RFC4443] Section 2.4(e) so subsequent fragments never trigger additional ICMP errors.

Rule matching runs a deterministic two-pass search where the **smallest `seq` wins**:

- **Pass 1 (TSS):** Iterates up to `ntuples` (`<= 16`) definitions in `acl_tuples` via `bpf_loop`. For each tuple, intersects the packet's pre-resolved masks with the tuple's 7 single-bit canonical masks to construct `lapis_acl_tss_key` (72 B) and performs an $O(1)$ lookup in `acl_tss_slots[slot]`.
- **Pass 2 (Complex fallback):** Iterates up to `ncomplex` (`<= 32`) entries in `acl_complex_rules` via `bpf_loop` for rules that cannot fit a single-bit TSS key (multi-bit set intersections, ranges, `frag=lf`, or TSS hash collisions).
- **Per-rule verification:** Candidate ACEs from both passes execute `acl_match_ace()` (13 `__u64` bitwise-AND set/group checks plus native L2/L3/L4 fields and `active_sched_mask`), `acl_match_ext()` (24 `LAPIS_EXT_F_*` checks against `acl_ext_match`), and `acl_match_payload_xdp()` / `acl_match_payload_skb()` (32 B bounded dynptr slice/read supporting `match`, `not`, and `any` semantics).

### Dataplane actions, metering, and reject synthesis

`src/bpf/acl/actions.h` implements side-effect actions once a winning rule is selected:

- **GCRA metering and log throttling:** Per-rule rate limiting supports PPS (nanoseconds per packet via `gcra_cas()` with ITU-T I.371 $\tau = (B - 1) T$) and BPS (Q12 fixed-point nanoseconds per byte via `gcra_cas_after()` with RFC 2697 CBS strict check-after-add to prevent `+1 MTU` burst overshoot) using atomic CAS updates on cache line 0 of `acl_meters[meter_idx]`. Audit logging uses an independent GCRA bucket on cache line 1 (`100 ms` interval, `900 ms` burst) to prevent log floods without contending with data-plane rate limiting.
- **DSCP remarking:** `acl_remark_dscp_xdp()` and `acl_remark_dscp_skb()` update the 6-bit DSCP field while preserving the 2-bit ECN field, recompute the IPv4 header checksum incrementally per [RFC1624], and always perform an explicit `bpf_dynptr_write()` writeback for non-linear or cloned buffers.
- **XDP `REJECT` synthesis:** `acl_build_reject_xdp()` synthesizes [RFC9293] TCP RST packets, [RFC792]/[RFC1812] ICMPv4 Type 3 Code 13 (Administratively Prohibited), or [RFC4443] ICMPv6 Type 1 Code 1 (Administratively Prohibited, quoting up to `1,232` B). It preserves existing VLAN tags, pads Ethernet frames to the 60 B minimum, enforces strict anti-amplification guards (ignoring broadcasts, multicasts, fragments, and existing ICMP errors), and checks the seeded per-source bucket in `acl_meters[8193..9216]` **before** the global bucket in `acl_meters[8192]` so a single abusive source cannot exhaust the global `REJECT` budget. Any failure falls back to `XDP_DROP`.

## Control-plane compilation, validation, and atomic updates

### Validation and static analysis (`acl_validate.c`)

Before compilation, `acl_validate_policy_rules()` enforces structural and semantic invariants:

- Verifies attachment `(dir, hook, stage)` combinations (`ingress` requires `XDP`, `egress` requires `TC` + `POST_DDOS`), rejects `permit-bypass` as `def_act` on `stage=0` (`PRE_DDOS`), validates schedule bounds (max 64 schedules), validates DSCP/port/VLAN/I-SID ranges, and checks cross-field dependencies (such as ICMPv4 vs. ICMPv6 address family consistency).
- `acl_validate_antilockout()` MUST verify that the compiled policy does not block management traffic protecting `cfg->mgmt`, `gateway_ip`, ingress `protected_ip`, or active commit-confirm peers tracked by `g_confirm_guard`.
- `acl_analyze_to_json()` provides static diagnostics for operators, flagging `missing_acl`, `intra_acl_shadowing`, `inter_acl_shadowing`, `ref_empty_set`, and `frag_dns_conflict`.

### Policy compiler (`acl_compiler.c`)

`acl_compiler.c` transforms validated JSON policies and legacy rules into a self-contained `struct lapis_acl_compiled`:

1. **Set and identity compilation:** Compiles defined prefix, port, protocol, MAC, ICMP, and endpoint sets, and reserves prefix-set bit positions for dynamic FQDN sets before rule lowering.
2. **Attachment flattening:** Merges interface-bound ACLs and device-global attachments according to the configured merge order (`interface-first` by default, or `global-first`), assigning each rule a deterministic 64-bit `flat_seq`. The first non-zero attachment default action in that order wins. In interface-first mode, the interface default takes precedence over the device-global default. Legacy `cfg->acl[32]` entries are adapted with `seq = 900000 + i` so modern policies take precedence unless explicitly ordered after them.
3. **Negation expansion and I-SID strictness:** Expands `vlan_neq` and `isid_neq` into equivalent positive rules. When an expanded rule carries a rate limit, all expanded siblings share one `rule_idx` via `expand_group` so they share a single `acl_meters` entry. By default, PBB I-SID matching enforces strict [RFC9899] range `0..65535`; setting `non_strict_rfc9899_isid` widens the accepted range to the full 24-bit `0..0xFFFFFF` space.
4. **TSS partitioning and LPM propagation:** Places eligible rules with single-bit canonical set requirements into `acl_tuples` and `acl_tss_slots`, spilling multi-bit rules, range matches, `frag=lf` rules, and TSS key collisions into `acl_complex_rules`. Computes GCRA Q12 bps and nanosecond pps parameters (capping burst duration at `3,600` seconds). Propagates prefix-inclusion bitmasks across overlapping CIDRs in `lpm_v4`, `lpm_v6`, `ep_v4`, and `ep_v6` so a single longest-prefix match returns the union of all enclosing prefix sets.

### Atomic A/B map writer (`acl_map_writer.c`)

`acl_map_writer.c` manages file descriptors for all 15 active ACL maps and `mmap`s `acl_bmp_pool` and `acl_meters` for zero-syscall staging.

1. **High-watermark scrubbing:** The writer tracks per-slot high-watermarks (`slot_*_hwm`), initialized to maximum map capacities on daemon startup to guarantee clean crash recovery. Before staging a new plan, it scrubs only the previously populated range of the inactive bank (`slot_next = active_slot ^ 1`).
2. **Ordered staging:** Writes LPM tries, endpoint tries, auxiliary hashes, TSS tables, complex rules, extended matches, `acl_bmp_pool`, and `acl_meters` into `slot_next`. Bulk `memcpy` into `acl_bmp_pool` explicitly excludes `SCHED_OFF` (`66304`), which is updated separately under `bmp_sched_lock` to avoid racing with the 1-second schedule tick. The cross-slot `REJECT` meter tail (`acl_meters[8192..9216]`) is NEVER scrubbed.
3. **Reference-counted `acl_devmap` and rollback:** Target XDP redirect interfaces in `acl_devmap` are reference-counted across both active and staged slots so an in-flight reload never removes a device still referenced by the live slot. If any staging call fails, the writer rolls back `acl_devmap` references and restores high-watermarks before aborting.
4. **Atomic activation:** Writes `acl_bind_map` entries for `slot_next` last, then relies on the control plane's `lapis_tx_ctrl` slot flip to switch all dataplane hooks to `slot_next` atomically.
5. **Live fast-path mutations:** Exposes `acl_writer_set_sched_mask()` for lock-guarded `SCHED_OFF` writes, `acl_writer_swap_lpm_slot()` for atomic dual-trie LPM swaps (rolling back IPv4 if the IPv6 swap fails), and `acl_writer_upsert_ep_v4()` / `acl_writer_evict_ep_v4()` for live endpoint identity updates.

### Dynamic runtime updates (`acl_dynamic.c`)

A 1-second `acl_dynamic_tick()` loop maintains time-varying policy state without requiring full operator reloads:

- **UTC schedule evaluation:** `acl_eval_schedules_utc()` evaluates up to 64 active schedule windows (including overnight wrap-around ranges) against current UTC time and writes the resulting 64-bit bitmask to `SCHED_OFF` in **both** slots via `acl_writer_set_sched_mask()`.
- **Asynchronous FQDN resolution:** A non-blocking background `pthread` resolves configured FQDN prefix sets, clamping DNS TTLs to `[30, 86400]` seconds, retrying failed lookups after 30 seconds while retaining stale entries, capping each set at 32 CIDRs, and filtering forbidden or private IP ranges. Pending swaps are deferred while a commit-confirm transaction is active. When a resolved set changes, the daemon re-runs anti-lockout validation, recompiles the LPM tries, and swaps the active LPM slot atomically via `acl_writer_swap_lpm_slot()`.
- **RADIUS and CoA endpoint identity updates:** Processes dynamic IPv4 endpoint group upserts, evictions, and prefix-covering revocations in real time. New host entries inherit static parent-prefix group masks before insertion, roll back cleanly across both slots on partial failure, and are pruned on each 1-second tick once either dynamic or static TTLs expire.

## Normative references

- **[RFC792]** Postel, J., "Internet Control Message Protocol", STD 5, RFC 792, September 1981.
- **[RFC1624]** Rijsinghani, A., "Computation of the Internet Checksum via Incremental Update", RFC 1624, May 1994.
- **[RFC1812]** Baker, F., Ed., "Requirements for IP Version 4 Routers", RFC 1812, June 1995.
- **[RFC1858]** Ziemba, G., Reed, D., and P. Traina, "Security Considerations for IP Fragment Filtering", RFC 1858, October 1995.
- **[RFC2119]** Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, March 1997.
- **[RFC3128]** Miller, I., "Protection Against a Variant of the Tiny Fragment Attack (RFC 1858)", RFC 3128, June 2001.
- **[RFC4443]** Conta, A., Deering, S., and M. Gupta, Ed., "Internet Control Message Protocol (ICMPv6) for the Internet Protocol Version 6 (IPv6) Specification", STD 89, RFC 4443, March 2006.
- **[RFC5095]** Abley, J., Savola, P., and G. Neville-Neil, "Deprecation of Type 0 Routing Headers in IPv6", RFC 5095, December 2007.
- **[RFC5722]** Krishnan, S., "Handling of Overlapping IPv6 Fragments", RFC 5722, December 2009.
- **[RFC6946]** Gont, F., "Processing of IPv6 'Atomic' Fragments", RFC 6946, May 2013.
- **[RFC7112]** Gont, F., Manral, V., and R. Bonica, "Implications of Oversized IPv6 Header Chains", RFC 7112, January 2014.
- **[RFC8174]** Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174, May 2017.
- **[RFC8200]** Deering, S. and R. Hinden, "Internet Protocol, Version 6 (IPv6) Specification", STD 86, RFC 8200, July 2017.
- **[RFC8519]** Jethanandani, M., Agarwal, S., Huang, L., and D. Blair, "YANG Data Model for Network Access Control Lists (ACLs)", RFC 8519, March 2019.
- **[RFC9293]** Eddy, W., Ed., "Transmission Control Protocol (TCP)", STD 7, RFC 9293, August 2022.
- **[RFC9669]** Thaler, D., Ed., "BPF Instruction Set Architecture (ISA)", RFC 9669, October 2024.
- **[RFC9899]** Gonzalez de Dios, O., Barguil, S., Boucadair, M., and Q. Wu, "Extensions to the YANG Data Model for Access Control Lists (ACLs)", RFC 9899, December 2025.
- **[RFC10065]** Ma, Q., Ed., Wu, Q., Boucadair, M., Ed., and D. King, "A YANG Data Model and RADIUS Extension for Policy-Based Network Access Control", RFC 10065, October 2026.

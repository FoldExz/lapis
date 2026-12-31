# LAPIS 0.x core architecture and dataplane specification

**Document Type:** Reference
**ABI Target:** LAPIS 0.x

> The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown here.

This specification defines the clean-slate dataplane architecture for LAPIS 0.x (Layered Admission and Protection In-kernel System). It covers the BPF program and map inventory, the S0 through S6 packet-processing pipeline, operational blocklist and management-exemption rules, Tier 2B micro per-source anomaly detection, the 13-phase `bpf_timer` state machine, and protocol-level host and dataplane invariants.

For companion specifications, see the [Programmable eBPF ACL architecture](acl_architecture.md), the [Macro detection specification](macro_detection_spec.md), the [Control plane architecture](control_plane.md), and the [CLI and API reference](../reference/cli_and_api.md).

## binary schema contract and design invariants

LAPIS 0.x pins all shared BPF state under `LAPIS_PIN_DIR` (`"/sys/fs/bpf/lapis"`) and enforces a lockstep binary schema (`LAPIS_SCHEMA_VERSION == 1` and `LAPIS_SCHEMA_HASH`) with release version string `LAPIS_VERSION_STR` (`"0.1.0"`) and build profile `LAPIS_BUILD_PROFILE` (`"v5"`). The daemon validates `LAPIS_SCHEMA_VERSION`, `LAPIS_SCHEMA_HASH`, and map flags in `runtime_meta` (`struct lapis_runtime_meta`, 40 bytes) before reusing pinned maps.

Three architectural invariants govern every dataplane subsystem:

1. **Pure-integer in-kernel execution:** All packet parsing, feature extraction, robust normalization, anomaly scoring, CUSUM accumulation, and enforcement decisions execute inside Linux eBPF using integer and fixed-point arithmetic (Q14, Q10, and Q8). Production and test BPF objects MUST contain zero floating-point instructions and bounded loops (`L_NO_UNROLL`, `V4_NO_UNROLL`, `V5_NO_UNROLL`).
2. **Pre-action invariance and zero spoofed micro allocation:** Tier 2A macro observers (`v5_observe_fwd()`) MUST run before stages S1 through S5 so post-action drops (`drops`, `l4hit`, GCRA token state) never contaminate macro detection inputs. Tier 2B per-source observers (`v5_observe_src_fwd()`) MUST run only after S1 through S3 and only for return-path-verified IPv4 sources (`x->ver || x->host_ver`), guaranteeing zero Tier 2B LRU hash allocations from spoofed volumetric floods.
3. **Atomic two-slot configuration and unified boot clock:** `cfg_bundles` (`LAPIS_BUNDLE_SLOTS = 2`, 7,728 bytes per slot wrapping `struct lapis_cfg` at 7,712 bytes) and a single flat `blocked` LRU (`LAPIS_BLOCK_MAX = 65536`) eliminate map-of-maps block-table copy races during two-phase transactions (`tx_ctrl`, 64 bytes). All production dataplane timestamps, TTLs, transaction deadlines, and `ops_blocks` expiries MUST use `CLOCK_BOOTTIME` (`bpf_ktime_get_boot_ns()`) via `L_NOW()` and `L_BOOT()` so host suspend/resume cycles cannot create clock skew.

### Core LAPIS 0.x constants and structure sizes

All ABI-critical structures carry compile-time `_Static_assert` checks in `include/lapis/types.h`, `include/lapis/acl.h`, `include/lapis/ml/macro_detector.h`, `include/lapis/ml/micro_detector.h`, and `src/bpf/maps.h`.

| Constant or structure | Verified LAPIS 0.x value | Source anchor |
| :--- | :--- | :--- |
| `LAPIS_SCHEMA_VERSION` | `1` | `include/lapis/types.h` |
| `LAPIS_PIN_BASE` / `LAPIS_PIN_DIR` | `"/sys/fs/bpf/lapis"` | `include/lapis/types.h` |
| `LAPIS_VERSION_STR` | `"0.1.0"` | `include/lapis/types.h` |
| `LAPIS_MAXCPU` | `128` | `include/lapis/types.h` |
| `LAPIS_BUNDLE_SLOTS` | `2` | `include/lapis/types.h` |
| `METER_POOL_TOTAL` | `458,816` (`64 B` per `lapis_meter`) | `include/lapis/types.h` |
| `struct lapis_cfg` / `struct lapis_gen_bundle` | `7,712 B` / `7,728 B` | `include/lapis/types.h` |
| `struct lapis_tx_ctrl` / `struct lapis_runtime_meta` | `64 B` / `40 B` | `include/lapis/types.h` |
| `struct pc_bank` / `struct ss_bank` | `904 B` / `2,048 B` | `include/lapis/types.h` |
| `struct lapis_event` / `struct lapis_acl_log_event` | `296 B` / `96 B` (shared `8 B` `lapis_ev_hdr`) | `include/lapis/types.h`, `include/lapis/acl.h` |
| `struct tstate` / `struct cagg` | `7,704 B` / `1,360 B` | `include/lapis/types.h` |
| `struct slice` / `lapis_meter` | `64 B` / `64 B` (64-byte aligned) | `include/lapis/types.h` |
| `struct lapis_ops_block_key` / `struct lapis_ops_block_val` | `24 B` / `32 B` | `include/lapis/types.h` |
| `struct lapis_ops_block_ctrl` / `struct lapis_ops_prefix_ent` | `1,040 B` / `32 B` | `include/lapis/types.h` |
| `struct v5_src_live_obs` / `struct v5_src_obs` | `112 B` / `64 B` | `src/bpf/maps.h`, `include/lapis/ml/micro_detector.h` |
| `struct v5_pop_state` (`v5_pop_norm` + `v5_loda_pop`) | `1,264 B` (`104 B` + `1,160 B`) | `include/lapis/ml/micro_detector.h` |
| `struct v5_src_state` / `struct v5_src_policy_ent` | `16 B` / `24 B` | `include/lapis/ml/micro_detector.h`, `include/lapis/types.h` |

## BPF program and map inventory

LAPIS compiles a single production BPF object containing 5 production programs and 73 active maps (75 declared, including 2 compile-gated redirect maps disabled by default). Test builds compiled with `LAPIS_TEST` add 5 test programs and 4 test maps, yielding 10 programs and 77 active maps (79 declared).

### BPF program inventory

All BPF programs reside in `src/bpf/lapis.bpf.c`.

| Program | ELF section | Build scope | Role and attachment |
| :--- | :--- | :--- | :--- |
| `lapis_in` | `xdp.frags` | Production | Primary ingress dataplane attached to `outside_if` (and `inside_if` in `TOPOLOGY_INLINE`). Supports multi-buffer XDP frames and records per-side verdicts in `verdict_stats`. |
| `lapis_egress` | `tcx/egress` | Production | Modern TCX egress hook running Egress ACL (`stage=1`) for both topologies, followed by host-mode egress observation (`observe_ipv6()` and `pk_reverse()`). |
| `lapis_egress_tc` | `tc` | Production | Legacy `clsact` TC egress fallback invoking the same `run_egress_acl_and_observe()` path as `lapis_egress`. |
| `lapis_sockops` | `sockops` | Production | Optional host-mode cgroup observer recording kernel-confirmed TCP established sockets (`sk_established`, `sk_born`) and smoothed RTT (`srtt_us >> 3`) into `lat_hist`. |
| `lapis_admin` | `xdp` | Production | `BPF_PROG_TEST_RUN` administrative entrypoint for `ADMIN_TIMER_START`, `ADMIN_TIMER_STOP`, `ADMIN_ARM_TX`, `ADMIN_CONFIRM_TX`, and `ADMIN_EXPIRE_TX`. |
| `t_parse` | `xdp` | `LAPIS_TEST` | Invokes `lapis_parse_xdp()` and writes parsed output to `test_io`. |
| `t_phase` | `xdp` | `LAPIS_TEST` | Executes a single `run_phase()` step for deterministic timer unit testing. |
| `t_v4_step` | `xdp` | `LAPIS_TEST` | Executes `v4_mode_step()` over `test_v4_io` for Tier 2A bit-exact parity tests. |
| `t_v5_step` | `xdp` | `LAPIS_TEST` | Executes `v5_persrc_step()` over `test_v5_io` for Tier 2B bit-exact parity tests. |
| `t_v5_micro_tick` | `xdp` | `LAPIS_TEST` | Executes `ph_micro()` directly over live Tier 2B maps. |

### BPF map inventory

All BPF maps are declared in `src/bpf/maps.h`. The production build activates 73 maps out of 75 declared; `acl_cpumap` (`CONFIG_LAPIS_ACL_XDP_CPUMAP`, default `0`) and `acl_xskmap` (`CONFIG_LAPIS_ACL_XDP_XSKMAP`, default `0`) are compile-gated off by default. Compiling with `LAPIS_TEST` adds 4 test maps (`test_ctx`, `test_io`, `test_v4_io`, `test_v5_io`), for 77 active maps out of 79 declared.

| Subsystem | Active (declared) | Maps and key capacities |
| :--- | :---: | :--- |
| Config, transactions, and scope | 4 (4) | `cfg_bundles` (2), `tx_ctrl` (1), `runtime_meta` (1), `local_scope_map` (1 outer -> `LAPIS_LOCAL_ADDRS + 1` hash, `8,193`). |
| Epoch and per-CPU window banks | 6 (6) | `epoch` (1), `win_cpu` (1 per-CPU), `btag` (1 per-CPU), `pcb` (2 per-CPU), `hll` (10 per-CPU), `ss` (2 per-CPU). |
| Telemetry, scratch, and sockops | 8 (8) | `why_cnt` (1 per-CPU), `verdict_stats` (32 per-CPU), `sockobs_scope` (1), `sk_established` (1 per-CPU), `sk_born` (1,024 LRU), `lat_hist` (10 per-CPU), `pctx_scratch` (1 per-CPU), `egress_scratch` (1 per-CPU). |
| Tier 2A macro ML | 6 (6) | `v5_obs_bank` (10 per-CPU), `v5_ss_bank` (10 per-CPU), `v5_rev_bank` (2 per-CPU), `v5_loss` (1), `v5_macro_state` (30), `v5_scratch` (1). |
| Tier 2B micro ML | 6 (6) | `v5_src_policy` (32,768 shared LRU), `v5_src_obs_0` (16,384 per-CPU LRU), `v5_src_obs_1` (16,384 per-CPU LRU), `v5_src_cand` (2), `v5_pop_state` (1), `v5_src_state` (32,768 shared LRU). |
| Admission and operational blocks | 7 (7) | `verified` (32,768 LRU), `verified_host` (32,768 per-CPU LRU), `chal_verified` (8,192 LRU), `chal_grants` (65,536 per-CPU LRU), `blocked` (65,536 shared LRU), `ops_blocks` (`69,760` hash, `BPF_F_RDONLY_PROG`), `ops_block_ctrl` (3 array, `BPF_F_RDONLY_PROG`). |
| Programmable ACL | 15 (17) | `acl_bind_map` (512), `acl_bmp_pool` (`132,610`, mmapable), `acl_lpm_v4_slots` (2 outer -> 65,536 LPM), `acl_lpm_v6_slots` (2 outer -> 65,536 LPM), `acl_tuples` (512), `acl_tss_slots` (2 outer -> 4,096 hash), `acl_complex_rules` (512), `acl_ext_match` (2,048), `acl_frag_cache` (32,768 per-CPU LRU), `acl_meters` (`9,217`, mmapable), `acl_stats` (8,192 per-CPU), `acl_ep_v4_slots` (2 outer -> 16,384 LPM), `acl_ep_v6_slots` (2 outer -> 8,192 LPM), `acl_aux_hash` (8,192), `acl_devmap` (64). Compile-gated OFF: `acl_cpumap` (128), `acl_xskmap` (128). |
| GCRA meters and services | 3 (3) | `meter_pool` (`458,816` mmapable), `glob_bud` (130 per-CPU), `svc_policy` (256). |
| Protocol evidence LRU | 11 (11) | `chal_consumed` (65,536 per-CPU LRU), `tcp_hs` (65,536 per-CPU LRU), `tcp_flow` (131,072 per-CPU LRU), `ipv6_tx` (32,768 per-CPU LRU), `dns_q` (65,536 per-CPU LRU), `icmp_echo` (16,384 LRU), `udp_assoc` (65,536 per-CPU LRU), `udp_pending` (65,536 per-CPU LRU), `udp_server` (65,536 per-CPU LRU), `udp_quote` (65,536 LRU), `arp_mac` (16,384 LRU). |
| Periodic timer and events | 7 (7) | `mode_map` (10), `tstate` (1), `hll_cur` (5), `hll_prev` (5), `cand` (512), `timer_ctl` (1), `events` (4 MiB `BPF_MAP_TYPE_RINGBUF`). |
| Test hooks (`LAPIS_TEST`) | 4 (4) | `test_ctx` (1), `test_io` (1), `test_v4_io` (1), `test_v5_io` (1). |

### Per-CPU LRU shard capacity math

Thirteen packet-path LRU maps use `BPF_F_NO_COMMON_LRU` to avoid global lock contention under high packet rates (`v5_src_obs_0`, `v5_src_obs_1`, `verified_host`, `chal_grants`, `acl_frag_cache`, `chal_consumed`, `tcp_hs`, `tcp_flow`, `ipv6_tx`, `dns_q`, `udp_assoc`, `udp_pending`, `udp_server`). Linux allocates each CPU shard `ceil(max_entries / possible_cpus)` entries.

| Map capacity (`max_entries`) | Maps using `BPF_F_NO_COMMON_LRU` | Shard size (64 possible CPUs) | Shard size (128 possible CPUs) |
| :---: | :--- | :---: | :---: |
| `16,384` | `v5_src_obs_0`, `v5_src_obs_1` | `256` | `128` |
| `32,768` | `verified_host`, `acl_frag_cache`, `ipv6_tx` | `512` | `256` |
| `65,536` | `chal_grants`, `chal_consumed`, `tcp_hs`, `dns_q`, `udp_assoc`, `udp_pending`, `udp_server` | `1,024` | `512` |
| `131,072` | `tcp_flow` | `2,048` | `1,024` |

When qualifying a deployment, measure the busiest RSS queue against its per-CPU shard capacity rather than total `max_entries`. The flat `blocked` map (`65,536` entries) and Tier 2B `v5_src_policy` / `v5_src_state` maps (`32,768` entries each) intentionally use shared LRUs (no `BPF_F_NO_COMMON_LRU`) so periodic timer writes and packet-path lookups share a single global eviction pool across all CPUs.

## Fast-path pipeline architecture (S0 through S6)

LAPIS processes every ingress frame through `lapis_in` (`src/bpf/lapis.bpf.c`) and `lapis_process()` (`src/bpf/policy/pipeline.h`) in a strict stage order. Egress traffic executes `lapis_egress` (`tcx/egress`) or `lapis_egress_tc` (`tc`).

```mermaid
flowchart TB
    IN["lapis_in (xdp.frags)"] --> PRE["Pre-DDoS ACL (stage=0)\nacl_eval_stage_xdp()\nDROP / REJECT / REDIRECT / PERMIT_BYPASS"]
    PRE --> S0["S0 Parse, Scope, Classify\nlapis_parse_xdp() / guard_ipv6()\nDekker window_enter()"]
    S0 --> OBS2A["Pre-Action Accounting\npk_offered() + v5_observe_fwd()\n(Tier 2A banks)"]
    OBS2A --> S1["S1 Structural & Bogon Validation\npk_s1()"]
    S1 --> S2["S2 Policy & Proofs\nops_blocks -> tcp_flow -> v5_src_policy\n-> flat blocked -> verified / verified_host"]
    S2 --> S3["S3 Protocol Guards & Tier 2B\ng_tcp / g_dns / g_udp / g_icmp / g_arp\n-> v5_observe_src_fwd() (verified only)\n-> tcp_challenge() (XDP_TX)"]
    S3 --> S4["S4 Hierarchical GCRA Budgets\npk_budget(): L1v/L1u -> L2 /24 -> L3 -> L4 -> TCP CPS"]
    S4 --> S5["S5 Proof Commit\npk_admit(): tcp_flow, verified_host (PROOF_TCP),\nudp_pending / udp_server, dns_q, icmp_echo"]
    S5 --> S6["S6 Post-DDoS ACL (stage=1)\nwindow_leave() -> acl_post_ddos_verdict()\nXDP_PASS / XDP_DROP / XDP_TX / XDP_REDIRECT"]
```

### Pre-DDoS ACL (stage 0)

Pre-DDoS ACL (`LAPIS_ACL_STAGE_PRE_DDOS`, `stage=0`) runs inside `lapis_process()` before `lapis_parse_xdp()`, before `window_enter()`, and before `v5_observe_fwd()`. This placement supports Ethernet, VLAN, QinQ, PBB, and MPLS ACL rules, applies to both `outside_if` and inline `inside_if`, and preserves strict Pre-Action Invariance.

- If `acl_parse_xdp_meta()` returns a malformed frame error while an ingress ACL is bound, LAPIS increments `W_DROP_MALFORMED` and fails closed (`XDP_DROP`) when `F_ENFORCE` is set.
- `LAPIS_ACL_ACT_DROP` increments `W_DROP_ACL` and returns `XDP_DROP` under `F_ENFORCE` (or falls through to DDoS inspection in observe mode).
- `LAPIS_ACL_ACT_REJECT` increments `W_DROP_ACL` and invokes `acl_build_reject_xdp()` under `F_ENFORCE`, validating local response source ownership via `acl_reject_response_source_ok()`.
- `LAPIS_ACL_ACT_PERMIT_BYPASS` under `F_ENFORCE` applies any DSCP remark and exits with `XDP_PASS`; on inline `inside_if`, it still parses the packet to run `pk_reverse()` or `observe_ipv6_inline()` so reverse-path state remains intact.
- `LAPIS_ACL_ACT_REDIRECT` redirects via `acl_devmap` (`bpf_redirect_map`). If `LAPIS_ACL_REDIRECT_INGRESS_F` is set on XDP, LAPIS MUST fail closed (`XDP_DROP`).

### Stage S0: Parsing, scope, and classification

`lapis_parse_xdp()` (`include/lapis/parse/parse.h`) strips up to 2 VLAN/QinQ tags (`0x8100`, `0x88A8`, `0x9100`), optional IEEE 802.1ah PBB (`0x88E7` with up to 2 inner C-VLANs), and optional MPLS (`0x8847`/`0x8848`, up to 4 label stack entries) using `lapis_strip_l2_l25()`.

- **ARP (`0x0806`):** `lapis_parse_arp()` requires Ethernet/IPv4 (`htype=1`, `ptype=0x0800`, `hlen=6`, `plen=4`, `op` in `{1, 2}`), rejects multicast/broadcast or all-zero `sha`, enforces RFC 5227 §2.1.1 ARP Probe validation when `spa == 0` (`op == 1`, `tha == 0`, `tpa != 0`), and rejects multicast/broadcast `tha` on ARP Reply.
- **IPv4 (`0x0800`):** `lapis_parse_ipv4()` validates header length, total length, and fragment flags, rejects IPv4 Loose/Strict Source Routing options (`0x83`, `0x89` per RFC 7126), rejects fragmented ICMPv4, enforces RFC 1858 and RFC 3128 on TCP fragments (rejecting fragment offset 1 and requiring a complete 20-byte TCP header in the first fragment), and requires a complete 8-byte UDP header in the first UDP fragment.
- **IPv6 (`0x86DD`):** Non-IPv4/ARP frames return `0` from `lapis_parse_xdp()`. When `F_IPV6_GUARD_L4` is set, `outside_if` frames enter `guard_ipv6()` (`src/bpf/l3/ipv6.h`), and inline `inside_if` frames invoke `observe_ipv6_inline()`.
- **Scope and direction:** `in_scope()` checks `outside_if` (protected IP or `local_scope_map` in host mode, DHCPv4 broadcast replies, and full-subnet/gratuitous ARP capture via `arp_in_outside_scope()`) and inline `inside_if` (`p->src == c->protected_ip`). Out-of-scope packets on `outside_if` are still checked against `ingress_blocked()` before returning `W_OUT_OF_SCOPE`.
- **Dekker bank pinning:** Forward IPv4/ARP packets call `window_enter()` (`src/bpf/policy/pipeline.h`), which verifies `cpu < ncpu` and pins the active bank (`win_cpu->active[bank]`) via a seqlock-protected retry loop (8 tries). If pinning fails, the packet increments `W_FAILOPEN_CAS` and continues policy enforcement unpinned without bank writes.

### Stage S1: Structural and bogon validation

`pk_s1()` (`src/bpf/policy/stage_policy.h`) runs immediately after `pk_offered()` and `v5_observe_fwd()`:

- **ARP anti-spoof:** Rejects frames where Ethernet `smac != sha` (`W_DROP_SPOOF`, RFC 826).
- **Source anti-spoof:** Rejects forward IPv4 packets whose source matches a local address (`host_local_v4()` in host mode or `inside_net` in inline mode) with `W_DROP_SPOOF`.
- **RFC 6890 bogon filter:** `bogon_src()` drops RFC 6890 special-purpose prefixes (`0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, and `224.0.0.0/4`+) with `W_DROP_BOGON`, except when matched by `outside_net`, `allow_net[4]` (supporting RFC 2544 `198.18.0.0/16` testbeds), or valid `x->dhcp` replies.
- **TCP flag invariants:** Rejects NULL flags (`!f`), `SYN+FIN` (`(f & 3) == 3`), and `SYN+RST` (`(f & 6) == 6`) with `W_DROP_FLAGS`.
- **ICMPv4 type invariants:** Rejects forward non-fragmented ICMPv4 types outside `{0, 3, 8, 11, 12}` and requires `code == 0` on types `0` and `8` (`W_DROP_ICMPT`).

### Stage S2: Operational blocks, flow precedence, micro policy, and proofs

`pk_s2()` (`src/bpf/policy/stage_policy.h`) evaluates policy in the following normative order:

1. **Operational ingress and prefix blocks (`ingress_blocked()`):** Checks `ops_blocks` (`LAPIS_OPS_KIND_INGRESS`) and double-buffered `ops_block_ctrl` prefix entries.
2. **Operational manual per-class source blocks:** Checks `ops_blocks` (`LAPIS_OPS_KIND_MANUAL`) per IPv4 traffic class (`C_ICMP`, `C_TCP`, `C_UDP`, `C_DNS`).
3. **Gateway MAC ARP bypass:** If `k == C_ARP` and `is_gateway_mac()` matches, sets `x->ver = 1` and returns immediately.
4. **Established `tcp_flow` precedence:** For non-fragmented TCP packets with `(tcpflags & 0x16) == 0x10` (ACK without SYN or RST), LAPIS MUST look up `tcp_flow` BEFORE checking `v5_src_policy` or `blocked`. If `flow_live(fe->exp_ns, now)` is true, `pk_s2()` sets `x->ver = 1`, `x->flow = 1`, and returns `0`. This prevents a single misbehaving client behind CGNAT from severing existing legitimate TCP sessions.
5. **Tier 2B `v5_src_policy`:** When `c->v5_mode == V5_MODE_TWOTIER` (and the packet is not ARP, verified gateway, or management-exempt), LAPIS looks up `p->src` in `v5_src_policy`. If `now < pol->exp_ns`:
   - `V5_ACT_BLOCK` returns `W_DROP_ML_BLOCK`.
   - `V5_ACT_PROBATION` enforces the per-source `probation_rl` GCRA limiter (`pol->prob_tat`) and returns `W_DROP_ML_PROBATION` on excess.
6. **Flat `blocked` LRU:** `blocked_expiry()` reads `(created_gen_id, exp_ns)` via a 3-try consistency loop to prevent torn reads and ignores entries tagged with `x->rejected_gen`. For IPv4 fragments, LAPIS also checks the transport class (`C_TCP`, `C_ICMP`, or `C_DNS`) so fragments cannot bypass dynamic blocks. Active entries return `W_DROP_BLOCKED`; expired entries within `probation_s` set `x->prob = 1` (halving `l1u` rate).
7. **Per-class `verified` and challenge grants:** Non-ARP traffic (and TCP SYNs, keyed by `(src, dst, dport)` via `lapis_tcp_grant_key()`) checks `verified`; under `F_ENFORCE | F_CHALLENGE`, TCP SYNs also check `chal_grants` and `chal_verified`.
8. **Strong-proof `verified_host` lookup:** For unverified non-fragmented `C_ICMP`, `C_UDP`, or `C_DNS` packets, LAPIS looks up `p->src` in `verified_host`. It sets `x->host_ver = 1` ONLY when `now < vh->exp_ns` and `(vh->proof_mask & PROOF_STRONG_MASK)` is non-zero, where `PROOF_STRONG_MASK == (1U << PROOF_TCP)`. Weak proofs (`PROOF_UDP`, `PROOF_DNS`, `PROOF_ECHO`) MUST NOT populate `verified_host` or unlock `use_host_ver` in Stage S4.

### Management exemption rules (`is_mgmt_exempt`)

`is_mgmt_exempt()` (`src/bpf/policy/stage_policy.h`) protects operator management traffic (including remote confirmed-commit probes from `mgmt.src`) from operational, dynamic, and Tier 2B ML blocks:

- Exemption applies ONLY when `c->mgmt.limit.T_ns != 0`, `c->mgmt.src != 0`, the packet is not ARP, and `p->src == c->mgmt.src`.
- If `c->mgmt.dst != 0`, `p->dst` MUST also equal `c->mgmt.dst`.
- Exempt traffic bypasses `ingress_blocked()`, `LAPIS_OPS_KIND_MANUAL`, `v5_src_policy`, and flat `blocked`, while remaining subject to `LV_MGMT` budgeting in Stage S4 when classified by `classify_management()`.
- Gateway source bypass (`is_verified_gateway_src()`) additionally requires the Ethernet source MAC to match `scope->gateway_mac` when configured in host mode.

### Operational blocklist mechanics (`ops_blocks` and `ops_block_ctrl`)

LAPIS consolidates operator-managed manual, ingress tuple, and IPv6 blocks into two read-only-from-BPF maps (`BPF_F_RDONLY_PROG`):

- **`ops_blocks` (`BPF_MAP_TYPE_HASH`, `LAPIS_OPS_BLOCK_MAX = 69,760`):** Keyed by `struct lapis_ops_block_key` (24 bytes) with `kind` in `{LAPIS_OPS_KIND_MANUAL = 0, LAPIS_OPS_KIND_INGRESS = 1, LAPIS_OPS_KIND_V6 = 2}` and `struct lapis_ops_block_val` (32 bytes, storing per-class expiries for manual blocks or `expires[0]` for ingress/IPv6 blocks).
- **`ops_block_ctrl` (`BPF_MAP_TYPE_ARRAY`, 3 slots of `1,040 B`):** Slots `0` and `1` hold double-buffered prefix block arrays (`prefixes[32]`, `LAPIS_PREFIX_BLOCK_MAX = 32`); slot `2` (`LAPIS_OPS_CTRL_GATE`) holds a single 64-bit packed `gate` word:
  - Bit 63 (`LAPIS_GATE_BANK_BIT`): active prefix bank (`0` or `1`).
  - Bits 58 through 62 (`LAPIS_GATE_MASK_BITS`): 5-bit active gate mask (`MANUAL`, `INGRESS`, `PREFIX`, `MULTI`, `V6`).
  - Bits 0 through 57 (`LAPIS_GATE_EXP_MASK`): wrap-safe 58-bit `CLOCK_BOOTTIME` expiry (~9.1 years uptime).
- `subnet_blocked()` reads the active prefix bank, checks `count` and `gate` consistency, scans up to 32 entries, and re-verifies that bit 63 in `ops_block_ctrl[2]` did not flip mid-scan.
- **Manual and prefix blocks on IPv4 fragments (RFC 8342 §5.3, RFC 8900 §3.4):** Manual source blocks match the IPv4 protocol on every TCP or ICMP fragment. A first UDP fragment matches the DNS class (`C_DNS`) when `sport == 53`; later non-initial UDP fragments carry no ports (`sport == dport == 0`) and MUST check both the UDP class and the manual `C_DNS` expiry so non-initial fragments cannot bypass a DNS block. Similarly, `subnet_blocked()` enforces IP/subnet blocks on non-initial fragments even when a rule specifies `dport`, and fragment rate limits (`LV_IPV4_FRAG`) continue to apply.

### Stage S3: Protocol guards, challenges, and Tier 2B observation

`lapis_forward_guard()` (`src/bpf/l3/ipv4.h`) runs class-specific guards:

- **`g_tcp()` and `host_tcp_tier1()` (`src/bpf/proto/tcp.h`):** Matches inbound `ACK` against `tcp_hs` (`p->ack == hs_seq + 1` and `p->seq == hs_cnext`, recording handshake latency into `lat_hist` and peeking `PROOF_TCP`). In `TOPOLOGY_HOST`, `host_tcp_tier1()` performs `bpf_skc_lookup_tcp()` with RFC 5961 window checks (`snd_nxt - p->ack <= 16 MiB` and `|p->seq - rcv_nxt| <= max(rcv_wnd, 65535)`) for `BPF_TCP_ESTABLISHED`, sequence window checks for `BPF_TCP_SYN_SENT`, and `bpf_tcp_check_syncookie()` for `BPF_TCP_LISTEN`.
- **`g_dns()` (`src/bpf/proto/dns.h`):** Matches inbound `sport == 53` responses (`dns_ok && qr && qcomplete`) against `dns_q` using exact canonical question bytes (`DNS_QUESTION_BYTES = 132`, preserving wire case for DNS 0x20 anti-spoofing) and peeks `PROOF_DNS`.
- **`g_udp()` (`src/bpf/proto/udp.h`):** Drops IPv4 fragments when `C_UDP`, `C_DNS`, or the original transport class is in `M_ATTACK`; drops recognized undersized QUIC Initial packets (`W_DROP_GUARD`); enforces `host_strict_sockets()` via `bpf_sk_lookup_udp()` when enabled; isolates reflection ports (`19, 69, 123, 161, 389, 1900, 3702, 5353, 5683, 11211` plus up to 8 configured `refl_port`) to client association mode (`udp_assoc`); and separates active `udp_server` sessions (`HS_ACTIVE_BIT`) from `udp_pending` so spoofed single-packet floods cannot evict established UDP servers.
- **`g_icmp()` (`src/bpf/proto/icmp.h`):** Pairs Echo Replies (`type=0`) against `icmp_echo` (`PROOF_ECHO`), and validates ICMP errors (`type 3, 11, 12`) against live quoted flows (`SP_ICMPERR`).
- **`g_arp()` (`src/bpf/proto/arp.h`):** Rejects gratuitous ARP or gateway/local IP hijacking (RFC 5227) and grants verified priority (`x->ver = 1`) to known MACs in `arp_mac`.

Following `lapis_forward_guard()`, `forward_registered()` executes:

1. `classify_management()` for exact `mgmt` TCP tuples.
2. Per-source rate-limited `tcp_rst_rl_ok()` + `tcp_rst_peek()` for TCP RST-cookie verification (supporting dual-secret rotation across `secret[0]` and `secret[1]`, checking `chal_consumed` replay protection before spending `LV_PROOF`).
3. `v5_observe_src_fwd()` for Tier 2B observation (verified IPv4 sources only).
4. `tcp_challenge()` for unverified TCP SYNs in `M_ATTACK` (or stale windows), returning `XDP_TX` with a stateless SYN-ACK cookie (IPv4 `DF=1` per RFC 6864, rejecting multi-frag buffers, broadcast/multicast MACs, MPLS frames, and active outbound handshakes).

### Stage S4: Hierarchical GCRA budgets

`pk_budget()` (`src/bpf/policy/admission.h`) enforces pure-integer GCRA rate limiters backed by `meter_pool` (`BPF_F_MMAPABLE`) and per-CPU `glob_bud` slices:

- **Dedicated pools:** `SP_IPV6` maps to `LV_IPV6_FRAG`, `LV_IPV6_CTRL`, `LV_IPV6_PTB`, or `LV_IPV6_L4`; `SP_ARP` uses `arp_known` or `LV_L3` -> `LV_L4`; `SP_ICMPERR` uses `l1u` -> `LV_ICMPE` (except Type 3 Code 4 PMTU) -> `LV_L4`; management traffic uses `LV_MGMT`.
- **IPv4 fragments:** Non-ARP IPv4 fragments consume `LV_IPV4_FRAG` (charged under `C_UDP`) before charging their actual transport class (`C_TCP`, `C_ICMP`, or `C_UDP`) so fragmented TCP or ICMP traffic cannot starve `C_UDP`.
- **Verified and host-verified tier:** Applies `l1v[bk]` (halved for non-flow traffic during `ver_overload`) followed by `LV_L4`. Unverified non-fragmented `C_UDP`, `C_DNS`, or ICMP Echo Request (`type=8, code=0`) from a `PROOF_TCP`-verified host (`x->host_ver`) is promoted to `use_host_ver = 1` during `M_ATTACK` when `!ver_ov` and `!x->udp_refl`.
- **Unverified tier:** Applies `LV_DNSU` (unmatched DNS) or `LV_ICMPU` (unpaired Echo Reply) -> `l1u[bk]` -> per-`/24` `l2[bk]` (interval `4x` and burst `0.5x` in `M_SUSPECT`; interval `8x` and burst `0.125x` in `M_ATTACK`) -> global `LV_L3` (scaled by `l3_scale_pm` = `{1000, 500, 250}`) -> `LV_L4`.
- **Verified overload and TCP CPS:** Under `ver_overload`, non-flow traffic consumes an additional `LV_L4` token. Configured `tcp_cps[32]` rules cap new TCP SYNs per `(dst, dport)` (with `dst == 0` wildcard fallback).

### Stage S5: Proof commit and admission

`pk_admit()` (`src/bpf/policy/admission.h`) atomically claims one-shot proofs via compare-and-swap:

- **`PROOF_TCP` (`admit_tcp()`):** Transitions `tcp_hs` through `HS_BUSY_BIT`, publishes `tcp_flow` with `FLOW_PASSIVE_BIT`, writes `verified` (`ttl_ver_s`), marks the client MAC known in `arp_mac`, writes `verified_host` with `PROOF_TCP` (`v5_ver_host_ttl_s`), and clears `chal_grants`/`chal_verified`.
- **`PROOF_DNS` (`admit_dns()`) and `PROOF_ECHO` (`admit_icmp_echo()`):** Atomically consume the one-shot `dns_q` or `icmp_echo` entry without writing to `verified_host`.
- **UDP server promotion (`admit_udp_server()`):** Active sessions (`x->udp_server == 2`) refresh `udp_server` (`UDP_SEEN`); pending sessions (`x->udp_server == 1`) write only `udp_pending` (`UDP_FIRST` or `UDP_REPLIED -> UDP_SECOND`).

### Stage S6: Post-DDoS ACL (stage 1) and egress ACL

- **Post-DDoS ACL (`LAPIS_ACL_STAGE_POST_DDOS`, `stage=1`):** After `window_leave()`, any `XDP_PASS` verdict evaluates `acl_post_ddos_verdict()` when a stage-1 ACL is bound. It enforces `DROP`, `REJECT`, DSCP remarking, and `REDIRECT` (`acl_devmap`) before final `XDP_PASS`.
- **Egress ACL (`lapis_egress` / `lapis_egress_tc`):** `run_egress_acl_and_observe()` (`src/bpf/lapis.bpf.c`) evaluates `LAPIS_ACL_DIR_EGRESS` (`LAPIS_ACL_HOOK_TC`, `stage=1`) BEFORE topology and interface filters, ensuring egress ACL enforcement in both `TOPOLOGY_HOST` and `TOPOLOGY_INLINE`. It supports `DROP`/`REJECT` (`TCX_DROP`/`TC_ACT_SHOT`), DSCP remarking, and `bpf_redirect()` (with `LAPIS_ACL_REDIRECT_INGRESS_F` mapping to `BPF_F_INGRESS`).
- **Host egress observation:** After Egress ACL passes, if `topology == TOPOLOGY_HOST` and `skb->ifindex == outside_if`, `lapis_egress` parses IPv4 (`parse_egress()`) or IPv6 (`observe_ipv6()`) and feeds `pk_reverse()` (`src/bpf/policy/reverse_path.h`) for local addresses (`host_local_v4()`).

## Tier 2B micro per-source observation and LODA scoring

Tier 2B (`src/bpf/ml/observe.h`, `src/bpf/ml/micro_phase.h`, `include/lapis/ml/micro_detector.h`) detects low-rate, verified-source pulsing attacks that remain below Tier 2A macro `floor_pps` and `l3_rate`. For Tier 2A macro detection details, see the [Macro detection specification](macro_detection_spec.md).

### O(1) fast-path observation and reservoir sampling

`v5_observe_src_fwd()` exits immediately if `c->v5_mode == V5_MODE_MACRO_ONLY`, `p->is_arp`, `p->is_frag`, `!(x->ver || x->host_ver)`, or `p->src` is `protected_ip` or `gateway_ip`.

- **Epoch-banked accumulator (`v5_src_obs_0`, `v5_src_obs_1`):** Each bank is a `BPF_F_NO_COMMON_LRU` hash with `V5_SRC_OBS_MAX = 16,384` entries of `struct v5_src_live_obs` (**112 bytes**, wrapping the 64-byte `struct v5_src_obs` plus atomic CAS fields for `last_ts_ns`, `prev_iat_ns`, `len_dport_word`, `sub_state_word`, 31-bit `epoch` with `V5_EPOCH_RESET_BIT`, `flags_word`, and 32-bit sub-window counter `pad_obs`).
- **Per-packet `SVC_ONE_WAY` credit:** Fire-and-forget UDP services marked `SVC_ONE_WAY` credit `obs.reply_pkts` proportionally per packet (and suppress `opener_pkts`) rather than setting a sticky per-IP exemption flag, preventing an attacker sharing an IP from hiding non-one-way floods.
- **Reverse-path reply attribution:** `v5_observe_src_rev()` performs a Dekker-pinned, lookup-only (zero-allocation) atomic increment of `obs.reply_pkts`.
- **Candidate ring with reservoir sampling (`v5_src_cand`):** Once a source reaches `V5_MIN_SRC_PKTS = 4` packets in the active epoch, it sets `V5_OBS_F_IN_CAND` once and calls `v5_cand_push()`. `v5_src_cand` holds two epoch-banked rings of `V5_CAND_MAX = 256` IPv4 slots protected by `bpf_spin_lock`. When more than 256 sources qualify in an epoch, `v5_cand_push()` uses uniform reservoir sampling (`slot = (mix64(...) * seen_total) >> 32`) to prevent early-epoch FIFO starvation.

### Six scale-invariant features and 24-projection LODA scoring

In `PH_MICRO`, `ph_micro()` iterates `v5_src_cand` via `bpf_loop(V5_CAND_MAX, v5_micro_cb, ...)` (deduplicating per epoch with bit 3 of `flags_word`) and calls `v5_persrc_step()`:

1. **Six scale-invariant Q14 features (`v5_extract_feat6`, `[0, 16384]`):**
   - `f0` (size uniformity): mean of range uniformity and step-to-step length uniformity.
   - `f1` (IAT regularity): scale-invariant pairwise regularity `iat_reg_pairs / (pkts - 2)` where a consecutive IAT pair is regular iff `6 * |dt_i - dt_{i-1}| <= dt_i + dt_{i-1}` (ratio in `[5/7, 7/5]`; exact `1/6` for Poisson at any rate, immune to inter-burst silent gaps).
   - `f2` (sub-window burst concentration): `max(sub_max_pkts, ceil(pkts / active_subs)) / pkts`.
   - `f3` (temporal sparsity): `(16 - popcount16(sub_mask_16b)) << 10`.
   - `f4` (directional/opener asymmetry): `max((opener - reply)/opener, (pkts - 2*reply)/pkts)` (RFC 9293 2:1 delayed-ACK tolerant).
   - `f5` (small-BPP and port-churn composite): mean of `dport_changes / (pkts - 1)` and `max(0, 1500 - bpp) / 1500`.
2. **Drift-bounded population normalizer (`struct v5_pop_norm`, 104 B):** Computes one-sided robust z-scores capped at `V5_Z_CAP = 8192` (`4.0` robust-sigma) with cold-start anchor lock at `V5_WARMUP_MIN = 128` clean observations (`V5_MAX_DRIFT_MU = 2048`, `V5_MIN_MAD = 2048`, `V5_MAX_MAD = 6144`) and slow bounded anchor recalibration every 64 verified-benign updates.
3. **24-projection signed LODA (`V5_LODA_W[24][6]` and `V5_LODA_BIN_CFG[24]`):** Uses 24 analytic Q8 unit-norm signed projections (6 single-axis `+256`, 9 positive pairwise diagonals `+181`, 6 signed pairwise anti-diagonals `+/-181`, 2 signed 3-axis projections `+/-148`, and 1 grand 6-axis diagonal `+104`). Each projection maps to 8 bins (`192/192` reachable bins, zero dead bins) via per-projection `[p_min, inv_step]` calibration in `V5_LODA_BIN_CFG[24]`: `bin = ((p - p_min) * inv_step) >> 32`. Log-density scoring uses `v5_log2_q10()` over `V5_LOG2_Q15_TAB[257]` against the combined `ref_hist + base_hist` histograms (`base_hist` decays with `7/8` weight per 128-sample rotation).
4. **Warmup gate and anti-poisoning freeze:** `ml_ready = (pop->loda.total_ref >= 128)`. `ph_micro()` sets `allow_pop_update = 1` ONLY when `ts->valid == 1` AND all 5 macro classes are in `M_NORMAL`. Post-warmup updates additionally require `action == V5_ACT_PASS`, `cusum == 0`, `score < 360`, and `raw6[4] < 4096`.
5. **Per-source CUSUM and surgical tiering (`v5_src_state`, 16 B):** Updates `cusum = clamp(cusum + max(score - 420, -220), 0, 2400)`.
   - `V5_ACT_PROBATION`: `score >= 480 || cusum >= 420` (default TTL 15 s, `v5_probation_ttl_s`).
   - `V5_ACT_BLOCK`: `(cusum >= 950 && score >= 540) || cusum >= 1250` (default TTL 30 s, `v5_block_ttl_s`).
   - Asymmetric hysteresis escalates at most 1 step per epoch (`PASS -> PROBATION -> BLOCK`) and steps down after `V5_CALM_WINS = 3` consecutive calm epochs. When a `BLOCK` TTL expires, `v5_micro_cb()` steps the source down to `V5_ACT_PROBATION` and decays residual CUSUM to at most `V5_CUSUM_PROB / 2` (`210`) so recovered sources exit cleanly. Transitions emit `EV_V5_SRC` to `events`.

## Periodic 13-phase BPF timer and slice rebalancing

The periodic `bpf_timer` (`src/bpf/timer.h`) initializes on `CLOCK_BOOTTIME` via `lapis_admin` (`ADMIN_TIMER_START`) and chains **13 constant-phase callbacks** (`PH_N = 13`) spaced `GAP_NS = 1 ms` apart (except `PH_ROTATE -> PH_SUM` which waits `c->settle_ns`, and `PH_END -> PH_ROTATE` which aligns to `ts->we_old + c->window_ns`).

| Phase ID | Enum | Callback | Responsibility |
| :---: | :--- | :--- | :--- |
| `0` | `PH_ROTATE` | `tick_rotate_cb` | Scans `win_cpu` for busy readers on the upcoming bank (capped at 16 retries), calls `v5_on_rotate()` to clear the next `v5_src_cand` ring, and atomically bumps `epoch`. |
| `1` | `PH_SUM` | `tick_sum_cb` | Waits for old-bank readers to drain (capped at 16 retries), checks generation consistency, sums per-CPU `pcb` counters (recording post-drop `cpu_pkts = off_pkts - drops`), and computes `ts->valid` from packet conservation, window timing, and observation completeness. |
| `2–6` | `PH_HLL0`–`PH_HLL4` | `tick_hll0_cb`–`tick_hll4_cb` | Merges per-CPU 1,024-register HyperLogLog sketches for each of the 5 classes (`C_ARP` through `C_DNS`) to estimate `uniq` and `new_src`. |
| `7` | `PH_HH` | `tick_hh_cb` | Merges per-CPU Space-Saving sketches into `cand` (512 entries), and computes `top1`/`top8`. |
| `8` | `PH_DECIDE` | `tick_decide_cb` | Runs Tier 2A `v5_macro_decide()` (evaluating only engines in `macro_eval_mask`), applies `mode_map` transitions, emits `EV_WINDOW`/`EV_MODE`, and updates IPv6 attack state (`ts->v6_attack`). |
| `9` | `PH_MICRO` | `tick_micro_cb` | Runs Tier 2B `ph_micro()` over `v5_src_cand`, updates `v5_src_policy`, and emits `EV_V5_SRC` on transitions. |
| `10` | `PH_BLOCK` | `tick_block_cb` | Evaluates `cand` against heavy-hitter thresholds (`M_ATTACK` only, excluding `C_DNS`, max 64 blocks/window), writes flat `blocked` LRU, and emits `EV_BLOCK`. |
| `11` | `PH_REBAL` | `tick_rebal_cb` | Runs `ph_rebal()` -> `apply_slices()` across all `(class, level)` budgets in `glob_bud`, then zeroes all 4 slices of the retired bank via `prepare_old_bank()`. |
| `12` | `PH_END` | `tick_end_cb` | Computes remaining delay until `ts->we_old + c->window_ns` (minimum `GAP_NS`) and re-arms `tick_rotate_cb`. |

### Per-CPU GCRA slice rebalancing math (`apply_slices`)

For every non-shared global budget (`LV_L3`, `LV_L4`, `LV_DNSU`, `LV_ICMPE`, `LV_ICMPU`, `LV_CHAL`, `LV_PROOF`, `LV_IPV4_FRAG`, `LV_IPV6_*`, `LV_MGMT`), `apply_slices()` (`src/bpf/timer.h`) distributes `SHARE_ONE = 65,536` units across `ncpu` CPUs using post-drop passed packet weights (`off_pkts - drops` for IPv4; `v6_pass_pkts` for IPv6):

- **CPU classification (`cpu_active_weight()`):**
  - Offline or non-possible CPUs (`btag` lookup returns NULL) receive share `0`.
  - Online active CPUs (`btag->ep[bank]` matches `ep_old` or `ep_old + 2`) contribute `weight = pkts + base`, where `base = tot_pkts / ncpu / 4 + 1`.
  - Online idle CPUs (no packets in the retired epoch) are counted in `online_cpus` but not `active_cpus`.
- **Active window distribution (`active_cpus > 0` and `!generation_changed`):**
  - Let `idle_cpus = online_cpus - active_cpus`.
  - Each idle online CPU receives `idle_floor = max(1, SHARE_ONE / (16 * online_cpus))` when `idle_cpus > 0` (preventing a `T_ns == 0` blackhole when a new RSS queue wakes up).
  - The remaining active pool `pool = SHARE_ONE - idle_cpus * idle_floor` (at least 93.75% of `SHARE_ONE`) reserves an active floor `floor = pool / (4 * active_cpus)` per active CPU and distributes `remaining = pool - active_cpus * floor` proportionally to `weight / weight_sum`.
  - Any integer division remainder `SHARE_ONE - assigned` is distributed round-robin (+1 per CPU) starting at `ep_old % ncpu`.
- **Example (2-vCPU VM with 1 active RX queue):** `online_cpus = 2`, `active_cpus = 1`, `idle_cpus = 1`. The idle CPU receives `idle_floor = 65536 / 32 = 2,048` (`3.125%`), and the single active CPU receives `pool = 63,488` (`96.875%`) of the global budget.
- **Idle or generation-changed window:** When `active_cpus == 0` or `generation_changed == 1`, every online CPU receives an equal split `SHARE_ONE / online_cpus`.
- **Verified overload tightening:** When `M_ATTACK` is driven by `ver_overload`, `rebal_one()` tightens `LV_L4` to `75%` of configured rate and burst.

## Dataplane and host protocol invariants

This section specifies normative protocol invariants enforced by the LAPIS dataplane and host integration layer.

### Host topology, strict sockets, and `SK_LOOKUP` detection

- Host mode (`TOPOLOGY_HOST`) MUST have IPv4 forwarding disabled unless `host-dnat` (`F_HOST_DNAT`) is explicitly enabled.
- Operators MUST leave `strict-sockets` (`F_STRICT_SOCKETS`) disabled when DNAT or transparent proxying rewrites the 4-tuple after XDP.
- LAPIS MUST reject `strict-sockets` when it detects an attached `BPF_PROG_TYPE_SK_LOOKUP` program or cannot verify its absence (see the [Linux SK_LOOKUP documentation](https://docs.kernel.org/6.8/bpf/prog_sk_lookup.html)).
- In `lookup_service()` (`src/bpf/proto/common.h`), an exact service address `(ip, proto, port)` MUST take precedence over a wildcard service registered on `0.0.0.0`.

### Host DHCPv4 admission (RFC 2131)

In host mode on `outside_if`, `lapis_parse_udp()` and `host_dhcp_reply()` (`include/lapis/parse/udp.h`, `src/bpf/proto/common.h`) validate inbound UDP `sport=67 -> dport=68` replies:

- The parser MUST verify the fixed Ethernet `BOOTREPLY` header (`op == 2`, `htype == 1`, `hlen == 6`) and the 4-byte DHCP magic cookie (`0x63825363`, RFC 2131 §§3, 4.1).
- `host_dhcp_reply()` MUST verify that the IPv4 source is neither `0.0.0.0/8`, `127.0.0.0/8`, nor multicast/reserved (`>= 224.0.0.0/4`) and that `dhcp_chaddr` matches the protected interface's MAC address in `local_scope_map`.
- Broadcast replies and unicast offers for addresses pending assignment pass scope and S1 bogon checks and then consume ordinary UDP budgets; the host DHCP client validates its transaction ID and lease.

### ICMPv4 sequence quotes and Path MTU Discovery (RFC 5927, RFC 1191)

`lapis_parse_quote()` (`include/lapis/parse/icmp.h`) and `g_icmp()` (`src/bpf/proto/icmp.h`) enforce strict quoted-header validation on ICMPv4 errors (`type` in `{3, 11, 12}`):

- **TCP sequence validation (RFC 5927 §4.1):** When an ICMPv4 error quotes a pending TCP handshake in `tcp_hs` (rather than an established `tcp_flow`), `icmp_error_matches()` MUST verify that `quoted_tcp_seq == hs->seq` using an acquire-ordered snapshot. Established TCP sockets validate their sequence windows in the kernel.
- **IPv4 Fragmentation Needed (`type=3, code=4`, RFC 1191 §§3–5):** The quoted IPv4 header MUST have `DF=1` and a declared IP total length greater than 68 bytes. A non-zero next-hop MTU MUST be at least 68 bytes and strictly smaller than the quoted IP total length. A zero next-hop MTU is accepted for legacy routers when all remaining checks pass.

### DNS query matching and EDNS sizing (RFC 5452, RFC 9715)

- For a local DNS resolver protected by LAPIS, operators SHOULD configure the advertised EDNS UDP payload size to at most **1,232 bytes** (RFC 9715 §3), or smaller where tunneling reduces path MTU, to avoid IP fragmentation.
- `lapis_parse_dns()` (`include/lapis/parse/dns.h`) validates `opcode == 0`, reserved `Z == 0`, `qd == 1` for queries, and `qd <= 1 && (qd || an)` for responses. Questions exceeding 128 wire bytes or using compression pointers set `qcomplete = 0`, increment `W_OBS_DNS_INCOMPLETE`, and fall back to the unmatched DNS budget (`LV_DNSU`).
- A complete UDP response (`sport == 53`, `qr == 1`, `qcomplete == 1`) with the Truncation bit set (`TC=1`) still matches the live query in `dns_q` (txid + exact 132-byte question, RFC 5452 §9.1), allowing the resolver to retry over TCP.

### Host IPv6 guard (RFC 6980, RFC 4291, RFC 8200, RFC 8201, RFC 4861)

Enabling `ipv6-guard` (`F_IPV6_GUARD_L4`) activates `guard_ipv6()` (`src/bpf/l3/ipv6.h`) and `lapis_parse_v6_prefix()` (`include/lapis/net/ipv6.h`). Enabling `ipv6-multicast` (`F_IPV6_MULTICAST`) permits MLD and other eligible multicast traffic across all IPv6 multicast scopes (RFC 4291 §2.7). Operators SHOULD test IPv6 management reachability with `ipv6-guard` enabled before relying on it remotely.

- **Extension headers and fragments (RFC 8200 §4.5, RFC 5095, RFC 5722, RFC 6946):** Hop-by-Hop Options (`NH=0`) MUST appear only immediately after the 40-byte IPv6 base header. Extension chains MUST NOT exceed 6 headers or duplicate single-occurrence headers (`Routing`, `Fragment`, `AH`, `Mobility`), and Routing Header Type 0 (`RH0`) MUST be rejected (`W_DROP_IPV6_EXT`). Fragment offset 8, non-8-byte-aligned non-final fragment payloads, zero-length fragments, and reassembled payloads exceeding 65,535 bytes MUST be rejected. A first fragment carrying TCP MUST contain the complete TCP header; UDP length checks allow remaining fragments of a valid datagram to arrive separately. During `ts->v6_attack`, fragmented IPv6 packets are dropped (`W_DROP_FRAG`).
- **Neighbor Discovery and MLD (RFC 6980 §5, RFC 4861 §§4.3, 6.1.2, 7.1):** Any Fragment Header (including RFC 6946 atomic fragments, tracked by `LAPIS_V6_F_FRAG_HDR`) MUST be rejected on ND (`types 133–137`) and MLD (`types 130–132, 143`). ND packets MUST have `Hop Limit == 255`; Redirect (`type=137`) is dropped; DAD Neighbor Solicitations from `::` MUST NOT include a Source Link-Layer Address option (`SLLAO`); Router Advertisements (`type=134`) MUST originate from a link-local address and known `gateway_mac`; and MLD requires `Hop Limit == 1`, a Hop-by-Hop Options header, and the Router Alert option.
- **Packet Too Big (`type=2`, RFC 8201 §4) and ICMPv6 errors (`types 1, 3, 4`, RFC 4443):** PTB MUST be unfragmented, report `MTU >= 1280` strictly below `40 + quoted->payload_len`, match recent egress evidence in `ipv6_tx` (accounting for GSO upper-bound lengths), and match the live TCP sequence window (`+/-16 MiB` 30-bit window) when quoting TCP.
- **IPv6 budget mapping:** `LV_IPV6_CTRL` and `LV_IPV6_FRAG` use the configured `icmp_unpaired` rate; `LV_IPV6_PTB` (shared by PTB and ICMPv6 errors) uses `icmp_err`; and `LV_IPV6_L4` uses `l4[C_UDP]`.

### SYN challenge `/24` GCRA and TCP grants (RFC 4987)

- TCP source grants from completed passive handshakes (`verified`) and stateless RST-cookie challenges (`chal_grants`) are scoped to `(source IPv4, local IPv4, destination port)` via `lapis_tcp_grant_key()`.
- In `M_ATTACK` (or stale windows), `tcp_challenge()` (`src/bpf/proto/tcp.h`) spends per-source (`4/s`, burst `2`) and per-`/24` (`challenge_classified_ok()`) GCRA allowances in `METER_OFF_CHAL` before consuming the aggregate `LV_CHAL` pool (RFC 4987).
- These challenge GCRA allowances maintain separate debt from ordinary unverified admission (`METER_OFF_UNV`, `METER_OFF_PFX`). The default `/24` challenge limit is **16 challenges per second** with a **burst of 8** (`interval = max(c->chal.T_ns * 16, L_NS / 16)`, `burst = min(7 * interval, c->chal.tau_ns)`), so lower aggregate `chal` settings automatically tighten both `/24` rate and burst.

### UDP server verification and undersized QUIC Initial (RFC 9000 §14.1)

- UDP server verification (`g_udp()`, `admit_udp_server()`, `reverse_udp()`) requires **two** admitted request-and-reply exchanges (`UDP_FIRST -> UDP_REPLIED -> UDP_SECOND -> HS_ACTIVE_BIT` promotion from `udp_pending` to `udp_server`).
- Common reflection ports (`19, 69, 123, 161, 389, 1900, 3702, 5353, 5683, 11211` plus configured `refl_port`) MUST NOT earn server proof; solicited replies on those ports still match `udp_assoc` client associations.
- `lapis_quic_undersized_initial()` (`include/lapis/parse/udp.h`) identifies client-to-server (`dport == 443`) QUIC v1 (`0x00000001`), QUIC v2 (`0x6b3343cf`, RFC 9369 §3.2), and GREASE (`0x?a?a?a?a`) Long Header Initial packets whose UDP length is below 1,208 bytes (`< 1,200 B` UDP payload, RFC 9000 §14.1). Recognized undersized QUIC Initial packets MUST be dropped in `g_udp()` / `guard_ipv6()` (`W_DROP_GUARD`) and MUST NOT start or advance UDP server proof.

### Active IPv4 TCP open pending evidence (RFC 9293 §3.10.7.3)

- When the protected host initiates an active IPv4 TCP open, `reverse_tcp()` (`src/bpf/policy/reverse_path.h`) observes the outbound `SYN` (without `ACK`) and records a pending entry in `tcp_hs` with `HS_ACTIVE_BIT` for **`FLOW_NEW_NS` (30 seconds)** (RFC 9293 §3.10.7.3).
- A matching outbound `ACK` emitted by the protected stack invokes `complete_active_tcp()`, validates the sequence bound, promotes the 4-tuple into `tcp_flow` (`FLOW_ACTIVE_BIT`) with the configured `flow_idle_s` timeout, clears the pending `tcp_hs` entry, and marks the remote host in `verified_host` (`PROOF_TCP`).
- While pending, inbound `ACK` segments remain in ordinary admission; if the pending entry expires or is evicted before confirmation, the connection continues through ordinary admission.

## Normative references

- **[RFC826]** Plummer, D., "An Ethernet Address Resolution Protocol", STD 37, RFC 826, November 1982.
- **[RFC1191]** Mogul, J. and S. Deering, "Path MTU Discovery", RFC 1191, November 1990.
- **[RFC1858]** Ziemba, G., Reed, D., and P. Traina, "Security Considerations for IP Fragment Filtering", RFC 1858, October 1995.
- **[RFC2119]** Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, March 1997.
- **[RFC2131]** Droms, R., "Dynamic Host Configuration Protocol", RFC 2131, March 1997.
- **[RFC3128]** Miller, I., "Protection Against a Variant of the Tiny Fragment Attack", RFC 3128, June 2001.
- **[RFC4291]** Hinden, R. and S. Deering, "IP Version 6 Addressing Architecture", RFC 4291, February 2006.
- **[RFC4443]** Conta, A., Deering, S., and M. Gupta, "Internet Control Message Protocol (ICMPv6) for the Internet Protocol Version 6 (IPv6) Specification", STD 89, RFC 4443, March 2006.
- **[RFC4732]** Handley, M., Ed., Rescorla, E., Ed., and IAB, "Internet Denial-of-Service Considerations", RFC 4732, December 2006.
- **[RFC4861]** Narten, T., Nordmark, E., Simpson, W., and H. Soliman, "Neighbor Discovery for IP version 6 (IPv6)", RFC 4861, September 2007.
- **[RFC4987]** Eddy, W., "TCP SYN Flooding Attacks and Common Mitigations", RFC 4987, August 2007.
- **[RFC5095]** Abley, J., Savola, P., and G. Neville-Neil, "Deprecation of Type 0 Routing Headers in IPv6", RFC 5095, December 2007.
- **[RFC5227]** Cheshire, S., "IPv4 Address Conflict Detection", RFC 5227, July 2008.
- **[RFC5452]** Hubert, A. and R. van Mook, "Measures for Making DNS More Resilient against Forged Answers", RFC 5452, January 2009.
- **[RFC5722]** Krishnan, S., "Handling of Overlapping IPv6 Fragments", RFC 5722, December 2009.
- **[RFC5927]** Gont, F., "ICMP Attacks against TCP", RFC 5927, July 2010.
- **[RFC5961]** Ramaiah, A., Stewart, R., and M. Dalal, "Improving TCP's Robustness to Blind In-Window Attacks", RFC 5961, August 2010.
- **[RFC6864]** Touch, J., "Updated Specification of the IPv4 ID Field", RFC 6864, February 2013.
- **[RFC6890]** Cotton, M., Vegoda, L., Bonica, R., Ed., and B. Haberman, "Special-Purpose IP Address Registries", BCP 153, RFC 6890, April 2013.
- **[RFC6946]** Gont, F., "Processing of IPv6 'Atomic' Fragments", RFC 6946, May 2013.
- **[RFC6980]** Gont, F., "Security Implications of IPv6 Fragmentation with IPv6 Neighbor Discovery", RFC 6980, August 2013.
- **[RFC7126]** Gont, F., Atkinson, R., and C. Pignataro, "Recommendations on Filtering of IPv4 Packets Containing IPv4 Options", BCP 186, RFC 7126, February 2014.
- **[RFC8174]** Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174, May 2017.
- **[RFC8200]** Deering, S. and R. Hinden, "Internet Protocol, Version 6 (IPv6) Specification", STD 86, RFC 8200, July 2017.
- **[RFC8201]** McCann, J., Deering, S., Mogul, J., and R. Hinden, Ed., "Path MTU Discovery for IP version 6", STD 87, RFC 8201, July 2017.
- **[RFC8342]** Bjorklund, M., Schoenwaelder, J., Shafer, P., Watsen, K., and R. Wilton, "Network Management Datastore Architecture (NMDA)", RFC 8342, March 2018.
- **[RFC8900]** Bonica, R., Baker, F., Huston, G., Hinden, R., Troan, O., and F. Gont, "IP Fragmentation Considered Fragile", BCP 230, RFC 8900, September 2020.
- **[RFC9000]** Iyengar, J., Ed., and M. Thomson, Ed., "QUIC: A UDP-Based Multiplexed and Secure Transport", RFC 9000, May 2021.
- **[RFC9293]** Eddy, W., Ed., "Transmission Control Protocol (TCP)", STD 7, RFC 9293, August 2022.
- **[RFC9369]** Duke, M., "QUIC Version 2", RFC 9369, May 2023.
- **[RFC9715]** Fujiwara, K. and P. Vixie, "IP Fragmentation Avoidance in DNS over UDP", RFC 9715, January 2025.

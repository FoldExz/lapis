# Reference specifications and RFC conformance mapping

**Document Type:** Reference
**ABI Target:** LAPIS 0.x

This directory maps LAPIS 0.x (`LAPIS_SCHEMA_VERSION == 1`) against the four primary IETF RFCs that govern its ACL, BPF ISA, and policy design (linked via canonical `rfc-editor.org` URLs rather than vendored local `.txt` copies), along with the [LAPIS CLI and HTTP API reference](cli_and_api.md).

For detailed pipeline diagrams, struct layouts, and eBPF map specifications, see the [LAPIS access control list architecture](../architecture/acl_architecture.md). For operator commands and HTTP endpoints that configure ACL policies, endpoint sessions, schedules, and timed blocks, see the [LAPIS CLI and HTTP API reference](cli_and_api.md).

## RFC conformance matrix

The following matrix summarizes how LAPIS 0.x implements each specification and defines explicit scope boundaries.

| RFC | Publication date | Title | Implemented scope in LAPIS 0.x | Primary modules | Out of scope |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [RFC 8519](https://www.rfc-editor.org/rfc/rfc8519.html) | 2019-03 | YANG Data Model for Network Access Control Lists (ACLs) | User-ordered rule evaluation (`ordered-by user`), L2/L3/L4 header matching, attachment points, permit/drop/reject/redirect actions, audit logging, per-rule counters, and YANG-JSON import/export. | `include/lapis/acl.h`, `src/bpf/acl/`, `src/daemon/acl/` | Full NETCONF or RESTCONF servers and arbitrary YANG datastore RPCs. |
| [RFC 9669](https://www.rfc-editor.org/rfc/rfc9669.html) | 2024-10 | BPF Instruction Set Architecture (ISA) | Portable 64-bit eBPF ISA (`clang-18 -target bpf -mcpu=v3`), integer and fixed-point arithmetic only, bounded loops, explicit `bpf_dynptr` bounds checks, and zero-padding ABI structs. | `Makefile`, `include/lapis/acl.h`, `src/bpf/lapis.bpf.c`, `src/bpf/maps.h`, `src/bpf/acl/` | Kernel-specific `libbpf` attach/map helpers and verifier heuristics outside the pure ISA specification. |
| [RFC 9899](https://www.rfc-editor.org/rfc/rfc9899.html) | 2025-12 | Extensions to the YANG Data Model for Access Control Lists (ACLs) | Defined sets (prefixes, ports, protocols, ICMP types, MACs), FQDN aliases, device-global attachments, IPv6 extension headers, TCP flags operators, fragment matching, payload matching, MPLS, VLAN/QinQ, I-SID, and accept-only GCRA rate limiting. | `include/lapis/acl.h`, `src/bpf/maps.h`, `src/bpf/acl/`, `src/daemon/acl/` | Live NETCONF or RESTCONF wire exposure of the YANG augmentation tree. |
| [RFC 10065](https://www.rfc-editor.org/rfc/rfc10065.html) | 2026-10 | A YANG Data Model and RADIUS Extension for Policy-Based Network Access Control | Endpoint Groups (user, device, and application group bitmasks with TTLs), `ietf-schedule` UTC evaluation (`active_sched_mask`), and timed operational block lifecycles with same-boot persistence. | `include/lapis/acl.h`, `src/bpf/maps.h`, `src/bpf/acl/eval.h`, `src/daemon/acl/acl_dynamic.c`, `src/daemon/acl/acl_blocks.c`, `src/daemon/ctl/ctl_blocks.c`, `src/tools/restore_timed_blocks.c` | Live RADIUS wire-protocol and AAA transport (UDP RADIUS packet parsing and on-the-wire attribute exchange). |

## Detailed RFC-to-module conformance mapping

Each section below maps specific RFC mechanisms to their verified Shared data structures, BPF maps, and source files.

### RFC 8519: YANG Data Model for Network Access Control Lists

LAPIS implements the base ACL semantics defined in [RFC 8519](https://www.rfc-editor.org/rfc/rfc8519.html) across the control-plane compiler and the eBPF dataplane:

- **Ordered-by-user evaluation:** Rules compile into Tuple Space Search (TSS) hash entries (`acl_tss_slots`) and fallback complex rules (`acl_complex_rules`). During evaluation, `src/bpf/acl/eval.h` selects the matching Access Control Entry (ACE) with the lowest `seq` value across both tables to preserve deterministic first-match semantics.
- **L2, L3, and L4 header matching:** `src/bpf/acl/parse.h` extracts Ethernet, VLAN, IPv4, IPv6, TCP, UDP, and ICMP header fields into `struct lapis_pkt_meta` (232 bytes). `src/bpf/acl/eval.h` matches native predicates in `struct lapis_ace` (256 bytes) and extended predicates in `struct lapis_ace_ext` (168 bytes).
- **Attachment points and multi-ACL chaining:** `struct lapis_acl_bind_key` and `struct lapis_acl_bind` in `acl_bind_map` scope compiled ACL chains by slot, direction (`ingress` or `egress`), hook (`XDP` or `TC`), DDoS stage (`PRE_DDOS` or `POST_DDOS`), and `ifindex`. `src/daemon/acl/acl_compiler.c` flattens multi-ACL chains (`LAPIS_ACL_MAX_CHAIN_ACLS = 8`) into per-attachment effective slices.
- **Forwarding actions, logging, and statistics:** `src/bpf/acl/actions.h` and `src/bpf/acl/eval.h` enforce `PERMIT_INSPECT`, `PERMIT_BYPASS`, `DROP`, `REJECT` (TCP RST and ICMPv4/ICMPv6 Destination Unreachable with rate-limit guards), and `REDIRECT` (`acl_devmap`). Per-rule hit counters live in the per-CPU `acl_stats` array, and audit records emit `struct lapis_acl_log_event` (96 bytes) into the `events` ring buffer.
- **YANG-JSON serialization and atomic updates:** `src/daemon/acl/acl_policy_json.c` and `src/daemon/acl/acl_policy_json_encode.c` parse and serialize canonical and RFC 8519/9899/10065 YANG-JSON representations. `src/daemon/acl/acl_policy_io.c` handles atomic file persistence with symlink rejection, `src/daemon/acl/acl_validate.c` checks anti-lockout and cross-field invariants, `src/daemon/acl/acl_cli_parse.c` parses CLI rule mutations, and `src/daemon/acl/acl_map_writer.c` stages inactive slots for atomic A/B bank flips.
- **Scope boundary:** LAPIS does not run a NETCONF or RESTCONF server and does not expose arbitrary YANG datastore RPCs over the network.

### RFC 9669: BPF Instruction Set Architecture

All dataplane programs conform to the 64-bit eBPF ISA standardized in [RFC 9669](https://www.rfc-editor.org/rfc/rfc9669.html) and target Linux 6.8+ verifier requirements (verified on Linux 6.8 and 7.0):

- **Compiler target and ISA level:** `Makefile` compiles eBPF objects with `clang-18 -target bpf -mcpu=v3`.
- **Integer and fixed-point execution:** Dataplane arithmetic uses integer and fixed-point math exclusively (including Q12 fixed-point `LAPIS_ACL_RL_BPS_SHIFT` for byte-rate GCRA meters in `include/lapis/acl.h` and fixed-point telemetry in the DDoS engines).
- **Bounded loops and explicit memory safety:** `src/bpf/acl/parse.h`, `src/bpf/acl/eval.h`, and `src/bpf/acl/actions.h` use verifier-bounded `bpf_loop()` callbacks (such as `LAPIS_ACL_V6_EXT_MAX = 6` for IPv6 extension headers) and `bpf_dynptr_from_xdp()`, `bpf_dynptr_from_skb()`, `bpf_dynptr_slice()`, and `bpf_dynptr_slice_rdwr()` for linear and non-linear packet access.
- **Explicit-padding shared layout:** Every shared struct in `include/lapis/acl.h` and `include/lapis/types.h` defines explicit padding fields and compile-time `_Static_assert` checks compiled under `-Wall -Wextra -Werror` (`include/lapis/acl.h` structs are designed to be `-Wpadded`-clean while `include/lapis/types.h` is excluded via `#pragma`).
- **Primary modules:** `Makefile`, `include/lapis/acl.h`, `include/lapis/types.h`, `src/bpf/lapis.bpf.c`, `src/bpf/maps.h`, `src/bpf/acl/parse.h`, `src/bpf/acl/eval.h`, and `src/bpf/acl/actions.h`.
- **Scope boundary:** Linux kernel helper calls, `libbpf` map/program attachment routines, and verifier-specific heuristics fall outside the pure RFC 9669 ISA specification.

### RFC 9899: Extensions to the YANG Data Model for Access Control Lists

LAPIS implements the extended ACL matching, grouping, attachment, and action semantics from [RFC 9899](https://www.rfc-editor.org/rfc/rfc9899.html):

- **Defined sets and FQDN aliases (Section 3.2):** `src/daemon/acl/acl_compiler.c` compiles up to 64 sets per category into 64-bit bitmasks. IPv4 and IPv6 prefix sets use LPM tries (`acl_lpm_v4_slots`, `acl_lpm_v6_slots`) with prefix-inclusion bitmap propagation. Port sets, protocol sets, and ICMPv4/ICMPv6 wildcard-code type sets live in the `BPF_F_MMAPABLE` bitmap pool (`acl_bmp_pool`). MAC sets and ICMP type/code pairs live in `acl_aux_hash`. `src/daemon/acl/acl_dynamic.c` asynchronously refreshes up to 32 TTL-driven FQDN aliases (`lapis_acl_fqdn_def`) into prefix sets with fail-stale protection on DNS errors.
- **Device-global attachment points (Appendix A.3):** `src/bpf/acl/eval.h` falls back to `ifindex = 0` in `acl_bind_map` when no interface-specific attachment matches, supporting device-wide policy bindings.
- **IPv6 extension headers (Section 3.3):** `src/bpf/acl/parse.h` walks up to 6 extension headers (`LAPIS_V6EXT_*` bitmask for Hop-by-Hop, Routing, Fragment, ESP, AH, Destination Options, and Mobility) and enforces fail-closed guards against Routing Header Type 0, duplicate headers, and split header chains.
- **TCP flags and fragment handling (Sections 3.4 and 3.5):** `enum lapis_acl_tcp_op` supports `any`, `not`, `match`, and `exact` operators. `src/bpf/acl/parse.h` populates `df`, `isf`, `ff`, and `lf` fragment bits alongside `LAPIS_FRAG_TINY` and `LAPIS_FRAG_SPLIT` security guards, and `src/bpf/acl/eval.h` caches first-fragment verdicts in `acl_frag_cache`.
- **Payload, MPLS, VLAN, and I-SID filtering (Sections 3.6 through 3.9):** `src/bpf/acl/eval.h` supports up to 32-byte masked payload matching (`match`, `not`, `any`) anchored at L2, L3, or L4 with offsets up to 4096 bytes (`LAPIS_ACL_PAY_OFF_MAX`), MPLS label/TC/BoS/TTL matching (up to 4 label stack entries), single-tagged and QinQ VLAN filtering, and IEEE 802.1ah I-SID matching (defaulting to strict RFC 9899 `0..65535` range unless `non_strict_rfc9899_isid` is enabled).
- **Rate-limit action (Section 3.10):** Accept rules (`PERMIT_INSPECT` and `PERMIT_BYPASS`) support GCRA rate limiting in bytes per second (RFC 9899 §3.10; strict check-after-add token-bucket equivalence per RFC 2697 CBS in Q12 fixed-point via `gcra_cas_after()`) or packets per second (LAPIS extension; ITU-T I.371 / ATM Forum TM 4.0 virtual scheduling with $\tau = (B - 1) T$ via `gcra_cas()`) backed by cache-line-isolated `acl_meters` entries.
- **Scope boundary:** The RFC 9899 YANG augmentation tree is supported in JSON policy files (`src/daemon/acl/acl_policy_json.c`) rather than over a live NETCONF or RESTCONF wire protocol.

### RFC 10065: Policy-Based Network Access Control and Schedules

LAPIS 0.x implements Endpoint Groups, `ietf-schedule` evaluation, and time-bounded operational blocks informed by [RFC 10065](https://www.rfc-editor.org/rfc/rfc10065.html):

- **Endpoint Groups (implemented in LAPIS 0.x):** User groups (`user_grp_mask`), device groups (`dev_grp_mask`), and application groups (`app_grp_mask`) are implemented as 64-bit bitmasks in `include/lapis/acl.h` and `src/bpf/maps.h`. IPv4 and IPv6 endpoint mappings reside in `acl_ep_v4_slots` (`LAPIS_ACL_MAX_EP_V4 = 16384`) and `acl_ep_v6_slots` (`LAPIS_ACL_MAX_EP_V6 = 8192`) with per-entry `CLOCK_BOOTTIME` expiration (`exp_ns`). Application group mappings reside in `acl_aux_hash` (`LAPIS_AUX_EP_APP`). Both TSS keys (`struct lapis_acl_tss_key`) and `acl_match_ace()` evaluate group bitmasks in O(1) time. `src/daemon/acl/acl_dynamic.c` and `src/daemon/acl/acl_map_writer.c` implement runtime endpoint session upsert, eviction, and revocation across active and staging slots.
- **Schedule-aware enforcement via `ietf-schedule` (implemented in LAPIS 0.x):** Up to 64 UTC wall-clock schedules (`LAPIS_ACL_MAX_SCHEDULES = 64`, `struct lapis_acl_sched_def`) are defined in policy and evaluated every second by `acl_eval_schedules_utc()` in `src/daemon/acl/acl_dynamic.c`. `acl_writer_set_sched_mask()` writes the resulting 64-bit `active_sched_mask` atomically to offset `LAPIS_ACL_BMP_SCHED_OFF` (`66304`) in both banks of `acl_bmp_pool`. In the dataplane, `acl_match_ace()` in `src/bpf/acl/eval.h` checks `(active_sched & ace->sched_mask) != 0` whenever a rule specifies a non-zero `sched_mask`.
- **Timed operational blocks (implemented in LAPIS 0.x):** Time-bounded manual, ingress, IPv6, and prefix blocks enforce expiration timestamps, periodic reaping, and management/probe anti-lockout guards across `src/daemon/acl/acl_blocks.c`, `src/daemon/acl/acl_blocks.h`, and `src/daemon/ctl/ctl_blocks.c`, using the consolidated `ops_blocks` hash map and double-buffered `ops_block_ctrl` array in `src/bpf/maps.h`. `src/tools/restore_timed_blocks.c` migrates active timed blocks across bpffs namespaces on the same boot while preserving the longest unexpired TTL.
- **Scope boundary:** Only live RADIUS wire-protocol and AAA transport (RADIUS packet parsing, UDP AAA listeners, and on-the-wire `User-Access-Group-ID` attribute exchange) are out of scope. External AAA or CoA orchestrators push and revoke dynamic endpoint group sessions through the local `lapisctl` CLI or `/api/v1` HTTP API.

## Related documentation

- [LAPIS access control list architecture](../architecture/acl_architecture.md): LAPIS 0.x struct layouts, eBPF map inventory, TSS compilation, and XDP/TC pipeline stages.
- [LAPIS CLI and HTTP API reference](cli_and_api.md): `lapisctl` commands and `/api/v1` endpoints for managing ACL rules, schedules, endpoint sessions, and timed blocks.
- [Repository license](../../LICENSE): Project licensing terms and third-party notices.

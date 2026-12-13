# LAPIS 0.x Testing and Evaluation Architecture

**Document Type:** Architecture & Reference
**Release Track:** LAPIS `0.x` (pre-release, active control-plane and dataplane contract)

> The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals, as shown here.

This specification is the Single Source of Truth (SSOT) for verifying, hardening, and benchmarking **LAPIS (`0.x`)** across its eBPF/XDP dataplane, control-plane daemon, inline machine learning engines, CLI, WebUI, deployment units, and live multi-node anti-DDoS deployments. It replaces ad-hoc legacy test scripts with a clean-slate, standards-aligned architecture designed for both open-source release assurance and reproducible systems evaluation.

---

## 1. Normative Standards and References

Every verification pillar, metric, and pass/fail threshold in this blueprint is anchored to established industry and research standards:

| Domain | Normative Reference | Application in LAPIS `0.x` |
| :--- | :--- | :--- |
| **Network Interconnect & IPv6** | RFC 2544 (§§9.1, 26), RFC 6815, RFC 5180, RFC 8219 (§1.1) | Isolated lab benchmarking, Ethernet frame sizes up to 1518 B (IPv4 64B–1518B; IPv6 minimum `>= 78 B` / `84 B` UDP + IMIX), NDR baseline with supplemental PDR and latency histograms; RFC 8219 §1.1 dual-stack referral to RFC 2544/5180 plus applicable RFC 8219 forwarding measurements. |
| **Security Device Benchmarking** | RFC 9411 (§5, Appendix A), RFC 4732 | Security benchmark profiles, testbed capacity calibration (§5), and mitigation effectiveness methodology (Appendix A), extended by LAPIS-defined `baseline → sustain → recovery` schedules and deterministic-vs-ML mode separation. |
| **Benchmark Addressing & Isolation** | RFC 5180, RFC 6598, RFC 6192, RFC 5358, BCP 38 (RFC 2827) | Dedicated IPv4/IPv6 benchmarking blocks, shared-`/24` CGNAT neighbor tests, OOB management separation (with separate VM CPU/queue isolation checks), and lab-contained reflection/anti-spoofing tests. |
| **Packet Parsing & ACL Semantics** | RFC 8200, RFC 5095, RFC 7112, RFC 6980, RFC 1858, RFC 3128, RFC 8519, RFC 9899 | Malformed IPv4/IPv6 fragment torture, Routing Header Type 0 rejection, split-header rejection, Neighbor Discovery / MLD fragment rejection, and ACL evaluation semantics. |
| **Control Plane & HTTP APIs** | RFC 6241 (§8.4 adopted semantics), RFC 9457 | Adopted confirmed-commit trial expiry, disconnect handling, persist-id, and automatic rollback semantics (without implementing NETCONF); structured `application/problem+json` error contracts. |
| **Web Security & Accessibility** | OWASP ASVS 4.0.3, OWASP WSTG 4.2, W3C WAI / WCAG 2.1 AA (smoke) | Active browser/API security verification mapped to ASVS/WSTG controls (auth/session V2–V3, access control V4, input/API V5/V13, headers V14) plus automated a11y smoke checks (full WCAG conformance requires manual review). |
| **ML Security & Reproducibility** | Arp et al. (USENIX Security '22), ACM Artifact Evaluation v1.1 | Leakage prevention (pre-action invariance), base-rate realism, temporal/source splits, and out-of-distribution evaluation (thresholds are LAPIS engineering targets); ACM Functional/Available/Reproduced evidence (manifest, clean-room recipe, raw results). |

---

## 2. Hardware Profiles and Scope Boundaries

Benchmark claims MUST explicitly declare the execution profile so virtualized single-queue ceilings are never conflated with bare-metal line-rate capabilities.

| Profile | Role & Topology | Compute & Memory | NIC & Queue Model | Validated Claims & Scope |
| :--- | :--- | :--- | :--- | :--- |
| **Local 3-VM Lab Profile (Primary Dev & CI Live)** | `node1` (Generator), `node2` (DUT), `node3` (Target) on isolated virtual L2 bridges + OOB `ens19` | `node1`: 4 vCPU, 3.8 GiB RAM; `node2`: 2 vCPU, 3.8 GiB RAM; `node3`: 2 vCPU, 3.8 GiB RAM; Linux `>= 6.4` (verified `6.8`) | `virtio_net`, **`combined_q = 1`** (single RX/TX queue per NIC) | Functional correctness, RFC 9411 attack mitigation effectiveness, benign availability/latency preservation, CGNAT collateral isolation, competitive comparisons under single-queue VirtIO (`~50k–250k pps` range), and soak durability. **MUST NOT** be extrapolated as 10–40 Gbps hardware throughput claims. |
| **Bare-Metal Multi-Queue Profile (Paper / CloudLab Scale)** | 3 physical nodes connected via 10/25/40GbE NICs (e.g., `mlx5_core` / `i40e` / `ixgbe`) | Multi-core physical CPUs (`>= 8` cores per node), pinned IRQs and isolated NUMA | Multi-queue RSS (`>= 4–16` combined queues), native XDP (`XDP_FLAGS_DRV_MODE`) | Multi-core linear scaling, 10–40 Gbps NDR/PDR throughput, multi-Mpps volumetric drop capacity, and hardware per-CPU map contention analysis. |

### NIC Offload Policy
- **Deterministic Baseline Profile (Default for RFC 2544 / RFC 8219 / RFC 9411):** Preflight MUST disable `tso`, `gso`, `gro`, and `rx-gro-hw` where supported (`ethtool -K <iface> tso off gso off gro off`) on data-plane interfaces of `node1`, `node2`, and `node3` so per-packet counters, bytes-per-packet (BPP) features, and MTU boundaries are exact.
- **Multi-Buffer / `xdp.frags` Profile (Dedicated Track):** A separate parser/ACL test profile explicitly enables `gro on` and verifies **observed non-linear / multi-buffer XDP frame delivery** (confirming packets actually exercise fragmented linear heads rather than assuming `gro on` alone triggers `xdp.frags`) to validate `bpf_dynptr_from_xdp()` and `bpf_dynptr_slice()`.

---

## 3. Clean-Slate Network Topology and Dual-Stack IP Addressing

Existing physical/virtual L2 bridges are retained **strictly as point-to-point transit links**, while all test endpoints use dedicated RFC-compliant routed address spaces. This eliminates multi-homed ARP flux without requiring hypervisor re-cabling.

```mermaid
flowchart LR
    subgraph MGMT["Management Plane (OOB RFC 6192: 10.0.0.0/24 & fd00:10::/64)"]
        M1["node1:ens19 10.0.0.101"]
        M2["node2:ens19 10.0.0.102 (SSH/WebUI/Metrics)"]
        M3["node3:ens19 10.0.0.103"]
    end

    subgraph N1["node1 (4 vCPU — Generator & Reflectors)"]
        B["Pure Benign Pool (198.18.10.0/24 & 2001:2:0:10::/64)"]
        C["CGNAT Shared /24 (100.64.24.0/24 & 2001:2:0:64::/64)"]
        A["Botnet & Spoofed (198.19.0.0/16 & 2001:2:0:a000::/52)"]
        R["Isolated Reflectors (198.18.200.0/24 & 2001:2:0:c800::/64)"]
        N1IF["ens21 (192.168.10.100 | 2001:2:0:1::1) — ens18 DOWN"]
    end

    subgraph N2["node2 (2 vCPU — LAPIS DUT)"]
        N2OUT["ens18 outside (192.168.10.2 | 2001:2:0:1::2)"]
        DUT["XDP Ingress + ACL + Tier 2A/2B + TCX Egress"]
        N2IN["ens20 inside (192.168.20.2 | 2001:2:0:2::2)"]
    end

    subgraph N3["node3 (2 vCPU — Target Server)"]
        N3IF["ens18 (192.168.20.3 | 2001:2:0:2::3)"]
        SVC["Protected VIP 198.18.20.10 & 2001:2:0:20::10 (nginx, coredns, sshd, udp-echo)"]
    end

    B --> N1IF
    C --> N1IF
    A --> N1IF
    R --> N1IF
    N1IF <-->|"Outside Transit"| N2OUT
    N2OUT --> DUT --> N2IN
    N2IN <-->|"Inside Transit"| N3IF
    N3IF --> SVC
```

### 3.1 Dual-Stack IP Allocation Plan

| Role / Security Zone | IPv4 Prefix & Hosts | IPv6 Prefix & Hosts (RFC 5180) | Operational Purpose |
| :--- | :--- | :--- | :--- |
| **OOB Management Plane (RFC 6192)** | `10.0.0.101` (`node1`), `10.0.0.102` (`node2`), `10.0.0.103` (`node3`) on `ens19` | `fd00:10::101..103/64` on `ens19` | SSH orchestration, `lapisctl`, WebUI, Prometheus scrape. Strictly isolated from data-plane load and drop rules. |
| **Outside Transit Link (`node1↔node2`)** | `192.168.10.0/24` (`.100` on `node1:ens21`, `.2` on `node2:ens18`; **`node1:ens18` MUST be DOWN**) | `2001:2:0:1::/64` (`::1` on `node1:ens21`, `::2` on `node2:ens18`) | Point-to-point L2/L3 transit link only. Eliminates duplicate routes and ARP flux on `node1`. |
| **Inside Transit Link (`node2↔node3`)** | `192.168.20.0/24` (`.2` on `node2:ens20`, `.3` on `node3:ens18`) | `2001:2:0:2::/64` (`::2` on `node2:ens20`, `::3` on `node3:ens18`) | Point-to-point L2/L3 transit link to protected zone. |
| **Protected Target VIP** | `198.18.20.0/24` (VIP `198.18.20.10/32` bound on `node3`, or locally on `node2` in Host-Mode) | `2001:2:0:20::/64` (VIP `2001:2:0:20::10/128`) | Stable protected service destination decoupled from transit interface IPs. |
| **Pure Benign Clients (`node1`)** | `198.18.10.0/24` (64 client IPs `.10–.73`) | `2001:2:0:10::/64` (`::10–::4f`) | Legitimate clients that never generate attack traffic; measures true false-positive rate (FPR) and service availability. |
| **CGNAT Shared `/24` (RFC 6598)** | `100.64.24.0/24` (`.10–.41` benign neighbors; `.100–.163` compromised bots; distinct from active Tailscale host IPs) | `2001:2:0:64::/64` (`::10–::2f` benign; `::100–::13f` bots — IPv6 ACL/blocklist in `0.x`; per-source micro in `0.2`) | Measures IPv4 **shared-`/24` neighbor** collateral immunity in `0.x`: per-source micro detection MUST isolate IPv4 bots without blocking benign neighbors sharing the same `/24`. *(Single-IP NAT multiplexing behind one shared public IP requires a separate scenario.)* |
| **Distributed Botnet & Spoofed Attackers (`node1`)** | `198.19.0.0/16` (`198.19.1.0/24..198.19.64.0/24` routable bots; `198.19.128.0/17` spoofed random sources) | `2001:2:0:a000::/52` (`a000::/56` bots; `a100::/56` spoofed) | Volumetric floods, protocol/state exhaustion, low-and-slow pulsing, multi-vector morphing, and evasion attacks. |
| **Controlled Reflectors (`node1` `netns`)** | `198.18.200.0/24` (`.1–.16` in isolated `netns`) | `2001:2:0:c800::/64` (`::1–::10`) | Lab-contained DNS/NTP/SSDP amplification reflectors (RFC 5358 / BCP 38). |

### 3.2 Mandatory Routing and Sysctl Contract

1. **`node1` (Generator):**
   - Bring `ens18` administrative state **`DOWN`** (`ip link set ens18 down`) and remove duplicate `192.168.20.0/24` routes via `ens18`.
   - Forward routes via `ens21`: `198.18.20.0/24 via 192.168.10.2 dev ens21` and `2001:2:0:20::/64 via 2001:2:0:1::2 dev ens21`.
   - Bind pure benign, CGNAT, and botnet client pools via secondary interface addresses or dedicated Linux network namespaces routed over `ens21`.
2. **`node2` (DUT — Inline 3-VM Mode):**
   - Enable forwarding: `net.ipv4.ip_forward = 1`, `net.ipv6.conf.all.forwarding = 1`.
   - **Disable reverse-path filtering on data-plane interfaces:** `net.ipv4.conf.all.rp_filter = 0`, `net.ipv4.conf.default.rp_filter = 0`, `net.ipv4.conf.ens18.rp_filter = 0`, `net.ipv4.conf.ens20.rp_filter = 0`. This is REQUIRED so kernel routing does not silently drop spoofed-source test packets before or after LAPIS inspection (ensuring LAPIS, not Linux `rp_filter`, is measured).
   - **Explicit return routes to `node1` (`192.168.10.100` / `2001:2:0:1::1` via `ens18`):**
     - IPv4: `198.18.10.0/24`, `100.64.24.0/24`, `198.19.0.0/16`, and `198.18.200.0/24` → `via 192.168.10.100 dev ens18`.
     - IPv6: `2001:2:0:10::/64`, `2001:2:0:64::/64`, `2001:2:0:a000::/52`, and `2001:2:0:c800::/64` → `via 2001:2:0:1::1 dev ens18`.
   - **Explicit forward routes to `node3`:** `198.18.20.0/24 via 192.168.20.3 dev ens20` and `2001:2:0:20::/64 via 2001:2:0:2::3 dev ens20`.
   - **Mandatory LAPIS Running Config Alignment for Routed VIP:** Preflight MUST verify running LAPIS config sets `protected_ip = 198.18.20.10`, configures `gateway_ip` and L2 identity accurately, exempts lab benchmark prefixes (`198.18.0.0/15`, `100.64.24.0/24`) from bogon filtering, registers protected UDP services in the active config bundle (not test-only `svc_policy`), and proves via verdicts + reverse-evidence counters that VIP traffic traverses the measured protection path.
3. **`node3` (Target Server):**
   - Bind VIPs `198.18.20.10/32` and `2001:2:0:20::10/128` on `lo` (or `ens18`).
   - **Explicit return routes via `node2` (`192.168.20.2` / `2001:2:0:2::2` via `ens18`):**
     - IPv4: `198.18.10.0/24`, `100.64.24.0/24`, `198.19.0.0/16`, and `198.18.200.0/24` → `via 192.168.20.2 dev ens18`.
     - IPv6: `2001:2:0:10::/64`, `2001:2:0:64::/64`, `2001:2:0:a000::/52`, and `2001:2:0:c800::/64` → `via 2001:2:0:2::2 dev ens18`.
4. **Orchestration & Preflight Hygiene:** Because non-interactive SSH to `node2`'s OOB address may be restricted when orchestrating locally from `node2`, runners MUST support explicit local DUT execution while verifying round-trip routes, management-plane isolation, zero lab-prefix leakage onto default/Tailscale routes, and clean state restoration when switching modes.

### 3.3 Two Supported Evaluation Topologies

- **Mode 1 — Network-Based Inline Protection (3-VM):** `node1 → node2 (XDP ens18 + ens20, forwarding enabled) → node3 (VIP 198.18.20.10 / 2001:2:0:20::10)`. Validates inline forwarding, symmetric reverse-evidence observation across `ens20`, and multi-service protection. *(Note: when IPv6 `local_scope` is empty in inline mode, document the exact scope of IPv6 guards so results are not misread as VIP-exclusive filtering.)*
- **Mode 2 — Host-Based Local Shield (2-VM):** `node2:ens20` administratively DOWN; **VIPs `198.18.20.10/32` and `2001:2:0:20::10/128` MUST be bound directly on `node2:ens18` (NOT `lo`)** so netlink `local_scope` discovers them, and preflight MUST wait for IPv6 DAD completion and `local_scope` readiness before starting traffic. Target services (`nginx`, `coredns`, dedicated benchmark `sshd`, C UDP Echo) bind strictly to the VIPs on `node2:ens18` (never wildcard `0.0.0.0`/`::` to avoid colliding with `lapis-webui` on `8080`, Tailscale `8443`, `systemd-resolved` `127.0.0.53:53`, or management `sshd:22`). LAPIS attaches XDP ingress + `tcx/egress` on `ens18` and cgroup `sock_ops` (noting `sock_ops` reverse evidence covers IPv4 and IPv4-mapped flows in `0.x`). Validates single-host self-protection and RFC 6192 management survivability on `ens19` (separately verifying VM CPU/queue responsiveness).

---

## 4. Production-Grade Target Services and Anti-Bottleneck Traffic Generation

To satisfy **RFC 9411 §5** (neither target services nor traffic generators may become the bottleneck before the DUT), legacy single-process Python servers (`node3_service.py`) are retired from primary performance benchmarks and replaced with production dual-stack daemons **bound strictly to VIPs per address family** (never wildcard binds). Telemetry endpoints MUST use a mode-parameterized OOB address (`10.0.0.103` in 3-VM mode; `10.0.0.102` in 2-VM Host-Mode):

### 4.1 Target Service Stack (`node3` in 3-VM Mode; `node2:ens18` VIP in 2-VM Host Mode)

| Service | Implementation | Ports & Protocol (VIP-Bound Only) | Dual-Stack | Observability & Capacity Tuning |
| :--- | :--- | :--- | :---: | :--- |
| **HTTP / HTTPS** | `nginx` | TCP `8080` (HTTP/1.1 & h2c), TCP `8443` (HTTP/2 + TLS 1.3) on VIP | IPv4 + IPv6 | Local `stub_status` on mode OOB IP; `worker_processes auto`, `worker_connections 4096`, keepalive enabled, deterministic 1 KiB & 16 KiB static payloads. |
| **DNS** | `coredns` | UDP + TCP `53` on VIP (avoids `systemd-resolved` `127.0.0.53:53`) | IPv4 + IPv6 | Authoritative static lab zone (`lab.lapis.internal`, `A`/`AAAA`/`TXT`), Prometheus `/metrics` on mode OOB IP (`:9153`), zero upstream recursion stalls. |
| **SSH (Benchmark Instance)** | Dedicated `sshd` instance | TCP `2222` (or VIP-bound `:22` isolated from OOB management `sshd`) | IPv4 + IPv6 | Key-only lab test account; tuned `MaxStartups` so SSH connection-flood tests never disrupt OOB management SSH on `ens19:22`. |
| **UDP Echo** | Lightweight C daemon (`recvmmsg`/`sendmmsg`) | UDP `9000`, `9001`, `9002` on VIP | IPv4 + IPv6 | Zero-GIL non-blocking socket loop with explicit truncation/partial-send handling, bounded packet size, clean signal shutdown, and atomic per-port RX/TX counters exposed via mode OOB JSON status. |

### 4.2 Traffic Generation Stack (`node1` — 4 vCPU)

| Workload Class | Generator | Source Pool | Verification Guard |
| :--- | :--- | :--- | :--- |
| **Volumetric Floods (RFC 2544 / 9411)** | Kernel `pktgen` (module verified present) or C `sendmmsg`/`PACKET_MMAP` TX engine | `198.19.0.0/16` & `2001:2:0:a000::/52` | Record generator TX drops (`tx_dropped`, `qdisc` drops); any run with generator TX loss `> 0.1%` MUST be flagged invalid. |
| **Benign HTTP/HTTPS Load** | `k6` or `wrk` (multi-IP source binding across `198.18.10.10..73` & CGNAT `.10..41`) | Pure Benign + CGNAT Benign | Reports per-second success rate, HTTP status distribution, and p50/p95/p99 latency. |
| **Benign DNS / UDP / TCP Bulk / SSH** | C/Go async DNS probe (`dnsperf` or native async C probe), `iperf3`, lightweight C UDP Echo client, parallel SSH probe | Pure Benign + CGNAT Benign | Continuous 1s sampling interval (RFC 9411 §4.5); zero per-request disk I/O. |
| **Protocol Torture & Evasion** | `scapy` / raw C packet crafter | Botnet & Spoofed pools | Deterministic seeds; generates malformed fragments, IPv6 RH0, split headers, ND/MLD fragments, VLAN/QinQ/PBB/MPLS, and spoofed challenge responses. |

---

## 5. Seven-Pillar Verification Architecture, Attack Taxonomy, and KPIs

### Pillar 1 — Data Plane (eBPF/XDP, ACL, Memory Model, Parser Torture)
- **Scope:** Verifier acceptance across Linux `>= 6.4` (verified `6.8`), optimized `kern_test` (using an explicit per-map-family reset contract on reused BPF objects—with isolated fresh loads for lifecycle timer/initial-generation/frozen-scope tests and shuffled-order state-leak verification; fresh load, reset, and execution timings measured empirically on `node2`), host emulation under `ASan`/`UBSan`/`TSan` (`setarch $(uname -m) -R`), formal epoch bank-switching assertions (`epoch_bank_switch_model.py`, extended with idle/active CPU schedules and bank reuse), and RFC parser torture (IPv4 tiny/overlap fragments, IPv6 extension-header chains `> 6`, RH0, RFC 7112 split headers, RFC 6980 ND/MLD fragments, VLAN VID=0/QinQ/PBB/MPLS, ACL priority/LPM/rate-limit/DSCP/schedule).
- **Pass Criteria:** `0` verifier errors, `0` failed kernel assertions, `0` ASan/UBSan/TSan runtime warnings, `100%` fail-closed drops on malformed frames, `0` misclassified frames.

### Pillar 2 — Control Plane, Transactions, Chaos, and Fault Injection
- **Scope:** Two-phase `stage/validate/commit/confirm/rollback` transactions and deadline auto-rollback (RFC 6241 §8.4), `SIGKILL` crash and `bpffs` link adoption without dataplane drop, `LD_PRELOAD` fault injectors (`fault_storage_sync`, `stall_config_sync`, `stall_log_flush`, `fault_inline_recovery`, `pause_first_attach`), shared-storage recovery, systemd restart recovery, and management-plane responsiveness under dataplane saturation (RFC 6192).
- **Pass Criteria:** Restart/adoption recovery `< 5s`, `0` lost active rules across crash adoption, `0%` config corruption on injected I/O stalls, control socket p99 response `< 500ms` during attack saturation.

### Pillar 3 — Inline ML Evaluation, Parity, and Anti-Leakage Audit
- **Mandatory Mode Separation (RFC 9411 §3):** All evaluation reports MUST separate:
  1. **Deterministic Control Track.** Rule-based macro engine (`r-plus`), static ACL, GCRA rate limiters, and protocol challenges, including IPv4 SYN challenges. This track uses no statistical or ML adaptation.
  2. **Adaptive Inline ML Track.** Macro online anomaly engines (`hst`, `loda`) and two-tier coordination with IPv4 per-source micro `loda`.
- **Bit-Exact Runtime Parity:** Automated Track A verification across **Python integer reference == Host C == Linux kernel eBPF (`--kernel`)** covering edge cases, synthetic stress (`stress > 0`), real PCAP traces (`pcap > 0`), and micro per-source parity (`micro_detector_test.bpf.c`).
- **Arp et al. (USENIX Security '22) Pitfall Checks:**
  - *Pre-action invariance:* Assert zero post-action drop counters (`F_DROP`) enter macro or micro feature vectors.
  - *Base-rate & Flash-crowd FPR:* Pure benign surge (`5×–10×` sudden traffic increase, zero attackers) MUST maintain FPR `< 0.5%`.
  - *Slow-poisoning ("boiling-frog") resistance:* Gradual benign-disguised drift MUST remain bounded by anchor drift limits without suppressing subsequent attacks.
  - *Adversarial morphing & low-and-slow pulsing:* Verified recall across unseen/morphing profiles.
- **Pass Criteria:** **`0` bit-exact mismatches** across Python/Host-C/Kernel-eBPF; Flash-crowd FPR `< 0.5%`; macro recall `>= 85%`; anchor drift strictly within configured bounds.

### Pillar 4 — CLI Contract and Non-Root RBAC Matrix
- **Scope:** Separated CLI contract checks across `src/cli/cli_registry.h`: (1) registry completeness (`80` entries), (2) wire parity (including explicit fixture generation for `tx stage`/`tx batch`/`tx delete-revision`), (3) local behavior (`help`, `shell`, and global `--completion bash|zsh` parsed before socket connect), (4) 4-tier `SO_PEERCRED` RBAC resolver & authorization verification (`CTL_TIER_NONE`, `CTL_TIER_RO`, `CTL_TIER_OPS`, `CTL_TIER_ADMIN`) using deterministic link-time credential/group wrappers on host gates (labeled as simulated-credential resolver tests; real OS UID tests belong in privileged gates), (5) production-faithful `multi_blocks_fd = -1` rejection parity (with any stateful handler branch tested separately via an explicit stateful fixture rather than a silent accept-all stub), (6) PTY/linenoise under both color and `NO_COLOR=1`, and expanded adversarial fuzz corpus in `fuzz_ctl_host`.
- **Pass Criteria:** `80/80` registry commands covered; `100%` unauthorized/insufficient-tier commands rejected; `0` ASan/UBSan parser crashes.

### Pillar 5 — WebUI, OpenAPI 3.1, OWASP Security, and Accessibility
- **Scope:**
  - **Frontend Unit/Component Tests (`vitest`):** Dedicated test suite under `src/webui/frontend/tests/` (outside `src/` so `tsc --noEmit` and production `vite build` remain isolated) covering critical state machines, ACL helpers, commit workflow, and API error handling (closing the current 0-test gap across 28 TSX/TS files).
  - **OpenAPI 3.1 Contract Fuzzing (`schemathesis`):** First resolve pre-existing OpenAPI 3.1 drift (`413`/`421`/`403` declarations, required response fields, bounded SSE endpoints) so all `55` active paths match backend behavior, then run `schemathesis` against an isolated temp server/socket/DB with per-role credentials, valid `Host`/CSRF headers, and per-case fixture rate-limiter resets (without relaxing production limits).
  - **Browser E2E (`playwright`, single-worker):** Migrate all 5 browser suites (`cli_webui_sync`, `commit_preparation`, `confirmation`, `exhaustion`, `probe_freshness`) to current DOM selectors (`PageHeader`, active idle/trial phases, current Overview cards) and execute all 5 sequentially (single-worker for `~1.9 GiB` available RAM) at both `1280px` and `320px` viewports using `.venv` wired to cached Chromium.
  - **OWASP ASVS 4.0.3 / WSTG 4.2 Active Suite:** CSP3 enforcement, reflected/stored XSS rejection, CSRF enforcement, login brute-force `429`, mutation rate-limit `429` (`POST` & `PATCH`), untrusted `X-Forwarded-For`/`X-Forwarded-Proto` spoofing rejection, opaque public `session_id` + atomic admin session revocation (verifying immediate `401` on subsequent HTTP requests and bounded SSE termination on next auth check frame), RBAC scope escalation, CSV formula sanitization across all exported text columns in `/api/v1/audit?format=csv`, and SSE concurrency exhaustion (`> 8` streams).
  - **Accessibility Smoke (`axe-core` / DOM ARIA check):** Automated WCAG 2.1 AA smoke gate on core views (supplemented by manual evaluation before claiming full conformance).
- **Pass Criteria:** `0` High/Critical OWASP findings, `0` schema violations in `schemathesis`, `100%` Playwright (5/5 at 2 viewports) & `vitest` pass, `0` critical a11y smoke violations, UI responsive under SSE saturation.

### Pillar 6 — Anti-DDoS Network-Based (3-VM) and Host-Based (2-VM) Benchmarking
- **Competitor Capability Matrix (`node2` — Engine × Family × Hook × Target):** Competitors include `none`, `lapis-deterministic` (`r-plus`), `lapis-ml` (`hst`/`loda` + micro two-tier), `nftables`, `xdpfw`, `ebpf-firewall`, `xdp-filter`, `suricata`, and `snort3`. Every report MUST declare per-engine routed-VIP and IPv6 support explicitly (`supported` vs `unsupported`—never silently mixing IPv4-only engines or L2-bridge AF_PACKET copy-mode with L3 routed VIP results without explicit labeling).
- **Sub-suite 6A — RFC 2544 / RFC 5180 / RFC 8219 Baseline:** Measure throughput (NDR baseline + supplemental PDR) and forwarding latency histograms (p50/p95/p99) across standard Ethernet frame sizes (L2 incl. FCS: IPv4 `64B, 128B, 256B, 512B, 1024B, 1280B, 1518B` + IMIX; IPv6 `78B/84B, 128B, 256B, 512B, 1024B, 1280B, 1518B` + IMIX), following RFC 2544 and RFC 5180 with applicable RFC 8219 forwarding measurements ([RFC 8219 §1.1](https://www.rfc-editor.org/rfc/rfc8219.html#section-1.1)).
- **IPv6 `0.x` scope.** Apply IPv6 pass/fail KPIs only to forwarding measurements drawn from RFC 8219, parser torture (RFC 8200, RFC 5095, RFC 7112, RFC 6980), IPv6 ACL enforcement, and IPv6 blocklist and rate-limit mitigation. The IPv6 guard checks the dynamic blocklist and packet budgets and returns `XDP_PASS` for admitted traffic. The `0.x` Tier-2B per-source micro LODA and SYN challenge KPIs apply to IPv4. IPv6 support for both is a `0.2` target. [IPv6 guard](../../src/bpf/l3/ipv6.h)
- **Sub-Suite 6B — LAPIS Attack Taxonomy & Statistical Protocol:**
  - **Time Budgets (Explicitly Separated):**
    - *Smoke Profile (`WP-2E1`):* `30s baseline → 60s sustain → 30s recovery`, primary subset (`none`, `lapis-deterministic`, `lapis-ml`, `nftables`), `n = 1–3` runs for fast plumbing validation.
    - *Confirmatory Campaign (`WP-2E2`):* `60s baseline → 300s sustain → 60s recovery`, 1s sampling, paired interleaved repeats **`n >= 6` minimum (`n = 10` recommended so two-sided exact Wilcoxon can achieve `p < 0.05` after Holm-Bonferroni correction—note `n = 5` has minimum two-sided `p = 0.0625`)**, with bootstrap 95% CI and explicit Holm family definition.
  1. **Volumetric Floods:** IPv4 TCP SYN/ACK/RST/UDP/ICMP/ARP floods (full deterministic + ML pipeline); IPv6 UDP/ICMPv6/TCP floods (verified against IPv6 ACL, blocklist, and rate-limit controls in `0.x`).
  2. **Reflection / Amplification:** Isolated IPv4 DNS/NTP/SSDP amplification from `198.18.200.0/24` (plus IPv6 ACL/blocklist filtering checks from `2001:2:0:c800::/64`).
  3. **Protocol & State Exhaustion:** IPv4 spoofed SYN-ACK, IPv4/IPv6 malformed & fragmented floods (parser torture), high-CPS TCP/SSH connection floods, and IPv4 challenge-evasion spoofing.
  4. **Stealth, Adaptive & Collateral Scenarios (IPv4 in `0.x`):** Low-and-slow pulsing, multi-vector morphing (vector rotation every 5–10s), **CGNAT shared `/24` mixed bot + benign (`100.64.24.0/24`)**, and **pure Flash Crowd (0 attackers)**.
  5. **Host-Based Shield (2-VM):** Concurrent volumetric + protocol attacks directly targeting `node2:ens18` local VIP services with `tcx/egress` + IPv4 `sock_ops` verification and RFC 6192 management-plane survival on `ens19`.
- **Empirical Calibration & Target KPIs (With Explicit Denominators):**
  - Every run MUST calibrate generator, DUT, and target independently and reconcile `offered == received + dropped` alongside end-to-end transaction success; runs with generator TX loss `> 0.1%` or uncalibrated target saturation MUST be marked invalid.
  - Pure Benign Service Availability (completed valid transactions / attempted transactions) target **`>= 98%`** during sustained attack (statistically superior to `none`, Holm-adjusted `p < 0.05`).
  - Volumetric attack drop rate target **`>= 95%`** (for IPv6, applied strictly to ACL, blocklist, and rate-limit scenarios).
  - IPv4 CGNAT shared-`/24` bot mitigation target **`>= 90%`** with **CGNAT benign neighbor false-block rate `= 0%`**.
  - Engineering targets: IPv4 Time-to-Detect (TTD) **`< 5s`**, Time-to-Recover (TTR) **`< 10s`**; exclusive testbed lockfile (`/tmp/lapis_testbed.lock`) enforced on the coordination host for every run.

### Pillar 7 — Full-System End-to-End and Soak Durability
- **Scope:** All subsystems running simultaneously (XDP + `tcx/egress` + `sock_ops` + `lapis_run` + `lapis-webui` + `lapis-exporter` + periodic live `lapisctl` config transactions + continuous benign multi-protocol load + periodic attack waves).
- **Duration:** `30 minutes` (automated pre-merge / nightly) and `4–24 hours` (pre-release soak).
- **Pass Criteria:** Zero memory/FD/BPF-map leaks (bounded RSS and map occupancy slope), `0` daemon/WebUI crashes, bounded `bpf_timer` callback latency (`cb_max_ns`), benign SR `>= 99%` over full run.

---

## 6. Script Disposition Policy (`KEEP` / `REFACTOR` / `RETIRE` / `NEW`)

| Disposition | Files / Components | Action Plan |
| :--- | :--- | :--- |
| **`KEEP`** | `tests/unit/*.py` (12 files), `tests/unit/webui/*` (10 files), `tests/host_c/*` (except `cli_contract_host.c`), `tests/kernel_bpf/{e2e.c,xdp_pass.bpf.c,micro_detector_test.bpf.c}`, `experiments/benchmarks/{eval_protocol.py,eval_stats.py,baselines.py,engine_names.py,micro/xdp_bench.c}`, `ml/pipelines/macro/{verify_parity.py,eval_layer1.py,train_supervised.py,workload_corpus.py,pcap_parser.py}`. | Retain as foundational regression suites; keep green in CI. |
| **`REFACTOR`** | `tests/kernel_bpf/kern_test.c`, `tests/fixtures/{kt.h,kernel_datapath_tests.h}`, & `tests/kernel_bpf/suites/*.h` (shared BPF object across 72 `env_new()` calls `< 35s`), `tests/formal_models/epoch_bank_switch_model.py` (add assertions + `Makefile`), `tests/host_c/cli_contract_host.c` & `tests/unit/test_cli_contract.py` (`--dry-run` parity + multi-UID RBAC + real `multi_blocks_fd`), `tests/browser/*.py` (wire `.venv` Playwright single-worker), `tests/live_netns/*.py` (wire `make test-live-netns` + clean legacy refs), `ml/pipelines/micro/micro_loda_falsify.py` (align macro baseline + automate micro BPF parity), `experiments/testbed/config.env` (`set -u` safe + dual-stack RFC prefixes). | Upgrade in place during Sprint 2 with strict regression coverage. |
| **`RETIRE / ARCHIVE`** | `experiments/testbed/node2/{lapis_campaign.py,lapis_controller.py,node2_recorder.py}`, `experiments/benchmarks/{compare_baselines.py,sweep_runner.py,summarize_enforce.py,paced_eval.py,runners/run_lapis_campaign.sh,micro/target_bench_live.py}`, `experiments/testbed/node1/{node1_gen.py,attack_profiles.py}`, `experiments/testbed/node3/node3_service.py` (replaced by `nginx`/`coredns`/C UDP echo for primary benchmarks), plus obsolete legacy unit test modules in `tests/unit/testbed_and_eval/` that directly import retired scripts. | Retire obsolete runners and their legacy unit tests cleanly as the new declarative runners and replacement unit tests land; do not preserve dead legacy imports. |
| **`NEW`** | Unified 3-VM declarative provisioner & preflight (`setup_testbed_v2.sh` / preflight module), C UDP Echo dual-stack daemon, `vitest` frontend suite, `schemathesis` OpenAPI contract suite, WebUI OWASP/a11y suite, CLI non-root RBAC matrix, RFC 2544/8219 dual-stack benchmark runner, and unified Full-System Soak orchestrator. | Build clean from first principles per Sections 3–5. |

---

## 7. Core `0.x` System Scope Alignment

Remaining core system gaps are explicitly partitioned so testing and feature completion remain synchronized:

- **Included in `0.x` Scope (Implemented & Verified in Sprint 2):**
  1. **WebUI Read-Only Audit Query/Export API (`GET /api/v1/audit`):** Paginated, filterable read-only query and JSON/CSV export of daemon audit logs with RBAC enforcement, `Cache-Control: no-store`, formula-injection sanitization on all CSV text fields, explicit empty/unreadable/rotating log handling, OpenAPI 3.1 schema, and least-privilege group read access (`SupplementaryGroups=lapis-audit` in `deploy/systemd/lapis-webui.service`, surviving logrotate).
  2. **Admin Active-Session Listing & Revocation (`GET /api/v1/auth/sessions`, `POST /api/v1/auth/sessions/revoke`):** Opaque public `session_id` (never raw cookie tokens), atomic list/revoke under `sessions_lock`, strict `admin` RBAC + CSRF + `MUTATION_RATE_LIMITER`, immediate `401` rejection on subsequent HTTP requests, and bounded SSE stream termination on the next auth check frame.
  3. **Systemd & Deploy Hardening:** Add `$LAPIS_WEBUI_ARGS` pass-through (e.g., for `--trusted-proxy`) and `SupplementaryGroups=lapis-audit` in `deploy/systemd/lapis-webui.service`; add `MemoryMax` to `deploy/systemd/lapis-topology@.service`; remove stale internal contract markers from `deploy/lapis_deploy.sh`; reinstall verified `0.x` binaries on `node2` prior to live suites.
  4. **CLI Completion & RBAC Parity:** Multi-UID non-root RBAC verification and `bash`/`zsh` completion support.
- **Deferred to `0.2` (Explicitly Documented in OpenAPI & Roadmap):**
  - Multi-user CRUD management endpoint (`/api/v1/users`). Local credential file and `LoadCredential` management remain authoritative for `0.x`.
  - IPv6 Tier-2B per-source micro LODA detection and IPv6 SYN challenge support in `src/bpf/l3/ipv6.h`.

---

## 8. Four-Tier Execution Cadence

| Tier | Trigger | Environment | Target Duration | Suites Included |
| :--- | :--- | :--- | :---: | :--- |
| **Tier 1 — Fast CI Gate** | Every push / PR | Single Linux host (unprivileged) | `< 3 min` | `check-tools`, `codegen-check`, `debug`/`asan`/`release` builds, `NO_COLOR=1 make test-host`, `verify-contracts` (80/80 + RBAC), `protocol-host`, `stress-host`, `fuzz-ctl`, `TSan` (`async_log_test`, `control_plane_host`, `window_stress`), `epoch_bank_switch_model`, `vitest`, `schemathesis`, `tsc` + `vite build`, `check_anonymity.py`, `dist-blind`. |
| **Tier 2 — Kernel & ML Parity Gate** | Pre-merge / PR on BPF runner | `node2` (`sudo -n`, Linux `>= 6.4`) | `< 2 min` | `loader --load-only`, optimized full `kern_test`, `verify_parity.py --kernel` (Python == Host C == eBPF, `stress > 0`, `pcap > 0`), micro `micro_detector_test.bpf.c` parity. |
| **Tier 3 — Single-Host Live & Browser Gate** | Nightly / Pre-release | `node2` (`sudo -n` + `.venv` Playwright) | `5–10 min` | `make test-live-netns` (white/grey-box, ACL, fault injectors, crash recovery, challenge evasion, systemd) + 5 Playwright browser suites + OWASP active + `axe-core` a11y. |
| **Tier 4 — 3-VM RFC & Soak Campaign** | Milestone / Paper Artifact | 3-VM (`node1`, `node2`, `node3`) or CloudLab | `30 min – 24 h` | Preflight + RFC 2544/8219 dual-stack baseline + RFC 9411 4-family attack matrix (Deterministic vs ML separated) + 2-VM Host-Shield + Full-System Soak. |

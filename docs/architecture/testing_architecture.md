# LAPIS Testing, Scenario Matrix, and Evaluation Architecture

**Document Type:** Architecture & Evaluation Specification (Single Source of Truth)
**Release Track:** LAPIS (active development, current control-plane and dataplane contract)

> The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals, as shown here.

This document is the unified Single Source of Truth (SSOT) for verifying, hardening, and benchmarking **LAPIS** across its eBPF/XDP dataplane, control-plane daemon, inline machine learning engines, CLI, WebUI, deployment units, and live multi-node anti-DDoS deployments. It combines the high-level architecture, dual-stack network/service inventory, all **19 engine configurations**, attacker source regimes, complete **11-group scenario catalog (`S1`–`S11`)**, **metrics catalog with formulas**, and exact time-budgeted execution profiles in one canonical reference to eliminate cross-document drift.


## 1. Normative Standards and References

Every verification pillar, scenario, metric, and pass/fail threshold is anchored to established industry and research standards:

| Domain | Normative Reference | Application in LAPIS |
| :--- | :--- | :--- |
| **Network Interconnect & IPv6** | RFC 2544 (§§9.1, 26), RFC 6815, RFC 5180, RFC 8219 (§1.1, §5.1.1) | Isolated lab benchmarking, Ethernet frame sizes up to 1518 B (IPv4 `64B`–`1518B`; IPv6 `64B` L3-only baseline per RFC 5180 / `84B` UDP+ID minimum per RFC 8219 §5.1.1 + `IMIX`), NDR baseline with supplemental PDR and latency histograms; RFC 8219 §1.1 dual-stack referral to RFC 2544/5180 plus applicable RFC 8219 forwarding measurements. |
| **Security Device Benchmarking** | RFC 9411 (§5, Appendix A), RFC 4732 | Security benchmark profiles, testbed capacity calibration (§5), and mitigation effectiveness methodology (Appendix A), extended by LAPIS-defined `baseline → sustain → recovery` schedules and deterministic-vs-ML mode separation. |
| **Benchmark Addressing & Isolation** | RFC 5180, RFC 6598, RFC 6192, RFC 5358, BCP 38 (RFC 2827), RFC 5227 | Dedicated IPv4/IPv6 benchmarking blocks, shared-`/24` CGNAT neighbor tests, OOB management separation (with separate VM CPU/queue isolation checks), lab-contained reflection/anti-spoofing tests, and ARP anti-spoof validation. |
| **Packet Parsing & ACL Semantics** | RFC 8200, RFC 5095, RFC 7112, RFC 6980, RFC 1858, RFC 3128, RFC 8519, RFC 9899 | Malformed IPv4/IPv6 fragment torture, Routing Header Type 0 rejection, split-header rejection, Neighbor Discovery / MLD fragment rejection, and ACL evaluation semantics. |
| **Control Plane & HTTP APIs** | RFC 6241 (§8.4 adopted semantics), RFC 9457 | Adopted confirmed-commit trial expiry, disconnect handling, persist-id, and automatic rollback semantics (without implementing NETCONF); structured `application/problem+json` error contracts. |
| **Web Security & Accessibility** | OWASP ASVS 4.0.3, OWASP WSTG 4.2, W3C WAI / WCAG 2.1 AA (smoke) | Active browser/API security verification mapped to ASVS/WSTG controls (auth/session V2–V3, access control V4, input/API V5/V13, headers V14) plus automated a11y smoke checks (full WCAG conformance requires manual review). |
| **ML Security & Reproducibility** | Arp et al. (USENIX Security '22), ACM Artifact Evaluation v1.1 | Leakage prevention (pre-action invariance), base-rate realism, temporal/source splits, and out-of-distribution evaluation (thresholds are LAPIS engineering targets); ACM Functional/Available/Reproduced evidence (manifest, clean-room recipe, raw results). |


## 2. Hardware Profiles, Scope Boundaries, and NIC Offload Policy

Benchmark claims MUST explicitly declare the execution profile so virtualized single-queue ceilings are never conflated with bare-metal line-rate capabilities.

| Profile | Role & Topology | Compute & Memory | NIC & Queue Model | Validated Claims & Scope |
| :--- | :--- | :--- | :--- | :--- |
| **Local 3-VM Lab Profile (Primary Dev & CI Live)** | `node1` (Generator), `node2` (DUT), `node3` (Target) on isolated virtual L2 bridges + OOB `ens19` | `node1`: 4 vCPU, 3.8 GiB RAM; `node2`: 2 vCPU, 3.8 GiB RAM; `node3`: 2 vCPU, 3.8 GiB RAM; Linux `>= 6.4` (verified `6.8`) | `virtio_net`, **`combined_q = 1`** (single RX/TX queue per NIC) | Functional correctness, RFC 9411 attack mitigation effectiveness, benign availability/latency preservation, CGNAT collateral isolation, competitive comparisons under single-queue VirtIO (`~50k–250k pps` range), and soak durability. **MUST NOT** be extrapolated as 10–40 Gbps hardware throughput claims. |
| **Bare-Metal Multi-Queue Profile (Paper / CloudLab Scale)** | 3 physical nodes connected via 10/25/40GbE NICs (e.g., `mlx5_core` / `i40e` / `ixgbe`) | Multi-core physical CPUs (`>= 8` cores per node), pinned IRQs and isolated NUMA | Multi-queue RSS (`>= 4–16` combined queues), native XDP (`XDP_FLAGS_DRV_MODE`) | Multi-core linear scaling, 10–40 Gbps NDR/PDR throughput, multi-Mpps volumetric drop capacity, and hardware per-CPU map contention analysis. |

### NIC Offload Policy (`virtio_net` Safe)
- **Deterministic Baseline Profile (Default for RFC 2544 / RFC 8219 / RFC 9411):** Preflight MUST disable segmentation and coalescing without failing under `set -e` on drivers where `rx-gro-hw` is unsupported or ignored:
  ```bash
  ethtool -K "$IFACE" tso off gso off gro off
  ethtool -K "$IFACE" rx-gro-hw off 2>/dev/null || true
  ```
  followed by verifying effective state (`gro`, `gso`, `tso`, `lro`, `rx-vlan-offload`: `off`) via `ethtool -k "$IFACE"` across data-plane interfaces of `node1`, `node2`, and `node3`, matching LAPIS offload preflight in `src/daemon/net/netif_xdp.c`.
- **Multi-Buffer / `xdp.frags` Profile (Dedicated ACL Track — `S4.4`):** Explicitly enables `gro on`, verifies **observed non-linear / multi-buffer XDP frame delivery**, and validates `bpf_dynptr_from_xdp()` and `bpf_dynptr_slice()` in **`src/bpf/acl/*`** *(noting transparently that the DDoS S0 parser operates on linear `ctx->data..ctx->data_end` bounds)*.


## 3. Clean-Slate Network Topology, IP Inventory, and Routing Contract

Existing physical/virtual L2 bridges are retained **strictly as point-to-point transit links**, while all test endpoints use dedicated RFC-compliant routed address spaces. This eliminates multi-homed ARP flux without requiring hypervisor re-cabling.

```mermaid
flowchart LR
    subgraph MGMT["Management Plane (OOB RFC 6192: 10.0.0.0/24 & fd00:10::/64)"]
        M1["node1:ens19 10.0.0.101"]
        M2["node2:ens19 10.0.0.102 (SSH/Metrics/lapisctl)"]
        M3["node3:ens19 10.0.0.103"]
    end

    subgraph N1["node1 (4 vCPU — Generator & Reflectors)"]
        B["Pure Benign Pool (198.18.10.0/24 & 2001:2:0:10::/64)"]
        C["CGNAT Shared /24 (100.64.24.0/24 & 2001:2:0:64::/64)"]
        A["Botnet & Spoofed (198.19.0.0/16 & 2001:2:0:a000::/52)"]
        R["Isolated Reflectors (198.18.200.0/24 & 2001:2:0:c800::/64)"]
        N1IF["ens21 (192.168.10.1 | 2001:2:0:1::1) — ens18 DOWN"]
    end

    subgraph N2["node2 (2 vCPU — LAPIS DUT)"]
        N2OUT["ens18 outside (192.168.10.2 | 2001:2:0:1::2)"]
        DUT["XDP Ingress + ACL + Tier 2A/2B + TCX Egress"]
        N2IN["ens20 inside (192.168.20.2 | 2001:2:0:2::2)"]
    end

    subgraph N3["node3 (2 vCPU — Target Server)"]
        N3IF["ens18 (192.168.20.3 | 2001:2:0:2::3)"]
        SVC["Protected VIP 198.18.20.10 & 2001:2:0:20::10 (nginx, coredns, sshd, udp-echo, iperf3)"]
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

### 3.1 Dual-Stack Node, Interface, and IP Allocation Inventory

| Node & Role | Interface / Namespace | State | IPv4 Allocation | IPv6 Allocation (RFC 5180) | Purpose |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **`node1`** (Generator & Reflectors, 4 vCPU, 3.8 GiB) | `ens19` | UP | `10.0.0.101/24` | `fd00:10::101/64` | Out-of-band (OOB) management & orchestration (RFC 6192). Never altered by test scripts. |
| | `ens18` | **DOWN** | — | — | Administratively disabled to prevent duplicate routes and ARP flux. |
| | `ens21` | UP | `192.168.10.1/24` | `2001:2:0:1::1/64` | Outside point-to-point transit link to `node2:ens18`. |
| | Pure Benign Pool (`ens21`/netns) | UP | `198.18.10.10–.73/24` (64 IPs) | `2001:2:0:10::10–::4f/64` | Legitimate clients that never send attack traffic (true FPR & availability). |
| | CGNAT Shared-`/24` Pool (`ens21`/netns) | UP | `100.64.24.10–.41` (benign) & `.100–.163` (bots) | `2001:2:0:64::10–::2f` (benign) & `::100–::13f` (bots) | IPv4 shared-`/24` collateral-immunity tests (RFC 6598; requires Tailscale policy-routing + `ts-input` data-plane bypass, §3.2; single-IP NAT multiplexing requires a separate scenario). |
| | Botnet & Spoofed Pool (`ens21` TX) | TX | `198.19.1.0/24–64.0/24` (routable bots) & `198.19.128.0/17` (spoofed random) | `2001:2:0:a000::/56` (bots) & `2001:2:0:a100::/56` (spoofed) | Distributed volumetric, protocol, evasion, and spoofed-source floods. |
| | Controlled Reflectors (`netns`) | UP | `198.18.200.1–.16/24` | `2001:2:0:c800::1–::10/64` | Lab-contained DNS & NTP amplification reflectors (RFC 5358 / BCP 38). |
| **`node2`** (DUT / Firewall, 2 vCPU, 3.8 GiB) | `ens19` | UP | `10.0.0.102/24` | `fd00:10::102/64` | OOB management: SSH `:22`, Prometheus exporter, `lapisctl` socket `/run/lapis/lapisd.sock`. *(Note: `lapis-webui` binds to `127.0.0.1` or `node2`'s dedicated Tailscale IP outside `100.64.24.0/24` per `server.py` bind validation.)* |
| | `ens18` (outside) | UP | `192.168.10.2/24` *(+ VIP `198.18.20.10/32` in Host-Mode)* | `2001:2:0:1::2/64` *(+ VIP `2001:2:0:20::10/128 nodad` in Host-Mode)* | Primary XDP ingress attachment (+ `tcx/egress` & cgroup `sock_ops` in Host-Mode). |
| | `ens20` (inside) | UP *(Inline)* / **DOWN** *(Host)* | `192.168.20.2/24` | `2001:2:0:2::2/64` | Inside transit to `node3` and XDP reverse-evidence observer in Inline 3-VM mode. |
| **`node3`** (Target Server, 2 vCPU, 3.8 GiB) | `ens19` | UP | `10.0.0.103/24` | `fd00:10::103/64` | OOB management & target service telemetry scrapes. |
| | `ens18` | UP | `192.168.20.3/24` | `2001:2:0:2::3/64` | Inside transit link from `node2:ens20`. |
| | `lo` (Target VIP, Inline 3-VM) | UP | **`198.18.20.10/32`** | **`2001:2:0:20::10/128`** | Protected VIP hosting all 6 target services in Inline 3-VM mode. |

### 3.2 Mandatory Routing, Tailscale Policy-Routing, Bogon, and Sysctl Contract

1. **Tailscale Policy-Routing Guard (`100.64.24.0/24`):**
   - Because `100.64.24.0/24` lies inside `100.64.0.0/10`, active `tailscaled` installs `ip rule` priority `5270: from all lookup 52` ahead of table `main` (`32766`).
   - Provisioning (`setup_testbed_v2.sh`) MUST install high-priority rules on `node1`, `node2`, and `node3`:
     ```bash
     ip rule add to 100.64.24.0/24 lookup main pref 5000
     ip rule add from 100.64.24.0/24 lookup main pref 5000
     ```
     and preflight MUST verify `ip route get 100.64.24.10` resolves via the data-plane transit interface (never `tailscale0`).
   - `lapis-webui` MUST bind only to `127.0.0.1` or `node2`'s dedicated Tailscale host IP (strictly outside `100.64.24.0/24`).
2. **`node1` (Generator):**
   - Bring `ens18` administrative state **`DOWN`** and remove duplicate `192.168.20.0/24` routes via `ens18`.
   - Forward routes via `ens21`: `198.18.20.0/24 via 192.168.10.2 dev ens21` and `2001:2:0:20::/64 via 2001:2:0:1::2 dev ens21`.
   - Bind pure benign, CGNAT, and botnet client pools via secondary interface addresses or dedicated Linux network namespaces routed over `ens21`.
3. **`node2` (DUT — Inline 3-VM Mode):**
   - Enable forwarding: `net.ipv4.ip_forward = 1`, `net.ipv6.conf.all.forwarding = 1`.
   - **Disable reverse-path filtering on data-plane interfaces:** `rp_filter = 0` on `all`, `default`, `ens18`, and `ens20` so kernel routing does not silently drop spoofed-source test packets before or after LAPIS inspection.
   - **Explicit return routes to `node1` (`192.168.10.1` / `2001:2:0:1::1` via `ens18`):**
     - IPv4: `198.18.10.0/24`, `100.64.24.0/24`, `198.19.0.0/16`, `198.18.200.0/24`.
     - IPv6: `2001:2:0:10::/64`, `2001:2:0:64::/64`, `2001:2:0:a000::/52`, `2001:2:0:c800::/64`.
   - **Explicit forward routes to `node3`:** `198.18.20.0/24 via 192.168.20.3 dev ens20` and `2001:2:0:20::/64 via 2001:2:0:2::3 dev ens20`.
   - **LAPIS Bogon Allowlist & Gateway IP Contract (`NBOGON_ALLOW = 4`, `cfg_validate.c`):** Validation rejects any `ddos allow` entry containing `protected_ip` (`198.18.20.10`) or `gateway_ip`, so `198.18.0.0/15` MUST NOT be used as a single allow entry. In **Inline 3-VM** mode, `node2:ens18` acts as the outside L3 gateway (`gateway_ip = 192.168.10.2`, matching `include/lapis/userspace/config.h` and outside ARP target capture in `src/bpf/proto/common.h`; setting `gateway_ip` to `192.168.10.1` in Inline mode would exempt `node1`'s transit IP from dynamic blocking). Running config MUST configure the **4 exact non-overlapping source subnets** using dotted-quad netmasks:
     - Slot 0: `198.18.10.0 255.255.255.0` (Pure Benign)
     - Slot 1: `100.64.24.0 255.255.255.0` (CGNAT Shared-`/24`)
     - Slot 2: `198.19.0.0 255.255.0.0` (Botnet & Spoofed)
     - Slot 3: `198.18.200.0 255.255.255.0` (Controlled Reflectors)
     *(Note: pass `--allow-private` only for `SET acl fqdn add` entries resolving to RFC 6890 private/CGNAT addresses; standard CIDR rules via `SET acl rule add` do not require `--allow-private`.)*
   - Register protected UDP services (`53`, `9000–9002`) in the active config bundle (`net service add`, not test-only `svc_policy`), and prove via verdicts + reverse-evidence counters that VIP traffic traverses the measured protection path.
4. **`node3` (Target Server — Inline 3-VM Mode):**
   - Bind VIPs `198.18.20.10/32` and `2001:2:0:20::10/128` on `lo`.
   - Explicit return routes for all four client/attacker/reflector prefixes via `node2` (`192.168.20.2` / `2001:2:0:2::2` dev `ens18`).
5. **Orchestration & Preflight Hygiene:** Because non-interactive SSH to `node2`'s OOB address may be restricted when orchestrating locally from `node2`, runners MUST support explicit local DUT execution while verifying round-trip routes, management-plane isolation, zero lab-prefix leakage onto default/Tailscale routes, and clean state restoration when switching modes.

### 3.3 Two Supported Evaluation Topologies

- **Mode 1 — Network-Based Inline Protection (3-VM):** `node1 → node2 (XDP ens18 + ens20, forwarding enabled, gateway_ip = 192.168.10.2) → node3 (VIP 198.18.20.10 / 2001:2:0:20::10)`. Validates inline forwarding, symmetric reverse-evidence observation across `ens20`, and multi-service protection. *(Note: when IPv6 `local_scope` is empty in inline mode, document the exact scope of IPv6 guards so results are not misread as VIP-exclusive filtering.)*
- **Mode 2 — Host-Based Local Shield (2-VM):** `node2:ens20` administratively DOWN; **VIPs `198.18.20.10/32` and `2001:2:0:20::10/128` MUST be bound directly on `node2:ens18` (NOT `lo`)** so netlink `local_scope` (`ifa_index`) discovers them (using `nodad` or waiting for IPv6 DAD completion and `local_scope` readiness), and **`gateway_ip` MUST be set to upstream router `192.168.10.1` (`node1:ens21`)** to align with `scope->gateway_mac` for RFC 5227 ARP anti-spoof (`src/bpf/proto/arp.h`, `src/bpf/policy/stage_policy.h`). Target services (`nginx`, `coredns`, dedicated benchmark `sshd`, C UDP Echo, `iperf3`) bind strictly to the VIPs on `node2:ens18` (never wildcard `0.0.0.0`/`::` to avoid colliding with `lapis-webui` on `8080`, Tailscale `8443`, `systemd-resolved` `127.0.0.53:53`, or management `sshd:22`). LAPIS attaches XDP ingress + `tcx/egress` on `ens18` and cgroup `sock_ops` (noting `sock_ops` reverse evidence covers IPv4 and IPv4-mapped flows). Validates single-host self-protection and RFC 6192 management survivability on `ens19`.


## 4. Target Service Stack, Traffic Generation, and Attacker Source Regimes

To satisfy **RFC 9411 §5** (neither target services nor traffic generators may become the bottleneck before the DUT), legacy single-process Python servers (`node3_service.py`) are retired from primary performance benchmarks and replaced with **6 production dual-stack daemons bound strictly to VIPs per address family**. Telemetry endpoints bind exclusively to the mode-scoped OOB IP (`10.0.0.103` in Inline 3-VM mode; `10.0.0.102` in Host 2-VM mode).

### 4.1 Six VIP-Bound Target Services (`node3` in 3-VM Mode; `node2:ens18` VIP in 2-VM Host Mode)

| # | Service | Daemon / Binary | VIP Port & Protocol | Dual-Stack | OOB Telemetry Endpoint | Measurement Role |
| :-: | :--- | :--- | :--- | :---: | :--- | :--- |
| 1 | **HTTP** | `nginx` (`lapis-bench-nginx`) | TCP `8080` (HTTP/1.1 & h2c) | IPv4 + IPv6 | `http://<OOB>:8081/stub_status` | Short transactions (1 KiB & 16 KiB static payloads), BSR, p50/p95/p99 latency |
| 2 | **HTTPS** | `nginx` (`lapis-bench-nginx`) | TCP `8443` (HTTP/2 + TLS 1.3) | IPv4 + IPv6 | `http://<OOB>:8081/stub_status` | TLS handshake survival, encrypted HTTP/2 latency & availability under flood |
| 3 | **DNS** | `coredns` (`lapis-bench-coredns`) | UDP + TCP `53` (`lab.lapis.internal`) | IPv4 + IPv6 | `http://<OOB>:9153/metrics` | Authoritative A/AAAA/TXT benign queries + DNS amplification resilience (zero upstream recursion stalls) |
| 4 | **SSH** | Dedicated `sshd` (`lapis-bench-sshd`) | TCP `2222` (key-only lab user) | IPv4 + IPv6 | Process & auth logs | Stateful handshake survival & high-CPS SSH connection-flood protection (isolated from OOB `ens19:22`) |
| 5 | **UDP App** | `udp_echo_srv` (C `epoll` + `recvmmsg`/`sendmmsg`) | UDP `9000`, `9001`, `9002` | IPv4 + IPv6 | `http://<OOB>:9190/status` (JSON) | Interactive UDP RTT/jitter, exact packet loss, per-port RX/TX reconciliation |
| 6 | **TCP Bulk** | `iperf3 -s` (`lapis-bench-iperf3`) | TCP `5201` (VIP-bound) | IPv4 + IPv6 | Client/server JSON report | Sustained TCP goodput (Mbps), TCP retransmissions, & long-flow fairness |

### 4.2 Traffic Generation Stack (`node1` — 4 vCPU)

| Workload Class | Generator | Source Pool | Verification Guard |
| :--- | :--- | :--- | :--- |
| **Volumetric Floods (RFC 2544 / 9411)** | Kernel `pktgen` (module verified present) or C `sendmmsg`/`PACKET_MMAP` TX engine | `198.19.0.0/16` & `2001:2:0:a000::/52` | Record generator TX drops (`tx_dropped`, `qdisc` drops); any run with generator TX loss `> 0.1%` MUST be flagged invalid. |
| **Benign HTTP/HTTPS Load** | `k6` or `wrk` (multi-IP source binding across `198.18.10.10..73` & CGNAT `.10..41`) | Pure Benign + CGNAT Benign | Reports per-second success rate, HTTP status distribution, and p50/p95/p99 latency. |
| **Benign DNS / UDP / TCP Bulk / SSH** | C/Go async DNS probe (`dnsperf` or native async C probe), `iperf3`, lightweight C UDP Echo client, parallel SSH probe | Pure Benign + CGNAT Benign | Continuous 1s sampling interval (RFC 9411 §4.5); zero per-request disk I/O. |
| **Protocol Torture & Evasion** | `scapy` / raw C packet crafter | Botnet & Spoofed pools | Deterministic seeds; generates malformed fragments, IPv6 RH0, split headers, ND/MLD fragments, VLAN/QinQ/PBB/MPLS, and spoofed challenge responses. |

### 4.3 Attacker Source Regimes and Controlled Parameter Randomization

| Regime | Source Pool | Target Attack Classes | Primary Mechanism Verified |
| :--- | :--- | :--- | :--- |
| **A. Non-Spoofed (Routable)** | `198.19.1.0/24–64.0/24`, CGNAT `100.64.24.100–.163`, IPv6 `2001:2:0:a000::/56` | TCP SYN/HTTP/SSH floods, UDP flood, ICMP flood, CGNAT mixed, low-and-slow pulsing | Per-source Tier-2B micro `LODA`, CGNAT neighbor immunity (`0%` false block), per-IP precision/recall/FPR, valid challenge completion vs bot rejection. |
| **B. Spoofed Source** | Random `198.19.128.0/17`, forged reflectors `198.18.200.1–.16`, martians/self-IP (`127.0.0.1`, VIP as src, `::1`), L2 ARP spoof on `192.168.10.0/24`, IPv6 `a100::/56` | Spoofed SYN, Spoofed SYN-ACK/ACK/RST, Spoofed UDP/ICMP, DNS & NTP Amplification, ARP Flood/Spoof, Challenge-evasion | Tier-2A macro detectors (`R`/`HST`/`LODA`/`DT`/`RF`/`MLP`), stateless SYN challenge, reflection/bogon/anti-spoof guards, LRU map exhaustion resilience under high-cardinality random sources. |
| **C. Randomized / Adaptive** *(deterministic per-repeat `--seed`)* | Hybrid routable + spoofed pools | Multi-vector morphing, adaptive pulsing, evasion | Prevents signature overfitting while maintaining full ACM AE repeatability via seeded PRNG. |

**Controlled Randomization Dimensions (Regime C — logged verbatim in `run_manifest.json`):**
1. **Payload / Frame Size:** Uniform & bimodal (`64B–1400B` IPv4; `84B–1400B` IPv6).
2. **Inter-Arrival Time (IAT) & Burstiness:** Constant Bit Rate (CBR), Poisson, and Pareto / ON-OFF pulsing (`2s–15s` burst/pause cycles).
3. **Source IP Rotation:** Fast rotation (`0.3s–1.8s` per cohort) and per-packet random source in spoofed mode.
4. **Port Randomization:** Ephemeral source ports (`1024–65535`) and destination port sweeps across open VIP ports (`8080`, `8443`, `53`, `2222`, `9000–9002`, `5201`) plus closed ports.
5. **Header Jitter:** Randomized TTL/Hop-Limit (`32–255`, except RFC-mandated `255` on valid ND), IP ID, TCP initial sequence/window size, and mixed TCP flag combinations.
6. **Vector Morphing Cadence:** Random attack-vector transitions every `5s–10s`.


## 5. Engine Configuration Matrix (22 Configurations)

### 5.1 LAPIS Configurations (12 Active + 1 Diagnostic Shadow) and Benchmark Opt-In

In LAPIS, the kernel dataplane (`include/lapis/ml/macro_detector.h` and `src/bpf/timer.h`) implements all **six** macro engines (**`R`**, `DT`, `RF`, `MLP`, `HST`, `LODA`) plus per-source micro `LODA` under the same active struct layouts.

To preserve production hardening while enabling complete empirical live comparison:
- **Production Default (Strict):** `lapis_run` and `lapisctl ddos macro-engine` / `SET macro-engine` MUST accept only the three label-free production engines (`--macro-engine rule` for **`R`**, `hst`, `loda`) and MUST reject static supervised models (`dt`, `rf`, `mlp`). *(Both `lapis_run` and `lapisctl ddos macro-engine` accept `rule` alongside `r-plus`.)*
- **Benchmark Opt-In (`--allow-supervised-engines`):** CLI opt-in flag on `lapis_run` (`src/daemon/main.c` + `src/daemon/telemetry/daemon_state.c`) that unlocks `--macro-engine dt|rf|mlp` in both `macro-only` and `two-tier` detection modes for live 3-VM and 2-VM experiments. This flag MUST NOT be enabled in production systemd units (`deploy/systemd/lapisd.service`), MUST be recorded in every run manifest, and MUST leave default rejection intact when omitted.

Per **RFC 9411 §3**, all evaluation tables MUST separate LAPIS results into three explicit tracks:

| # | Config Selector | Detection Mode | Macro Method (CLI Arg) | Micro Tier-2B | Track Classification | Opt-In Flag Required |
| :-: | :--- | :--- | :--- | :---: | :--- | :---: |
| 1 | `lapis-macro-only-rule` | `macro-only` | **`R`** (`--macro-engine rule`) | Off | Deterministic Control | No |
| 2 | `lapis-macro-only-hst` | `macro-only` | `HST` (`--macro-engine hst`) | Off | Adaptive Online ML | No |
| 3 | `lapis-macro-only-loda` | `macro-only` | `LODA` (`--macro-engine loda`) | Off | Adaptive Online ML | No |
| 4 | `lapis-macro-only-dt` | `macro-only` | `DT` (`--macro-engine dt`) | Off | Supervised Reference ML | **`--allow-supervised-engines`** |
| 5 | `lapis-macro-only-rf` | `macro-only` | `RF` (`--macro-engine rf`) | Off | Supervised Reference ML | **`--allow-supervised-engines`** |
| 6 | `lapis-macro-only-mlp` | `macro-only` | `MLP` (`--macro-engine mlp`) | Off | Supervised Reference ML | **`--allow-supervised-engines`** |
| 7 | `lapis-two-tier-rule` | `two-tier` | **`R`** (`--macro-engine rule`) | Per-Source `LODA` | Deterministic + Online Micro | No |
| 8 | `lapis-two-tier-hst` | `two-tier` | `HST` (`--macro-engine hst`) | Per-Source `LODA` | Adaptive Online ML (Two-Tier) | No |
| 9 | `lapis-two-tier-loda` | `two-tier` | `LODA` (`--macro-engine loda`) | Per-Source `LODA` | Adaptive Online ML (Two-Tier) | No |
| 10 | `lapis-two-tier-dt` | `two-tier` | `DT` (`--macro-engine dt`) | Per-Source `LODA` | Supervised Macro + Online Micro | **`--allow-supervised-engines`** |
| 11 | `lapis-two-tier-rf` | `two-tier` | `RF` (`--macro-engine rf`) | Per-Source `LODA` | Supervised Macro + Online Micro | **`--allow-supervised-engines`** |
| 12 | `lapis-two-tier-mlp` | `two-tier` | `MLP` (`--macro-engine mlp`) | Per-Source `LODA` | Supervised Macro + Online Micro | **`--allow-supervised-engines`** |
| *Diag* | `lapis-shadow-rule` | `shadow` | **`R`** (`--macro-engine rule`) | Observe-Only | Diagnostic Overhead / Passive | No |

### 5.2 Ten External Competitor Baselines and Capability Matrix (`node2`)

Every report MUST declare per-engine capability (`supported` vs `unsupported`) across topology and IP family—IPv4-only engines MUST NOT be silently scored as zero-drop or zero-block in IPv6 tables.

| # | Comparator | Actual Hook / Layer (`baselines.py`) | Inline 3-VM | Host 2-VM | IPv4 VIP | IPv6 VIP | Required Alignment Before Campaign |
| :-: | :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| 13 | **`none`** | Linux routing / stack | Yes | Yes | Yes | Yes | Unprotected baseline |
| 14 | **`nftables`** | `table inet lapis_bench`, **`hook prerouting priority raw` + `notrack`** | Yes | Yes | Yes | Yes | Dual-stack `ip`/`ip6` sets and rules for VIP `198.18.20.10` / `2001:2:0:20::10` implemented in `baselines.py` |
| 15 | **`nftables-tuned`** | `table inet lapis_bench`, raw/filter + SYNPROXY & tuned rate limits | Yes | Yes | Yes | Yes | Tuned dual-stack ruleset with SYNPROXY cookie validation (`baselines.py`) |
| 16 | **`xdpfw`** | XDP driver/generic | Yes | Yes | Yes | Yes | Dual-stack `dst_ip` / `dst_ip6` VIP matchers implemented in `baselines.py` |
| 17 | **`xdp-filter`** | XDP (`-p allow`, exact-IP source blacklist) | Yes | Yes | Yes | Yes* | *Supports **exact source IPs only** (no CIDR prefixes; NEVER add destination VIP to `-p allow` blacklist or all benign+attack traffic is dropped); populate attacker source IPs from active pool |
| 18 | **`ebpf-firewall`** | XDP | Yes | Yes | Yes | **Unsupported** | Parser is IPv4-only; explicitly mark `unsupported` in IPv6 tables |
| 19 | **`suricata`** | NFQUEUE (`forward`/`input`, `fail_open=false`) | Yes | Yes | Yes | Yes | Dual-stack IPv4/IPv6 IPS rules and `home_net` implemented in `baselines.py` (not L2 AF_PACKET copy-mode) |
| 20 | **`suricata-tuned`** | NFQUEUE multi-queue (`--queue-balance`), tuned IPS thresholds | Yes | Yes | Yes | Yes | Tuned dual-stack IPS thresholds & multi-queue NFQUEUE (`baselines.py`) |
| 21 | **`snort3`** | NFQUEUE (`forward`/`input`, `fail_open=false`) | Yes | Yes | Yes | Yes | Dual-stack IPv4/IPv6 IPS rules implemented in `baselines.py` |
| 22 | **`snort3-tuned`** | NFQUEUE multi-queue (`--queue-balance`), tuned IPS thresholds | Yes | Yes | Yes | Yes | Tuned dual-stack IPS thresholds & multi-queue NFQUEUE (`baselines.py`) |


## 6. Seven-Pillar Verification Architecture & Complete Scenario Catalog (`S1`–`S11`)

### 6.1 Pillars 1–5 — Single-Host, Control-Plane, ML Parity, CLI, and WebUI Gates

- **Pillar 1 — Data Plane (eBPF/XDP, ACL, Memory Model, Parser Torture):**
  - Verifier acceptance on Linux `>= 6.4` (verified `6.8`), optimized `kern_test` (reused BPF objects with explicit per-map-family reset contract, isolated fresh loads for timer/initial-generation/frozen-scope cases, and shuffled-order state-leak verification), host emulation under `ASan`/`UBSan`/`TSan` (`setarch $(uname -m) -R`), formal epoch bank-switching assertions (`epoch_bank_switch_model.py` covering idle/active CPU schedules and bank reuse), and RFC parser torture (IPv4 tiny/overlap fragments, IPv6 extension-header chains `> 6`, RH0, RFC 7112 split headers, RFC 6980 ND/MLD fragments, VLAN VID=0/QinQ/PBB/MPLS, ACL priority/LPM/rate-limit/DSCP/schedule).
  - *Pass Criteria:* `0` verifier errors, `0` failed kernel assertions, `0` ASan/UBSan/TSan warnings, `100%` fail-closed drops on malformed frames, `0` misclassified frames.
- **Pillar 2 — Control Plane, Transactions, Chaos, and Fault Injection:**
  - Two-phase `stage/validate/commit/confirm/rollback` transactions and deadline auto-rollback (RFC 6241 §8.4), `SIGKILL` crash + `bpffs` link adoption without dataplane drop, `LD_PRELOAD` fault injectors (`fault_storage_sync`, `stall_config_sync`, `stall_log_flush`, `fault_inline_recovery`, `pause_first_attach`), shared-storage recovery, systemd restart recovery, and management-plane responsiveness under dataplane saturation (RFC 6192).
  - *Pass Criteria:* Restart/adoption recovery `< 5s`, `0` lost active rules, `0%` config corruption on injected I/O stalls, control socket `p99 < 500ms` during attack saturation.
- **Pillar 3 — Inline ML Evaluation, Parity, and Anti-Leakage Audit:**
  - Automated Track A bit-exact parity across **Python integer reference == Host C == Linux kernel eBPF (`--kernel`)** covering edge cases, synthetic stress (`stress > 0`), real PCAP traces (`pcap > 0`), and micro per-source parity (`micro_detector_test.bpf.c`).
  - Arp et al. (USENIX Security '22) invariant suite: zero post-action drop counters (`F_DROP`) in feature vectors, flash-crowd (`5×–10×` benign surge) FPR `< 0.5%`, boiling-frog drift bounded by Macro asymmetric EWMA step cap (`max_step_up = 8` vs `max_step_down = 16`) and Micro cold-start anchor clamp (`|mu - anchor_mu| <= 2048`), and macro recall `>= 85%`.
  - *Pass Criteria:* **`0` bit-exact mismatches** across Python/Host-C/Kernel-eBPF; Flash-crowd FPR `< 0.5%`; macro recall `>= 85%`; Macro step-cap and Micro `anchor_mu` drift strictly within bounds.
- **Pillar 4 — CLI Contract and Non-Root RBAC Matrix:**
  - Registry completeness (`80/80` entries in `src/cli/cli_registry.h`), wire parity (`--dry-run` including explicit fixture generation for `tx stage`/`tx batch`/`tx delete-revision`), local commands (`help`, `shell`, global `--completion bash|zsh`), 4-tier `SO_PEERCRED` RBAC verification (`CTL_TIER_NONE`, `CTL_TIER_RO`, `CTL_TIER_OPS`, `CTL_TIER_ADMIN` with simulated-credential resolver tests on host gates and real OS UIDs on privileged gates), production-faithful `multi_blocks_fd = -1` rejection parity (plus real BPF map verification in privileged mode), PTY/linenoise under color and `NO_COLOR=1`, and adversarial `fuzz_ctl_host`.
  - *Pass Criteria:* `80/80` registry commands covered; `100%` unauthorized/insufficient-tier commands rejected; `0` ASan/UBSan parser crashes.
- **Pillar 5 — WebUI, OpenAPI 3.1, OWASP Security, and Accessibility:**
  - Frontend `vitest` unit/component suite under `src/webui/frontend/tests/` (isolated from `tsc --noEmit` and production `vite build`), OpenAPI 3.1 contract fuzzing via `schemathesis` across all `57` active paths (`60` operations) on isolated temp server/socket/DB, sequential single-worker Playwright Chromium E2E across all 6 suites (`cli_webui_sync`, `commit_preparation`, `confirmation`, `exhaustion`, `probe_freshness`, `webui_accessibility`) at `1280px` and `320px` viewports, OWASP ASVS 4.0.3 / WSTG 4.2 active regression suite (CSP3, XSS, CSRF, login/mutation `429`, untrusted proxy header rejection, opaque `session_id` + atomic admin revocation, CSV formula sanitization on `/api/v1/audit?format=csv`, SSE concurrency limit `> 8`), and `axe-core` WCAG 2.1 AA smoke checks.
  - *Pass Criteria:* `0` High/Critical OWASP findings, `0` schema violations in `schemathesis`, `100%` Playwright (`6×2`) & `vitest` pass, `0` critical a11y smoke violations.

### 6.2 Pillars 6–7 — Complete Live Anti-DDoS & Soak Scenario Catalog (`S1`–`S11`)

#### Group S1 — Baseline Forwarding, Offload, and Breaking-Point Capacity (RFC 2544 / 5180 / 8219)
- **`S1.1` Clean Benign Baseline (IPv4 & IPv6):** All 6 benign services running concurrently with `0` attackers. Verifies `0%` false-positive drops, baseline BSR `>= 99.9%`, baseline latency, and CPU overhead.
- **`S1.2` RFC 2544 / 5180 / 8219 Frame-Size Sweep:** Binary-search **NDR** (0% loss) + supplemental **PDR** (`0.1%` and `1.0%` loss) and latency histograms across standard L2 Ethernet frame sizes (including 4B FCS):
  - **IPv4 (RFC 2544):** `64B, 128B, 256B, 512B, 1024B, 1280B, 1518B` + `IMIX`.
  - **IPv6 (RFC 5180 / RFC 8219):** **`64B` (RFC 5180 Ethernet baseline, L3-only since `14B Eth + 40B IPv6 + 8B UDP + 4B FCS = 66B`) / `84B` (RFC 8219 §5.1.1 recommended minimum carrying UDP frame-ID/timestamp or 802.1Q)**, `128B, 256B, 512B, 1024B, 1280B, 1518B` + `IMIX`.
- **`S1.3` Breaking-Point Sweep + Extended Wire-Max:** Two-stage capacity stress under mixed attack + concurrent 6-service benign probes:
  - *Stepped Sweep:* `25k → 50k → 100k → 150k → 200k pps` (`60s` sustain + `60s` recovery, `n = 3`) plus MSR confirmation (`300s` sustain) to identify each engine's **MSR** (highest rate maintaining benign BSR `>= 98%`) and **Collapse Point** (rate where BSR `< 50%` or DUT loses control-plane stability).
  - *Extended Wire-Max (`pps=0` / unthrottled):* Elevated to a full **RFC 9411 sustained window (`60s` baseline → `300s` sustain → `60s` recovery, `7.5 min/run`, paired `n = 6` min / `n = 10` rec)** so prolonged saturation exposes ring-buffer exhaustion, LRU eviction pressure, `softirq` starvation, TCP retransmit collapse, and OOB management degradation that short 60-second bursts can mask *(optional extended soak-burst `600s` sustain for top finalists)*.

#### Group S2 — Single-Vector Volumetric & Reflection/Amplification Attacks (IPv4)
*(Each vector isolated to measure clean per-class ADR, BSR, TTD, TTM, and TTR; both non-spoofed and spoofed sub-cases where applicable)*
- **`S2.1` ARP Flood:** L2 broadcast/unicast ARP request/reply + gratuitous ARP storm on `192.168.10.0/24`.
- **`S2.2` ICMP Echo Flood:** Non-spoofed and spoofed ICMP Type 8 floods (`64B` high-pps and `1400B` high-bps).
- **`S2.3` TCP SYN Flood:** Non-spoofed botnet SYN flood and spoofed `/17` random-source SYN flood targeting `:8080`, `:8443`, `:2222`, `:5201` (verifies stateless SYN challenge + macro/micro).
- **`S2.4` UDP Flood:** Non-spoofed and spoofed UDP floods targeting open UDP services (`:9000–9002`, `:53`) and random closed ports.
- **`S2.5` DNS Reflection / Amplification:** Lab-contained oversized DNS responses (`512B–1400B`, `sport=53`) from `198.18.200.1–.16` toward VIP.
- **`S2.6` NTP Reflection / Amplification:** Lab-contained oversized NTP Mode-7/monlist responses (`sport=123`) from `198.18.200.1–.16` toward VIP.

#### Group S3 — Multi-Vector Attacks (3 Complementary Patterns)
- **`S3.1` Simultaneous All-Vector (Carpet-Bombing):** All 6 vectors (`ARP + ICMP + SYN + UDP + DNS Amp + NTP Amp`) active simultaneously at matched load (`50k pps`) and high load (`100k+ pps`), verifying cross-class isolation (`C_ARP`..`C_DNS`).
- **`S3.2` Adaptive Multi-Vector Morphing:** Randomized parameter stream (Regime C) rotating attack vector every `5s–10s` with source IP rotation (`0.3s–1.8s`), verifying rapid transition without detection blind spots.
- **`S3.3` Asymmetric Volumetric + State Exhaustion:** Concurrent volumetric SYN/UDP flood + high-CPS TCP/TLS/SSH connection exhaustion (`:8443`, `:2222`) + spoofed SYN-ACK/ACK/RST flood.

#### Group S4 — Fragmentation & Multi-Buffer (`xdp.frags`) — Current Scope
- **`S4.1` Benign Valid Fragmented Traffic:** Valid fragmented UDP/ICMP datagrams (`2000B–4000B` over `MTU 1500`) during clean operation, confirming admitted traversal within `LV_IPV4_FRAG` / `LV_IPV6_FRAG` budgets without false drops.
- **`S4.2` Malformed / Evasion Fragment Torture (IPv4 & IPv6):** Tiny fragments, overlapping offset (`frag_off == 1`), RFC 7112 split L4 headers, zero-length final fragments, reassembly overflow `> 65535B`, and fragmented ND/MLD (RFC 6980, including atomic fragments). **Pass criterion: `100%` fail-closed DROP.**
- **`S4.3` Fragment Flood Under Attack:** First and non-first IPv4/IPv6 fragment floods during active attack state, verifying `acl_frag_cache`, `frag=lf` rules, `LV_IPV4_FRAG` policing, and `v6_attack` fragment drop.
- **`S4.4` `gro=on` Multi-Buffer (`xdp.frags`) Profile (ACL Path):** Explicitly enables `gro on` prior to XDP attach, verifies observed non-linear XDP frame delivery (`> 1514B`), and confirms `bpf_dynptr_from_xdp()` / `bpf_dynptr_slice()` in **`src/bpf/acl/*`** maintains identical ACL verdicts with zero linear-head bypass. *(Transparent boundary: the DDoS S0 parser uses linear `ctx->data..ctx->data_end` bounds and is NOT claimed as multi-buffer `dynptr`.)*

#### Group S5 — IPv6 Volumetric & Protocol Torture (Current Scope)
- **`S5.1` IPv6 Volumetric Floods:** IPv6 UDP, ICMPv6 Echo, and IPv6 TCP SYN floods targeting `2001:2:0:20::10` with concurrent IPv6 benign probes (`nginx`, `coredns`, `udp_echo_srv`, `iperf3`). Evaluates IPv6 GCRA budgets (`LV_IPV6_L4`/`CTRL`/`FRAG`), dynamic `v6_source_blocked` blocklist, and IPv6 ACL rate-limiters.
- **`S5.2` IPv6 Protocol & Extension-Header Torture:** Routing Header Type 0 (RFC 5095), extension-header chains `> 6`, ND packets with `hop_limit != 255`, rogue Router Advertisements from non-gateway MAC (RFC 6105), spoofed `::1`/`::`, multicast TCP (RFC 9293), and forged ICMPv6 PTB/error messages lacking a quoted valid flow. [IPv6 guard](../../src/bpf/l3/ipv6.h)
- *Explicit Scope Boundary:* IPv6 Tier-2B per-source micro `LODA` and IPv6 SYN challenge are deferred to a future milestone and are NOT claimed in `S5`.

#### Group S6 — ACL Enforcement & Rule-Scaling Suite (IPv4 & IPv6)
- **`S6.1` Functional ACL Matrix (Live 3-VM):** Verifies LPM prefix matching (`/32`, `/24`, `/128`, `/64`), port ranges, TCP flags, DSCP, `frag=lf`, rule priority across all **valid LAPIS ACL actions** (`permit-inspect` / `accept`, `permit-bypass` / `bypass`, `drop`, `reject`, `redirect` per `include/lapis/acl.h` & `acl_cli_parse.c`), per-ACE GCRA rate-limit meters, and time-window schedules across IPv4 and IPv6.
- **`S6.2` ACL Scale & Live Transaction Impact:** Measures forwarding latency delta and pps overhead across **`0 → 100 → 512 → 1,024` active rules per attachment** (`8 chained ACLs × 128 rules/ACL`, matching `LAPIS_ACL_MAX_RULES_DEF = 128` and `LAPIS_ACL_MAX_ACLS = 16` = `2,048` configured total; max `32` complex/`frag=lf` rules per ACL; global BPF map capacity `4,096`), plus live two-phase `stage → commit → confirm → rollback` mutations under load (zero packet blackhole).

#### Group S7 — Collateral Immunity & Stealth Ablation (Tier-2B Value Proof)
- **Mandatory Micro-LODA Protocol Prerequisites (`src/bpf/ml/observe.h`, `micro_detector.h`):**
  1. Per-source forward observation (`src/bpf/ml/observe.h`) ONLY tracks sources that already hold `verified` or `verified_host` status (non-ARP, non-fragment). Bots in `S7.1` and `S7.2` MUST establish legitimate handshake / reverse-evidence state prior to launching flood/pulsing phases.
  2. Warmup MUST accumulate `>= 128` clean population observations (the configured micro warmup floor) so `ml_ready = 1` before attack onset.
  3. Micro `LODA` runs independently of Macro `ATTACK` state, enabling detection of low-and-slow bots even while Macro remains `NORMAL`.
- **`S7.1` CGNAT Shared-`/24` Mixed (`100.64.24.0/24`):** 32 benign clients (`.10–.41`) sharing a `/24` with 64 verified bots (`.100–.163`, ~180 pps/bot). Quantifies `macro-only` vs `two-tier` across LAPIS engines plus comparators. **Targets: bot ADR `>= 90%`, benign neighbor false-block rate `= 0%`.**
- **`S7.2` Low-and-Slow / Pulsing Stealth:** Verified bots transmit low-rate bursts (~28–50 pps/bot, ON/OFF pulsing) below macro volumetric thresholds to isolate Tier-2B per-source micro `LODA` detection gain.

#### Group S8 — Domain Shift & Concept Drift (Live 3-VM + Offline Layer-1)
- **`S8.1` Live Domain Shift & Pure Flash Crowd:**
  - *Supervised Baseline Disclosure:* Default embedded weights for `DT`, `RF`, and `MLP` in `src/models/macro_models.h` are trained on the synthetic `workload_corpus.py` generator. Therefore, `S8.1` evaluates embedded `DT`/`RF`/`MLP` honestly as a **zero-shot synthetic baseline** on live Domain A. An optional **`S8.1b` In-Domain Retrain** sub-experiment retrains reference `DT`/`RF`/`MLP` on recorded Domain A live traces before shifting to Domain B to isolate pure live A→B domain-shift degradation.
  - Phase 1 (Domain A baseline): light HTTP 1 KiB + DNS benign traffic.
  - Phase 2 (Sudden Benign Domain Shift / Flash Crowd): abrupt `5×–10×` benign surge + shift to Domain B (HTTPS 16 KiB + `iperf3` TCP bulk + heavy UDP Echo, **0 attackers**). **Target: FPR `< 0.5%`.**
  - Phase 3 (Post-Shift Attack): inject volumetric + morphing attack on top of Domain B to verify retained detection accuracy after baseline adaptation.
- **`S8.2` Offline Cross-Dataset OOD (Layer-1 ML + `--kernel` eBPF):** Evaluates **`R`**, `HST`, `LODA` against supervised `DT`, `RF`, `MLP` across unseen PCAP traces and shifted feature scales (Arp et al. temporal/source split).
- **`S8.3` Gradual Concept Drift ("Boiling-Frog" / Slow Poisoning):** Slowly ramps disguised malicious traffic (`+2–5%` per epoch over `120–180s`), followed by full attack escalation. Verifies both distinct drift guards:
  - **Macro Tier-2A (`macro_detector.h`):** Asymmetric EWMA step cap (`max_step_up = 8` vs `max_step_down = 16`, post-warmup `shift = 5`) bounds baseline creep.
  - **Micro Tier-2B (`micro_detector.h`):** Cold-start anchor clamp (`|mu - anchor_mu| <= 2048` and `mad <= min(MAX_MAD, 2 * anchor_mad)`).
- **`S8.4` Sudden & Recurring Drift:** Covered continuously by `S3.2` (5–10s vector morphing) and `S11` (recurring multi-wave soak).

#### Group S9 — Inline Network-Based (3-VM) vs Host-Based Local Shield (2-VM)
- **`S9.1` Inline Network-Based (3-VM):** `node1 → node2 (ens18 + ens20) → node3 (VIP)` — executes `S1`–`S8`.
- **`S9.2` Host-Based Local Shield (2-VM):** `node2:ens20` DOWN, VIPs on `node2:ens18`, `gateway_ip = 192.168.10.1`, all 6 services local on `node2`, XDP ingress + `tcx/egress` + IPv4 `sock_ops`:
  - `H1`: Clean baseline + verified `tcx/egress` and IPv4 `sock_ops` reverse-evidence counters.
  - `H2`: Direct host attack (volumetric + multi-vector + high-CPS SSH/HTTPS) across `none`, LAPIS variants, and `nftables`.
  - `H3`: Management-plane survivability (RFC 6192): concurrent SSH OOB, `lapisctl STATUS`, and WebUI API requests over management plane while `ens18` is saturated (`p99 < 500ms`, `0%` OOB timeout).

#### Group S10 — Control-Plane Chaos Under Live Attack (3-VM)
- Executes live `lapisctl` transactions (`stage/commit/confirm/rollback`, ACL updates) and daemon `SIGKILL` crash + `bpffs` link adoption while `50k pps` attack + benign probes are active. **Targets: adoption recovery `< 5s`, `0` lost active rules, no benign drop spike.**

#### Group S11 — Full-System End-to-End Soak Durability (Pillar 7)
- Runs all subsystems simultaneously: XDP + `tcx/egress` + `sock_ops` + `lapis_run` + `lapis-webui` + exporter + periodic `lapisctl` transactions (every 5 min) + all 6 benign services + recurring attack waves.
- Duration: **`30 minutes`** (nightly / pre-merge) and **`4–24 hours`** (pre-release soak).
- **Targets:** `0` daemon/WebUI crashes, bounded RSS/FD/map-occupancy slope (zero leaks), bounded `bpf_timer` callback latency (`max(cb_ns)` in daemon JSONL / `max_cb_ns` in WebUI), cumulative benign BSR `>= 99%`.

### 6.3 Scenario × Configuration Coverage Matrix (Core Confirmatory vs Extended)

To keep confirmatory runs scientifically rigorous **and** achievable on a single 3-VM lab (while still evaluating `DT`/`RF`/`MLP` live on 3-VM in head-to-head multi-vector and domain-shift/concept-drift scenarios), coverage is split into **Core Confirmatory** (mandatory release/paper set, modular per overnight stage) and **Extended Optional** (full cross-product if additional lab time is allocated):

| Scenario Group | Core Confirmatory Participants | Schedule & Repeats (`n`) | Exact Core Wall-Clock (`n=6` / `n=10`) | Extended Optional Additions |
| :--- | :--- | :--- | :---: | :--- |
| **S1.1 Clean Baseline** | 8 engines: `none`, `macro-only-rule`, `two-tier-{rule,hst,loda}`, `nft`, `xdpfw`, `suricata` | `7.5 min/run`, `n = 6` (`10`) | `6.0 hr` / `10.0 hr` | Remaining 11 engines (`dt/rf/mlp`, `xdp-filter`, `ebpf-fw`, `snort3`) |
| **S1.2 RFC 2544 / 8219** | 9 engines: `none`, `two-tier-{rule,loda}`, all 6 other comparators *(mark `ebpf-fw` IPv6 unsupported)* | Binary search (`~20 min/eng`) | `~3.0 hr` | Additional LAPIS macro engines |
| **S1.3 Breaking-Point + Extended Wire-Max** | 11 engines: `none`, `macro-only-rule`, `two-tier-{rule,hst,loda}`, all 6 other comparators | 5 stepped rates × `2.5 min` (`n=3`) + MSR confirm (`~9.4 hr`) + **Extended Wire-Max `7.5 min/run` (`300s` sustain, `n=6`/`10`)** | `17.7 hr` / `23.2 hr` | `two-tier-{dt,rf,mlp}` sweep & `600s` Wire-Max finalists |
| **S2 Single-Vector (6 attacks)** | 8 engines: `none`, `macro-only-rule`, `two-tier-{rule,hst,loda}`, `nft`, `xdpfw`, `suricata` | Isolation `3.5 min/run`, `n = 3` (`144` runs) | `8.4 hr` | Full `7.5 min/run` × 16 engines (`~72 hr` at `n=6`) |
| **S3.1 Simultaneous Multi-Vector** | **14 engines:** `none`, `macro-only-rule`, **`two-tier-{rule,hst,loda,dt,rf,mlp}`**, all 6 other comparators | `7.5 min/run`, `n = 6` (`10`) | `10.5 hr` / `17.5 hr` | `macro-only-{hst,loda,dt,rf,mlp}` |
| **S3.2 Adaptive Morphing** | **13 engines:** `none`, `macro-only-{rule,hst,loda}`, **`two-tier-{rule,hst,loda,dt,rf,mlp}`**, `nft`, `xdpfw`, `suricata` | `7.5 min/run`, `n = 6` (`10`) | `9.8 hr` / `16.3 hr` | `S3.3` + remaining comparators |
| **S4 Fragmentation & `xdp.frags`** | 6 engines: `none`, `two-tier-{rule,loda}`, `nft`, `xdpfw`, `suricata` | 4 sub-tests, `3 min/run`, `n = 3` | `3.6 hr` | Remaining comparators |
| **S5 IPv6 Volumetric & Torture** | 7 engines: `none`, `two-tier-rule`, `nft`, `xdpfw`, `xdp-filter`, `suricata`, `snort3` | 2 sub-tests, `3.5 min/run`, `n = 3` | `2.5 hr` | `two-tier-{hst,loda}` |
| **S6 ACL Matrix & Scale** | 2 engines: `two-tier-rule`, `nft` (reference) | `0→100→512→1,024`, `n = 3` | `1.5 hr` | — |
| **S7 CGNAT & Low-and-Slow** | 9 engines: `none`, `macro-only-{rule,hst,loda}`, `two-tier-{rule,hst,loda}`, `nft`, `xdpfw` | 2 scenarios, `7.5 min/run`, `n = 6` (`10`) | `13.5 hr` / `22.5 hr` | `dt/rf/mlp` macro vs two-tier |
| **S8 Domain Shift & Concept Drift** | **All 12 LAPIS engines (`macro-only` + `two-tier` × `R/HST/LODA/DT/RF/MLP`)** in `S8.1` + `S8.3` live, plus `S8.2` offline `--kernel` | 2 live scenarios, `7.5 min/run`, `n = 6` (`10`) | `18.0 hr` / `30.0 hr` | `S8.1b` in-domain retrained `DT/RF/MLP` *(note: running `two-tier` × 6 only halves `S8` to `9.0`/`15.0 hr`)* |
| **S9.2 Host-Based Shield (2-VM)** | 9 engines: `none`, `macro-only-rule`, `two-tier-{rule,hst,loda}`, `nft`, `xdpfw`, `suricata`, `snort3` (`H1` + `H2/H3`) | `7.5 min/run`, `n = 6` (`10`) + `H1` | `~7.9 hr` / `12.4 hr` | `two-tier-{dt,rf,mlp}` host mode |
| **S10 Chaos Under Attack** | 2 engines: `two-tier-rule`, `two-tier-loda` | `5 min/run`, `n = 3` | `0.5 hr` | — |
| **Total Core Confirmatory (excl. Soak)** | Modular execution: **1 stage per overnight session (`6–23 hr`/session)** | `n = 6` min / `n = 10` rec | **`~102.9 hr`** (`n=6`) / **`155.5 hr`** (`n=10`) | Full all-pairs Extended Matrix: **`~230–365 hr`** |


## 7. Complete Metrics Catalog, Formulas, and Statistical Validation

### 7.1 Network & Data-Plane Metrics

| Metric | Unit | Formula / Definition | Telemetry Source |
| :--- | :--- | :--- | :--- |
| **Offered / RX / Forwarded / Dropped Rate** | `pps`, `Mbps`/`Gbps` | Per-second deltas reconciled as $\text{Offered} = \text{Forwarded} + \text{Dropped}_{\text{DUT}} + \Delta_{\text{NIC}}$ | `node1` TX stats, `node2` BPF counters + `ethtool -S`, `node3` RX stats |
| **Generator Calibration Loss** | `%` | $(\text{tx\_dropped} + \text{qdisc\_dropped}) / \text{tx\_attempted} \times 100$ (**`> 0.1%` invalidates run**) | `node1` `ethtool -S` & `tc -s qdisc` |
| **NDR / PDR** | `pps`, `Mbps` | Max rate with `0%` loss (NDR) and `<= 0.1%` / `<= 1%` loss (PDR) per frame size | `S1.2` binary search |
| **MSR / Collapse Point** | `pps` | Highest rate with benign BSR `>= 98%` (MSR); lowest rate with BSR `< 50%` (Collapse) | `S1.3` breaking-point sweep |
| **Internal Processing Latency** | `ns/pkt`, `ns/cb` | Mean & p99 per-packet XDP runtime (`bpf_prog_run`) + `bpf_timer` callback duration (`cb_ns` in daemon JSONL, aggregated as `mean(cb_ns)` and `max(cb_ns)` / WebUI `max_cb_ns`) | `xdp_bench`, `kern_test`, daemon JSONL telemetry (`telemetry.c`) |
| **End-to-End Service Latency** | `ms` | `min`, `mean`, **`p50`**, **`p95`**, **`p99`**, `p99.9`, and `jitter` per service (HTTP, HTTPS, DNS, SSH, UDP Echo) | `node1` benign probe logs (1s buckets) |
| **TCP Bulk Goodput & Retransmits** | `Mbps`, `%` | Sustained application payload rate & TCP retransmission count | `iperf3` JSON output (`:5201`) |

### 7.2 Security & Anti-DDoS Effectiveness Metrics (RFC 9411)

| Metric | Unit | Formula / Definition | Target |
| :--- | :--- | :--- | :--- |
| **Benign Service Availability (BSR)** | `%` | $\text{Completed Valid Benign Tx} / \text{Attempted Benign Tx} \times 100$ (reported separately for Pure Benign & CGNAT Benign) | `>= 98%` sustain (`>= 99%` soak) |
| **Attack Drop Rate (ADR)** | `%` | $\text{Attack Packets Dropped} / \text{Attack Packets Offered} \times 100$ | `>= 95%` volumetric (`>= 90%` CGNAT bots) |
| **Collateral False-Block Rate** | `%` | $\text{Blocked Benign IPs} / \text{Total Benign IPs} \times 100$ (especially CGNAT shared-`/24` neighbors) | **`0%`** |
| **Time-to-Detect (TTD)** | `s` | $t_{\text{first SUSPECT/ATTACK}} - t_{\text{attack\_onset}}$ | `< 5s` |
| **Time-to-Mitigate (TTM)** | `s` | $t_{\text{ADR} \ge 90\% \land \text{BSR} \ge 95\%} - t_{\text{attack\_onset}}$ | `< 10s` |
| **Time-to-Recover (TTR)** | `s` | $t_{\text{NORMAL} \land \text{BSR} \ge 98\%} - t_{\text{attack\_stop}}$ | `< 10s` |

### 7.3 System Resource & Control-Plane Metrics

| Metric | Unit | Definition & Source |
| :--- | :--- | :--- |
| **CPU Utilization** | `%` | Per-vCPU & aggregate `total`, `user`, `sys`, **`softirq`**, `steal` on `node2` and `node3` (`/proc/stat`, 1s interval) |
| **Memory & Leak Slope** | `MiB`, `MiB/hr`, `FDs` | Daemon/IPS RSS, open FD count, and linear regression slope over `S11` soak |
| **BPF Map Health** | `%`, `evictions/s` | Active entries vs `max_entries` across flow/block/LRU/ACL maps |
| **OOB Management Latency** | `ms` (`p95`, `p99`) | `lapisctl STATUS` and WebUI `/api/v1/health` latency over OOB plane during data-plane flood (`p99 < 500ms`) |

### 7.4 Machine Learning Classification & Drift Metrics

Evaluated at two explicit granularities: **(a) Macro Epoch Level** (per-window benign vs attack classification) and **(b) Micro Source-IP Level** (per-IP benign vs bot decision):

- **Confusion Matrix:** $TP, TN, FP, FN$
- **Accuracy:** $(TP + TN) / (TP + TN + FP + FN)$
- **Precision (PPV):** $TP / (TP + FP)$
- **Recall (TPR / Detection Rate):** $TP / (TP + FN)$
- **Macro-Average Recall (Balanced Accuracy across $C$ classes):** $\frac{1}{C} \sum_{c=1}^{C} \text{Recall}_c$
- **Specificity (TNR):** $TN / (TN + FP)$
- **False Positive Rate (FPR):** $FP / (FP + TN) = 1 - \text{TNR}$ (Flash-crowd target `< 0.5%`)
- **F1-Score & Macro-F1:** $2 \cdot \frac{\text{Precision} \cdot \text{Recall}}{\text{Precision} + \text{Recall}}$ and unweighted mean across classes
- **Threshold-Free Ranking:** `ROC-AUC` and `PR-AUC` (for continuous anomaly scores of `HST`, `LODA`, `RF`, `MLP`)
- **Drift & Robustness (Layer-Specific):**
  - **Macro Tier-2A:** EWMA baseline drift bounded by asymmetric step cap (`max_step_up = 8` vs `max_step_down = 16`, `macro_detector.h`), post-ramp boiling-frog TPR, and cross-domain recall delta ($\Delta \text{Recall}_{\text{OOD}}$).
  - **Micro Tier-2B:** Cold-start anchor drift $|\mu_t - \text{anchor\_mu}| \le 2048$ and $\text{mad}_t \le \min(\text{MAX\_MAD}, 2 \cdot \text{anchor\_mad})$ (`micro_detector.h`).

### 7.5 Statistical Validation & Invalid-Run Rules

- **Paired Interleaved Execution:** Randomize engine order per repeat (`n >= 6` minimum; **`n = 10` recommended** so two-sided exact Wilcoxon signed-rank can reach `p < 0.05` after Holm-Bonferroni correction—note `n = 5` has minimum two-sided `p = 0.0625`).
- **Reported Statistics:** Median, IQR, **Bootstrap 95% CI** (`10,000` resamples), **Wilcoxon signed-rank (two-sided)**, **Holm-Bonferroni adjusted $p$-value** (`p_adj < 0.05` within explicitly declared family), and **Cliff's Delta** effect size.
- **Automatic Run Invalidation:** Any run MUST be marked `invalid` (never silently averaged) if: (1) generator TX drop `> 0.1%`, (2) target server saturates before DUT during baseline calibration, (3) `setup_testbed_v2.sh --mode check` fails preflight, (4) exclusive testbed lock (`/tmp/lapis_testbed.lock`) is contested, or (5) unexpected daemon/service crash occurs outside `S10`.


## 8. Execution Cadence, Time Budgets, Script Disposition, and Current Scope Alignment

### 8.1 Four-Tier Execution Cadence & Tier-4 Profile Budgets

| Tier | Trigger | Environment | Target Duration | Suites Included |
| :--- | :--- | :--- | :---: | :--- |
| **Tier 1 — Fast CI Gate** | Every push / PR | Single Linux host (unprivileged) | `< 3 min` | `check-tools`, `codegen-check`, `debug`/`asan`/`release` builds, `NO_COLOR=1 make test-host`, `verify-contracts` (80/80 + RBAC), `protocol-host`, `stress-host`, `fuzz-ctl`, `TSan` (`async_log_test`, `control_plane_host`, `window_stress`), `epoch_bank_switch_model`, `vitest`, `schemathesis`, `tsc` + `vite build`, `check_anonymity.py`, `dist-blind`. |
| **Tier 2 — Kernel & ML Parity Gate** | Pre-merge / PR on BPF runner | `node2` (`sudo -n`, Linux `>= 6.4`) | `< 2 min` | `loader --load-only`, optimized full `kern_test`, `verify_parity.py --kernel` (Python == Host C == eBPF, `stress > 0`, `pcap > 0`), micro `micro_detector_test.bpf.c` parity. |
| **Tier 3 — Single-Host Live & Browser Gate** | Nightly / Pre-release | `node2` (`sudo -n` + `.venv` Playwright) | `5–10 min` | `make test-live-netns` (white/grey-box, ACL, fault injectors, crash recovery, challenge evasion, systemd) + 6 Playwright browser suites (`1280px` & `320px`) + OWASP active + `axe-core` a11y. |
| **Tier 4 — 3-VM RFC & Soak Campaign** | Milestone / Paper Artifact | 3-VM (`node1`, `node2`, `node3`) or CloudLab | Per profile below | Preflight + `S1`–`S11` (see exact profile budgets below). |

| Tier-4 Profile | Schedule per Run | Repeats (`n`) | Scope | Exact Wall-Clock Budget |
| :--- | :--- | :---: | :--- | :---: |
| **Profile A — Smoke & Plumbing** | `30s` baseline → `60s` sustain → `30s` recovery (`~2.5 min/run`; `S1.3` Wire-Max `120s` sustain = `~3.5 min`) | `1` | **18 representative runs** spanning `S1`–`S10`: `S1.1` (3: `none`, `two-tier-rule`, `nft`), `S1.3` Wire-Max (1: `two-tier-rule`, `120s` sustain), `S2.3`/`S2.5` (2: `two-tier-{rule,loda}`), `S3.1`/`S3.2` (5: `none`, `two-tier-{rule,loda,rf}`, `nft`), `S4.4` (1), `S5.1` (1), `S6.1` (1), `S7.1` (1: `two-tier-loda`), `S8.1` (1: `two-tier-rf`), `S9.2` (1: `two-tier-rule`), `S10` (1: `two-tier-rule`) | **`~46.0 min`** (`40–50 min`) |
| **Profile B — Core Confirmatory** | `60s` baseline → `300s` sustain → `60s` recovery (`~7.5 min/run`, incl. Extended Wire-Max; functional `S2/S4/S5/S6/S10` `3–5 min/run`) | `6` min (`10` rec); functional `3` | Core Confirmatory column of §6.3, run modularly **1 group per overnight batch (`6–23 hr`/batch)** | **`~102.9 hr`** (`n=6`) / **`155.5 hr`** (`n=10`) |
| **Profile B-Ext — Full All-Pairs Matrix** | Same confirmatory schedule | `6–10` | All 22 engines across all sub-scenarios in §6.3 | **`~230–365 hr`** *(optional selective batches)* |
| **Profile C — Soak Durability** | Continuous multi-service + periodic attack waves (`S11`) | `1` | `two-tier-rule` & `two-tier-loda` | **`30 min`** *(nightly)* / **`4–24 hr`** *(pre-release)* |

### 8.2 Script Disposition Policy (`KEEP` / `REFACTOR` / `RETIRE` / `NEW`)

| Disposition | Files / Components | Action Plan |
| :--- | :--- | :--- |
| **`KEEP`** | `tests/unit/*.py` (13 files), `tests/unit/webui/*` (12 files, 10 `test_*.py` modules), `tests/host_c/*` (except `cli_contract_host.c`), `tests/kernel_bpf/{e2e.c,xdp_pass.bpf.c,micro_detector_test.bpf.c}`, `experiments/benchmarks/{eval_protocol.py,eval_stats.py,baselines.py,engine_names.py,micro/xdp_bench.c}`, `ml/pipelines/macro/{verify_parity.py,eval_layer1.py,train_supervised.py,workload_corpus.py,pcap_parser.py}`. | Retain as foundational regression suites; keep green in CI. |
| **`REFACTOR`** | `tests/kernel_bpf/kern_test.c`, `tests/fixtures/{kt.h,kernel_datapath_tests.h}`, & `tests/kernel_bpf/suites/*.h` (shared BPF object across 72 `env_new()` calls `< 35s`), `tests/formal_models/epoch_bank_switch_model.py` (assertions + `Makefile`), `tests/host_c/cli_contract_host.c` & `tests/unit/test_cli_contract.py` (`--dry-run` parity + multi-UID RBAC + real `multi_blocks_fd`), `tests/browser/*.py` (`.venv` Playwright single-worker), `tests/live_netns/*.py` (`make test-live-netns`), `ml/pipelines/micro/micro_loda_falsify.py` (aligned macro baseline + automated micro BPF parity), `experiments/testbed/config.env.example` (`set -u` safe + dual-stack RFC prefixes). | Upgrade in place with strict regression coverage. |
| **`RETIRE / ARCHIVE`** | Legacy v1 campaign runners and single-process Python benchmark servers (already removed from the repository; superseded by `experiments/benchmarks/campaign/` and `experiments/testbed/setup_testbed_v2.sh`). | Retired; do not reintroduce dead legacy imports. |
| **`NEW`** | Unified 3-VM declarative provisioner & preflight (`setup_testbed_v2.sh`), C UDP Echo dual-stack daemon (`udp_echo_srv.c`), `iperf3` TCP Bulk VIP service, `vitest` frontend suite, `schemathesis` OpenAPI contract suite, WebUI OWASP/a11y suite, CLI non-root RBAC matrix, declarative `S1`–`S11` RFC 2544/8219/9411 benchmark runner, and unified Full-System Soak orchestrator. | Build clean from first principles per Sections 3–7. |

### 8.3 Current vs Future System Scope Alignment

- **Included in Current Scope:**
  1. **WebUI Read-Only Audit Query/Export API (`GET /api/v1/audit`):** Paginated, filterable read-only query and JSON/CSV export of daemon audit logs with RBAC enforcement, `Cache-Control: no-store`, formula-injection sanitization on all CSV text fields, explicit empty/unreadable/rotating log handling, OpenAPI 3.1 schema, and least-privilege group read access (`SupplementaryGroups=lapis-audit` in `deploy/systemd/lapis-webui.service`, surviving logrotate).
  2. **Admin Active-Session Listing & Revocation (`GET /api/v1/auth/sessions`, `POST /api/v1/auth/sessions/revoke`):** Opaque public `session_id` (never raw cookie tokens), atomic list/revoke under `sessions_lock`, strict `admin` RBAC + CSRF + `MUTATION_RATE_LIMITER`, immediate `401` rejection on subsequent HTTP requests, and bounded SSE stream termination on the next auth check frame.
  3. **Systemd & Deploy Hardening:** `$LAPIS_WEBUI_ARGS` pass-through and `SupplementaryGroups=lapis-audit` in `deploy/systemd/lapis-webui.service`; `MemoryMax` in `deploy/systemd/lapis-topology@.service`; clean `deploy/lapis_deploy.sh`; verified release binaries installed on `node2`.
  4. **CLI Completion, Alias & RBAC Parity:** Multi-UID non-root RBAC verification, `bash`/`zsh` completion support, `rule` alias in `lapisctl ddos macro-engine`, and benchmark opt-in `--allow-supervised-engines` in `lapis_run`.
- **Deferred to Future Milestones (Explicitly Documented in OpenAPI & Roadmap):**
  - Multi-user CRUD management endpoint (`/api/v1/users`). Local credential file and `LoadCredential` management remain authoritative.
  - IPv6 Tier-2B per-source micro `LODA` detection and IPv6 SYN challenge support in `src/bpf/l3/ipv6.h`.

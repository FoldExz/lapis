# LAPIS v5.1 (`LAPIS_ABI 15`) Clean-Slate Architecture Specification

**Document Status:** v5.1 Remediation & Gate 1/2 Audit Complete (`git` branch `v5-clean-slate`, Linux `6.8.0-151-generic`).  
**Binary & Verifier Status:** `LAPIS_ABI == 15` and `LAPIS_SCHEMA_HASH` (`include/lapis.h:16,537-547`) unchanged; `build/lapis.bpf.o` (`32,253` disasm lines / `28,082` BPF insn slots, `66` maps, `0` floating-point instructions, max single stack frame `288 B < 512 B` in `lapis_admin`) and `build/lapis.test.bpf.o` (`33,289` disasm lines / `28,981` BPF insn slots, `71` maps, `0` floating-point instructions, max single stack frame `280 B < 512 B` in `LBB67_4`) pass `loader --load-only` with `0` compiler warnings.  
**Companion Evaluation Report:** [LAPIS-V5-EVALUATION.md](LAPIS-V5-EVALUATION.md).

---

## 1. Design Motivation & Clean-Slate `LAPIS_ABI 15` Contract

LAPIS v5 replaces the legacy multi-generation ABI (`ABI 10/11`, E13, LAPIS+A, v3 capture, and 3-slot `ARRAY_OF_MAPS` blocked-table copies) with a clean-slate, two-tier in-kernel admission and protection architecture pinned under `/sys/fs/bpf/lapis/abi15` (`include/lapis.h:15-25`).

Three architectural invariants govern every subsystem:

1. **Zero-Dataset, Pure-Integer In-Kernel Execution:** All feature extraction, robust online normalization, anomaly scoring, CUSUM accumulation, and enforcement decisions execute 100% inside Linux eBPF using Q14/Q10/Q8 fixed-point arithmetic (`0` floating-point types or instructions, bounded loops with `V4_NO_UNROLL`/`V5_NO_UNROLL`, stack `< 512 B`). Clients require no pre-recorded attack PCAPs or offline retraining (addressing the closed-world gap of Sommer & Paxson, IEEE S&P 2010, and the lab-only bias pitfalls of Arp et al., USENIX Security 2022).
2. **Strict Pre-Action Invariance (Tier 2A) & Zero-Spoofed State Allocation (Tier 2B):**
   - Tier 2A macro observers (`v5_observe_fwd` in `bpf/v5_decide.h:332-357`) run *before* stages `S1–S5` (`bpf/pktpath.h:1732`), guaranteeing that post-action drops (`F_DROP`, `l4hit`, GCRA token state) never contaminate macro detection inputs.
   - Tier 2B per-source observers (`v5_observe_src_fwd` in `bpf/v5_decide.h:509-519`) run *only after* `S1+S2+S3` and *only* for return-path-verified (`x->ver || x->host_ver`) IPv4 sources (`bpf/pktpath.h:1746`). Unverified/spoofed volumetric floods therefore trigger **zero** Tier 2B LRU hash allocations (Wang et al., 2022).
3. **Atomic Flat-Slot Control Plane (`W4-04` Closure):** `cfg_bundles` (`BPF_MAP_TYPE_ARRAY`, `LAPIS_BUNDLE_SLOTS = 2`) and a single flat `blocked` LRU (`LAPIS_BLOCK_MAX = 65536`) eliminate `ARRAY_OF_MAPS` block-table copy races during atomic two-phase `COMMIT`/`CONFIRM` transactions (`include/lapis.h:30-31`, `bpf/maps.h:42,106`). All v5 operational controls (`v5_mode`, `blind_egress`, `macro_eval_mask`, `macro_active_eng`, `rebaseline_seq`, `v5_probation_ttl_s`, `v5_block_ttl_s`, `v5_ver_host_ttl_s`) are explicit typed fields in `struct lapis_cfg` (`include/lapis.h:183-191`) with zero bit-hacks.

---

## 2. Two-Tier Dataplane & Timer Architecture

LAPIS v5 separates high-rate **Per-Packet Fast Path** execution from periodic **1-Second `bpf_timer` Slow Path** inference, bridged exclusively through lock-free double-buffered maps and compact policy lookup tables.

```mermaid
flowchart TB
    subgraph FP["Fast Path: Per-Packet XDP / TCX / sock_ops (bpf/lapis.bpf.c, bpf/pktpath.h)"]
        direction LR
        IN["lapis_in (xdp.frags)\nParse -> Scope -> Classify\n(C_ARP, C_ICMP, C_TCP, C_UDP, C_DNS)"] --> OBS2A["Pre-Action Tier 2A Observer\nv5_observe_fwd()\n-> v5_obs_bank, v5_ss_bank (Per-CPU)"]
        OBS2A --> S12["S1 Sanity & S2 Policy\nBogon/ACL, v5_src_policy\n(BLOCK / PROBATION 20 pps GCRA),\nflat blocked, verified, verified_host"]
        S12 --> S3["S3 Protocol Guards\ng_tcp / g_dns / g_udp /\ng_icmp / g_arp"]
        S3 --> OBS2B["Tier 2B O(1) Observer\nv5_observe_src_fwd()\n(ONLY if ver || host_ver)\n-> v5_src_obs_{0,1} + v5_src_cand"]
        OBS2B --> CHAL["TCP RST-Cookie Challenge\n(XDP_TX SYN-ACK in M_ATTACK)"]
        CHAL --> S45["S4 Hierarchical GCRA Budgets\n(L1v/L1u -> L2 /24 -> L3 -> L4)\n& S5 pk_admit()"]
        S45 --> VER["XDP_PASS / XDP_DROP / XDP_TX"]
    end

    subgraph REV["Reverse / Egress Evidence (bpf/lapis.bpf.c, bpf/pktpath.h)"]
        direction LR
        EGR["Inline inside_if XDP OR\nlapis_egress (tcx/egress) &\nlapis_sockops (cgroup sockops)"] --> PKREV["pk_reverse()\nUpdates tcp_hs, tcp_flow, dns_q,\nudp_pending -> udp_server,\nicmp_echo, verified_host (PROOF_TCP only),\nv5_rev_bank, v5_observe_src_rev()"]
    end

    subgraph TM["Slow Path: Multi-Phase 1s bpf_timer (bpf/timer.h, bpf/v5_decide.h)"]
        direction LR
        T1["PH_ROTATE -> PH_SUM ->\nPH_HLL0..4 -> PH_HH\nDekker win_cpu Bank Swap"] --> T2A["PH_DECIDE (Tier 2A Macro)\nv5_macro_decide()\n10-feat Q14 + Online Norm\n-> LAPIS-R+ (default)\n-> CUSUM + Hard Override"]
        T2A --> T2B["PH_MICRO (Tier 2B Micro)\nph_micro() -> bpf_loop(64)\nv5_persrc_step() (6-feat Q14\n24x8 LODA + Per-Src CUSUM)\nFreeze pop if any cls != NORMAL"]
        T2B --> T3["PH_BLOCK -> PH_REBAL -> PH_END\nUpdate mode_map, glob_bud slices,\nblocked, v5_src_policy, ringbuf events"]
    end

    OBS2A == "Per-CPU Double-Buffered\nPre-Action Banks" ==> T1
    OBS2B == "2-Bank LRU + 64-Slot\nCandidate Ring" ==> T2B
    PKREV == "Egress Proofs &\nReply Attribution" ==> S3
    T3 == "Narrow Policy Contract:\nmode_map, glob_bud, v5_src_policy" ==> S12
```

### 2.1 BPF Program Hooks (`bpf/lapis.bpf.c`)

| Program | ELF Section | Role & Scope |
| :--- | :--- | :--- |
| `lapis_in` | `xdp.frags` | Primary dataplane attached to both `outside_if` (`ens18`) and `inside_if` (`ens20`, inline mode) or host outside interface (`TOPOLOGY_HOST`). Handles multi-buffer frames (`xdp.frags`). |
| `lapis_egress` / `lapis_egress_tc` | `tcx/egress` / `tc` | Host-mode egress observer (`TOPOLOGY_HOST`) feeding `pk_reverse()` for TCP handshakes, DNS queries, UDP server promotions, ICMP echo requests, and Tier 2B reply attribution. |
| `lapis_sockops` | `sockops` | Optional host-mode cgroup observer recording kernel-confirmed TCP established sockets (`sk_established`, `sk_born`). |
| `lapis_admin` | `xdp` | Control-plane `BPF_PROG_TEST_RUN` entry point for `ADMIN_TIMER_START`, `ADMIN_TIMER_STOP`, and atomic two-phase config transaction commands (`ADMIN_ARM_TX`, `ADMIN_CONFIRM_TX`, `ADMIN_EXPIRE_TX`). |

### 2.2 Fast Path Admission Pipeline (`bpf/pktpath.h`)

Forward packets on `outside_if` execute `forward_registered()` (`bpf/pktpath.h:1727-1773`) inside a Dekker-pinned epoch bank (`window_enter`/`window_leave`, `win_cpu` active counters):

1. **Pre-Action Accounting (`pk_offered`, `v5_observe_fwd`):** Records offered packet/byte counts, 8-bin wire-size histograms, 16-subwindow burst counters, and per-CPU Space-Saving top-8 sketches (`v5_ss_bank`) before any drop verdict.
2. **Stage S1 (`pk_s1`):** Structural L2–L4 sanity, RFC 6890 bogon/martian filtering with `allow_net[4]` allow-list (supporting RFC 2544 `198.18.0.0/16` disjoint testing), ARP MAC-SHA equality (RFC 826), TCP flag invariants (NULL / SYN+RST / SYN+FIN rejection), and ICMP type/code/PMTU sanity.
3. **Stage S2 (`pk_s2`, `bpf/pktpath.h:580-674`):**
   - Static ACLs (`ingress_blocks`, `ingress_prefix`, `ingress_multi`), manual blocks (`manual_blocks`), and gateway MAC/IP bypass.
   - **Tier 2B Surgical Policy Enforcement (`bpf/pktpath.h:604-615`):** When `v5_mode == V5_MODE_TWOTIER`, looks up `p->src` in `v5_src_policy` (`32,768`-entry `BPF_F_NO_COMMON_LRU` hash): `V5_ACT_BLOCK` returns `W_DROP_ML_BLOCK`; `V5_ACT_PROBATION` enforces a per-source GCRA soft cap (`probation_rl = 20 pps`, burst `20`) returning `W_DROP_ML_PROBATION` on excess.
   - Flat `blocked` LRU check (preserving already-established `tcp_flow` entries), `verified` / `chal_grants` / `chal_verified` lookup, and **strong-proof cross-class `verified_host` lookup** (`W2-02` / v5.1 R1, `bpf/pktpath.h:37-38,667-672`): `pk_s2()` sets `x->host_ver = 1` for `!x->ver && !p->is_frag && (k == C_ICMP || k == C_UDP || k == C_DNS)` **only** when `vh && now < L_READ_ONCE(vh->exp_ns) && (L_READ_ONCE(vh->proof_mask) & PROOF_STRONG_MASK)`, where `#define PROOF_STRONG_MASK (1U << PROOF_TCP)`. Weak/stateless proofs (`PROOF_UDP`, `PROOF_DNS`, `PROOF_ECHO`) can neither unlock `use_host_ver = 1` in `pk_budget()` nor trigger Tier 2B `v5_observe_src_fwd()` allocations (RFC 4732, RFC 9293).
4. **Stage S3 (`lapis_forward_guard`, `bpf/pktpath.h:1643-1670`):**
   - `g_tcp` + `tcp_challenge` / `tcp_rst_peek`: Matches inbound ACK against `tcp_hs` (`PROOF_TCP`) and, in `M_ATTACK`, challenges unverified SYNs via stateless 128-bit keyed **RST-cookie SYN-ACK** (`XDP_TX`, `W_CHALLENGE_TX`); valid RST returns grant a 30s `chal_grants` entry (`W_CHALLENGE_OK`, `bpf/pktpath.h:940-1030`).
   - `g_dns`: Matches inbound `sport == 53` DNS replies against outbound query state in `dns_q` (txid + query fingerprint, RFC 5452, `PROOF_DNS` per-5-tuple only).
   - `g_udp`: Enforces default-drop / reflection-port isolation, dedicated IPv4 fragment budget (`LV_IPV4_FRAG = 50 pps`, `W2-07`), and split `udp_pending` vs active `udp_server` (`HS_ACTIVE_BIT`) LRU tables (`W2-05`, `bpf/pktpath.h:1113-1165,1397-1429`) so spoofed single-packet floods cannot evict established UDP server sessions, while active UDP 5-tuples stay verified per-5-tuple without granting host-wide `verified_host` priority.
   - `g_icmp`: Pairs inbound Echo Reply (`type=0`) against outbound `icmp_echo` (`PROOF_ECHO` per-5-tuple only) and validates quoted headers on ICMP errors (`type 3/11/12`, `SP_ICMPERR`). Inbound Echo Requests (`type=8, code=0`) are stateless and rely on `LV_L3`/`LV_L4` or `PROOF_TCP`-verified `verified_host` (`use_host_ver`).
   - `g_arp`: Verifies known MACs (`arp_mac.known_until`) seeded by completed TCP handshakes (`admit_tcp`) or gateway configuration (`bpf/pktpath.h:1225-1238`).
5. **Stage S4 (`pk_budget`, `bpf/pktpath.h:1301-1362`):**
   - **Verified / `use_host_ver` tier:** Per-source `l1v[k]` (`C_ICMP=100`, `C_TCP=2000`, `C_UDP=5000`, `C_DNS=200` pps) followed by global class ceiling `LV_L4` (`l4_rate`: `C_ARP=200`, `C_ICMP=2000`, `C_TCP=20000`, `C_UDP=50000`, `C_DNS=2000` pps; `include/lapis_cfg.h:74-78`).
   - **Unverified tier (`unverified_budget`, `bpf/pktpath.h:1251-1276`):** Per-source `l1u[k]` → per-`/24` prefix `l2[k]` (tightened `4×` in `M_SUSPECT`, `8×` in `M_ATTACK`) → global unverified pool `LV_L3` (`l3_rate`: `C_ARP=20`, `C_ICMP=200`, `C_TCP=1000`, `C_UDP=1000`, `C_DNS=100` pps, scaled by `l3_scale_pm = {1000, 500, 250}` → `25%` in `M_ATTACK`) → global ceiling `LV_L4`.
6. **Stage S5 (`pk_admit`, `bpf/pktpath.h:1368-1447`) & Reverse Path (`pk_reverse`, `bpf/pktpath.h:1506-1620`):** Atomically consumes one-shot proofs (`tcp_hs`, `dns_q`, `icmp_echo`), promotes TCP flows into `tcp_flow` + `verified`, advances `udp_pending` → `udp_server`, and writes `verified_host` (`mark_host_verified(..., PROOF_TCP, ...)`, `v5_ver_host_ttl_s = 60s`) **exclusively** for `PROOF_TCP` in `admit_tcp()` (`:914`) and `complete_active_tcp()` (`:1465`). Weak `PROOF_UDP` (`pk_reverse()`), `PROOF_DNS`, and `PROOF_ECHO` (`pk_admit()`) writes to `verified_host` are removed so outbound DNS/ICMP or UDP echo traffic cannot churn `verified_host` (`32,768`-entry `BPF_F_NO_COMMON_LRU`) and evict legitimate `PROOF_TCP` clients, while per-5-tuple `udp_server`, `dns_q`, and `icmp_echo` verification remains intact.

---

## 3. Tier 2A: Macro Class Guard (`LAPIS-R+`)

Tier 2A runs inside `PH_DECIDE` (`v5_macro_decide` in `bpf/v5_decide.h:763-803` → `v4_mode_step` in `include/lapis_v4.h:786-911`) once per 1-second epoch for each of the 5 protocol classes (`C_ARP`, `C_ICMP`, `C_TCP`, `C_UDP`, `C_DNS`).

- **Selective Engine Execution (`W2-08`/`W4-01`):** Only engines whose bit is set in `macro_eval_mask` are evaluated. By default `macro_active_eng = V4_ENG_R_PLUS (0)` and `macro_eval_mask = 1 << 0`, eliminating unused shadow engine overhead while retaining optional `v4A-HST` (4-D shape subspace `(Z_OPEN, Z_CONC, Z_SZ_TVD, Z_BURST)`) and `v4A-LODA` via `SET macro-engine r-plus|hst|loda`.
- **10-Feature Pre-Action Q14 Vector (`v4_extract_shared10`, `include/lapis_v4.h:403-467`):**
  - *Protocol Invariants (slots 0–4):* `X_MALFORM` (`M/P`), `X_UNVR` (`off_unver_req/P`), `X_HS_FAIL` (matured handshake/proof failure ratio; gated by **`T >= 16 && N >= 16`** for `C_TCP` in `include/lapis_v4.h:421` — synced bit-for-bit across Host C, Kernel BPF, `ml_lapis/verify_v4_parity.py:393`, and `ml_lapis/v5_gate0_falsify.py:542` — forced `0` when `blind_egress = 1`), `X_POOL_UNV` (`Q_sat(r_unv, l3_rate)`), `X_PORT_ANOM` (`off_port_anom/P`). The `N >= 16 && T >= 16` cohort gate provides `>2.6×` margin above benign cold-start burstiness (`N <= 6` in warmup) while preserving RFC 4987 sensitivity to `>= 16 pps` SYN floods.
  - *Locally Normalized Behavioral Shape (slots 5–9):* One-sided robust z-scores (`EWMA`/`MAD` with clamped anti-boiling-frog step `max_step = 16` after 5 warming windows) for `Z_RATE` (`log2_q10(r_pps+1)`), `Z_OPEN` (`off_opener/P`), `Z_CONC` (`unv_top8/P`), `Z_SZ_TVD` (8-bin wire-size histogram total variation distance), and `Z_BURST` (16-subwindow peak-to-mean concentration).
- **Controller & Universal Hard Capacity Saturation Override (RFC 4732, `include/lapis_v4.h:854-897`):**
  - Flash-crowd separation caps `r_score` / `fused` at `520` (max `M_SUSPECT`) when `proto_viol < 2457` (`<15%`) and no shape/capacity violation occurs.
  - Page's CUSUM (`cusum = clamp(cusum + fused - 260, 0, 2000)`) with asymmetric hysteresis (escalate ≤1 level/window; recover after `3` consecutive calm windows).
  - **Universal Hard Override (`include/lapis_v4.h:886-890`):** For every class, if `l3_rate > 0 && r_pps >= floor_pps && X_POOL_UNV >= 13107` (unverified offered rate ≥ `4× l3_rate`), immediately forces `mode = M_ATTACK` and sets `override_triggered = 1`.
  - **Poison-Safe Online Update:** Updates normalizer only when `mode == M_NORMAL && r_score < 180 && cusum == 0 && !ver_overload && Z_RATE < 2048`.

---

## 4. Tier 2B: Micro Per-Source In-Kernel ML (`v5-PerSrc-LODA`)

While Tier 2A protects class capacity against volumetric floods, low-rate pulsing bots from verified/return-path-routable IPs stay below macro `floor_pps` and `l3_rate`. Tier 2B (`include/lapis_v5_persrc.h`, `bpf/v5_decide.h:359-533,805-984`) addresses this gap via an unsupervised, scale-invariant per-source LODA anomaly detector (adapted from Pevný, *Machine Learning* 2016) running 100% in-kernel.

> [!NOTE]
> **Feature Dimensionality Clarification:** Tier 2B `v5-PerSrc-LODA` extracts **6 scale-invariant Q14 features (`V5_FEATS = 6U`, `f0..f5`)** in `include/lapis_v5_persrc.h:34,313-358`, distinct from the 4-D shape subspace used by Tier 2A's optional macro `v4A-HST` engine (`include/lapis_v4.h:551-576`).

### 4.1 `O(1)` Fast-Path Observation & Zero-Spoofed Guarantee

- `v5_observe_src_fwd()` (`bpf/v5_decide.h:509-519`) returns immediately if `v5_mode == V5_MODE_MACRO_ONLY`, `p->is_arp`, `p->is_frag`, or `!(x->ver || x->host_ver)`.
- Verified sources update a 96-byte `struct v5_src_live_obs` (`bpf/maps.h:26-39`) in epoch-banked `v5_src_obs_{0,1}` (`V5_SRC_OBS_MAX = 4096` entries each) in `O(1)` time: bytes, packet count, min/max length, `sum |len_i - len_{i-1}|`, `sum iat`, `sum |iat_i - iat_{i-1}|`, 16-subwindow bitmask `sub_mask_16b`, peak subwindow count `sub_max_pkts`, destination port changes `dport_changes`, and `opener_pkts`.
- Reverse-path `v5_observe_src_rev()` (`bpf/v5_decide.h:522-533`) performs a **lookup-only** (`0` allocations) atomic increment of `obs.reply_pkts` for tracked IPs. Configured `SVC_ONE_WAY` UDP services suppress false asymmetry by setting `reply_pkts = pkts, opener_pkts = 0` (`bpf/v5_decide.h:892-895`).
- Once a source reaches `V5_MIN_SRC_PKTS = 4` packets in the active epoch, it is atomically pushed once (`V5_OBS_F_IN_CAND`) into the bounded 64-entry candidate ring `v5_src_cand` (`V5_CAND_MAX = 64`, `include/lapis.h:312-322`).

### 4.2 Six Scale-Invariant Q14 Behavioral Features (`v5_extract_feat6`)

None of `f0..f5` take raw absolute PPS as input, allowing high-rate legitimate "power users" to remain indistinguishable from normal users when their protocol rhythm and reciprocity are benign (`include/lapis_v5_persrc.h:313-358`):

| Feature | Definition (Integer Q14 `[0, 16384]`) | Security Intuition |
| :---: | :--- | :--- |
| `f0` | **Size Uniformity:** `((1 - (lmax-lmin)/lmax) + (1 - len_sum_diff/((pkts-1)*lmax))) / 2` | Synthetic/fixed-payload bots exhibit near-`16384` uniformity vs heterogeneous benign sessions. |
| `f1` | **IAT Regularity:** `1 - iat_abs_diff_sum_ns / (2 * iat_sum_ns)` | Periodic/scripted senders yield low inter-arrival jitter (high `f1`). |
| `f2` | **Sub-Window Burst Concentration:** `sub_max_pkts / pkts` | Short-duty pulsing floods concentrate packets into 1–2 of the 16 sub-windows. |
| `f3` | **Temporal Sparsity:** `(16 - popcount16(sub_mask_16b)) << 10` | Intermittent ON/OFF pulsing leaves most 62.5 ms sub-windows empty. |
| `f4` | **Directional / Opener Asymmetry:** `max((opener - reply)/opener, (pkts - 2*reply)/pkts)` | Tolerates RFC 9293 2:1 delayed-ACK ratios while exposing unreciprocated floods. |
| `f5` | **Small-BPP + Port-Churn Composite:** `(dport_changes/(pkts-1) + max(0, 1500-bpp)/1500) / 2` | Captures tiny-packet / port-scanning patterns without PPS dependence. |

### 4.3 Analytic 24-Projection LODA, Drift-Bounded Normalizer, & Surgical Hysteresis

Inside `PH_MICRO` (`ph_micro` → `bpf_loop(64, v5_micro_cb)` → `v5_persrc_step`, `bpf/v5_decide.h:879-984`, `include/lapis_v5_persrc.h:565-676`):

- **Population Normalizer (`struct v5_pop_norm`, `104 B`):** Standardizes `raw6` against population `(mu, mad)` with one-sided z-score cap `V5_Z_CAP = 8192` (`4.0` robust-sigma) and cold-start anchor drift bounds (`V5_MAX_DRIFT_MU = 2048`, `V5_MIN_MAD = 2048`, `V5_MAX_MAD = 6144`) to block boiling-frog baseline poisoning (Arp et al., 2022).
- **24 × 8 Analytic LODA (`struct v5_loda_pop`, `1,160 B`; total `struct v5_pop_state = 1,264 B`):** `V5_LODA_W[24][6]` uses 24 permutation-symmetric Q8 unit-norm projections (6 single-axis `256`, 15 pairwise diagonals `181`, 2 triple diagonals `148`, 1 grand 6-axis diagonal `104`; each feature appears in exactly 8 projections). Binning compiles to a single right-shift (`p >> V5_LODA_BIN_SHIFT`, `19` bits). Log-density scoring uses a 257-entry `V5_LOG2_Q15_TAB` lookup table.
- **Warmup Gate & Anti-Poisoning Freeze:**
  - `ml_ready = (pop->loda.total_ref >= V5_WARMUP_MIN)` where `V5_WARMUP_MIN = 128` clean source-window observations (`include/lapis_v5_persrc.h:38`, `bpf/v5_decide.h:933,982`).
  - `ph_micro()` computes `allow_pop` (`bpf/v5_decide.h:950-961`): population learning is permitted **only when `ts->valid == 1` AND all 5 macro classes are in `M_NORMAL`**. Even then, post-warmup updates require `action == V5_ACT_PASS && cusum == 0 && score < V5_POP_UPD_MAX_SCORE (360) && raw6[4] < V5_POP_UPD_MAX_ASYM (4096)` (`include/lapis_v5_persrc.h:644-654`).
  - **Deterministic Evaluation Readiness Gate (`eval_suite/`):** Per Arp et al. (2022) and RFC 9411, `eval_suite/multi_attack_bench.py` and `eval_suite/breaking_point.py` enforce `ml_ready == 1 && pop_ready_obs >= 128` for all `TWOTIER_WARMUP_ENGINES` (`lapis-v5-twotier`, `lapis-v5-shadow`, `lapis-v5-twotier-hst`, `lapis-v5-twotier-loda`): when `with_benign and warmup_s > 0`, after the initial baseline warmup the harness polls `GET v5-status` and runs bounded `5s` benign extension slices up to `--max-warmup-s`; regardless of `--warmup-s 0` or `--no-benign`, whenever `--require-ml-ready` (or default `warmup_s > 0`) is enabled on those engines, `run_one()` checks `warmup_ml_ready == 1 and pop_ready_obs >= 128` prior to attack injection, records `warmup_actual_s`, `warmup_ml_ready`, `warmup_pop_ready_obs`, and `ml_ready_gate_ok` in `summary.json`, and fails closed (`ml_ready_gate_ok = False` + `RuntimeError`) if unready. Under `--resume`, rows are only reused when `run_dir/summary.json` is valid/unfailed and `ml_ready_gate_ok` is `True` (or legacy two-tier rows verify `ml_ready == 1` and `pop_ready_obs >= 128`). Separately, Phase 3 `eval_suite/v5_live_ablation.py` launches continuous `v5_ablation_gen.py` benign warmup traffic, polls `GET v5-status` at `1s` intervals until `ml_ready == 1 and pop_ready_obs >= 128` and `elapsed >= --min-warmup-s` (bounded by `--max-warmup-s`, without `5s` extension slices, `--require-ml-ready`, or `--resume`), and records readiness and `valid` status in `result.json`.
- **Per-Source CUSUM & Surgical Tiering (`struct v5_src_state`, `16 B` in 32,768-entry LRU):**
  - `cusum = clamp(cusum + score - V5_CUSUM_DRIFT (420), 0, V5_CUSUM_MAX (2400))`; idle windows (`obs->pkts < 4`) abstain and decay by `V5_CUSUM_DECAY_IDLE (220)`.
  - `V5_ACT_PROBATION`: `score >= 480 || cusum >= 420` (writes `v5_src_policy` with `15s` TTL, soft-throttled to `20 pps` in S2).
  - `V5_ACT_BLOCK`: `(cusum >= 950 && score >= 540) || cusum >= 1250` (writes `v5_src_policy` with `30s` TTL, dropped in S2 as `W_DROP_ML_BLOCK`).
  - Asymmetric hysteresis escalates ≤1 step per epoch (`PASS -> PROBATION -> BLOCK`) and steps down after `V5_CALM_WINS = 3` consecutive calm windows. Every action transition emits an `EV_V5_SRC` event over the 4 MiB `events` ringbuf.

---

## 5. `bpf_timer` State Machine, Slice Rebalancing, & Control Plane

The periodic timer (`bpf/timer.h:770-923`) chains 11 short bounded callbacks (`GAP_NS` apart) to keep every callback well below verifier complexity and softirq budgets:

`PH_ROTATE` (swap epoch bank & clear next `v5_src_cand` ring) → `PH_SUM` → `PH_HLL0..4` → `PH_HH` (heavy-hitter merge) → `PH_DECIDE` (Tier 2A macro `v5_macro_decide`) → `PH_MICRO` (Tier 2B `ph_micro`) → `PH_BLOCK` (heavy-hitter blocking) → `PH_REBAL` (`apply_slices` per-CPU GCRA budget distribution) → `PH_END` (re-arm for next 1s window).

- **Per-CPU GCRA Slice Math (`apply_slices`, `bpf/timer.h:655-729`):** Each non-shared global budget (`LV_L3`, `LV_L4`, `LV_DNSU`, `LV_ICMPU`, etc.) allocates every CPU a minimum floor `SHARE_ONE / (4 * ncpu)` and distributes the remaining share proportionally to `cpu_pkts[cpu] + off_pkts / (4 * ncpu)`. On a 2-vCPU VM with a single active RX queue (`ncpu = 2`, 100% traffic on 1 CPU), the active CPU receives `0.125 + 0.75 * (1.125 / 1.25) = 0.80` (`80%`) of the configured global class rate (e.g., `1,600 pps` of `l4_rate[C_ICMP] = 2,000 pps`).
- **Control-Plane CLI & Socket Protocol (`user/ctl_server.c`, `user/lapis_run.c`):**
  - Startup flags: `--v5-mode macro-only|two-tier|shadow`, `--macro-engine r-plus|hst|loda`, `--blind-egress`, `--enforce`.
  - Live `lapisctl` commands: `GET v5-status`, `GET v5-sources`, `SET v5-mode <mode>`, `SET macro-engine <eng>`, `SET v5-rebaseline` (bumps `rebaseline_seq` atomically via `COMMIT`/`CONFIRM` to reset both Tier 2A and Tier 2B online baselines cleanly).

---

## 6. Verifier Footprint, Map Inventory, & Verification Gates

Verified on kernel **`Linux 6.8.0-151-generic`** (`build/lapis.bpf.o`, `build/lapis.test.bpf.o`, Gate 1 `GATE_RESULT.md`):

| Metric | LAPIS v5.1 (`LAPIS_ABI 15`) | Verifier / Design Budget | Source / Verification |
| :--- | :---: | :---: | :--- |
| `LAPIS_ABI` & `LAPIS_SCHEMA_HASH` | **`15`** (unchanged) | ABI 15 lockstep | `include/lapis.h:16,537-547` |
| Floating-point instructions | **`0`** | `0` | `llvm-objdump-18` (`build/lapis.bpf.o` `32,253` lines; `lapis.test.bpf.o` `33,289` lines) |
| Max single BPF stack frame | **`288 B`** (`280 B` test) | `< 512 B` | `lapis_admin` (`288 B`), `LBB67_4` (`280 B`); `loader --load-only` PASS |
| Verified insns (v5.1 live `--stats`) | `lapis_in` **`287,599`**, `lapis_admin` **`509,532`**, `lapis_egress` **`64,516`** | `< 1,000,000` | `-71%` on `lapis_in` vs v4's `998,015`; `loader --load-only --stats` PASS on v5.1 |
| Production BPF maps | **`66`** (`71` test) | Bounded LRU/Array | `readelf -sW build/lapis.bpf.o` (`.maps`) |
| `kern_test` (`BPF_PROG_TEST_RUN`) | **`1,372 / 1,372` PASS** | `0` failures | `sudo -n build/kern_test build/lapis.test.bpf.o` (incl. `t_v5_r1_proof_isolation`) |
| `security_host` & `protocol_state_host` | **`2,780 / 2,780`** & **`17 / 17`** | `0` failures | `make test-host protocol-host` |
| `stress-host` (`window_stress`) | **`0.000000%` unpinned failopen** | `0` lost | `exact_lost=0` across `~2.2M–2.6M` pkts (`4 2000 4`, `4 2000 16`, `4 0 16`) |
| `make test-testbed` & `webui-check` | **`141 / 141`** & **`45 + 12` PASS** | `0` failures | `testbed/tests/test_*.py`; `test_webui` (`45`) + `test_history_epochs` (`12`) |
| Tier 2A Python↔C↔Kernel Parity | **`384,222 / 384,222` steps, `0` mismatch** | Bit-exact Q14 | `python3 ml_lapis/verify_v4_parity.py --kernel` (`~670–710 ns/step`) |
| Tier 2B Gate 0 Falsification & Parity | **`328 / 328` steps, `0` mismatch** | Bit-exact Q14 | `python3 ml_lapis/v5_gate0_falsify.py` (`0` float, `304 B` verifier stack, `FPR=0`) |
| Build warnings (`make all`; `PROFILE=production` alias) | **`0` warnings** | `0` warnings | `make clean && make all && make PROFILE=production all` (`PROFILE=production` is a no-op alias in v5 `Makefile` where `PROFILE ?= v5`, `OUT ?= build`) |

---

## 7. Alignment with RFCs & Primary Security Literature

| Reference | Architectural Alignment in LAPIS v5.1 |
| :--- | :--- |
| **RFC 4732** (Internet DoS Considerations) | Separates legitimate flash crowds from protocol-violating floods via semantic cap (`allow_attack`), enforces an unconditional Universal Hard Capacity Saturation Override (`X_POOL_UNV >= 13107`), and isolates `verified_host` from weak/stateless writes (`PROOF_UDP`, `PROOF_ECHO`, `PROOF_DNS`) to prevent cross-class pool exhaustion and LRU eviction churn. |
| **RFC 6890** (Special-Purpose IPv4 Registries) | Enforces bogon/martian filtering in S1 with explicit `allow_net[4]` allow-listing so RFC 2544 (`198.18.0.0/16`) testbed traffic passes S1 cleanly without bypassing S2–S5 defenses. |
| **RFC 9293 & RFC 4987** (TCP Specification & SYN Flooding) | Tracks 3-way handshakes (`tcp_hs` → `tcp_flow`), rejects invalid flag combinations in S1, uses stateless SYN-ACK RST-cookies (`XDP_TX`) in `M_ATTACK`, gates cross-class `verified_host` admission exclusively on 32-bit ISN+ACK return-path proof (`PROOF_STRONG_MASK = 1U << PROOF_TCP`), gates `C_TCP` `X_HS_FAIL` at cohort floor `T >= 16 && N >= 16`, and embeds 2:1 delayed-ACK tolerance in Tier 2B `f4`. |
| **RFC 5452** (DNS Resilience) | Matches inbound DNS replies (`sport == 53`) strictly against live outbound query tuples and question fingerprints in `dns_q` (`PROOF_DNS` per-5-tuple only), isolating spoofed reflection into `LV_DNSU` (`20 pps`). |
| **RFC 826** (ARP) | Rejects L2/ARP `smac != sha` spoofing in S1 and grants `arp_mac` priority to MACs proven via completed TCP handshakes or gateway configuration. |
| **RFC 9411** (Security Device Benchmarking) | Enforces deterministic pre-attack warmup readiness (`ml_ready == 1 && pop_ready_obs >= 128` via `GET v5-status`), monitors `<5%` `rx_gap_pct` testbed saturation validity, and separates success vs right-censored per-protocol latency (`p99_success_ms` vs `censored_p99_ms`). |
| **Sommer & Paxson (2010)** | Avoids closed-world supervised attack classifiers; preserves high benign continuity via tiered `PROBATION` before `BLOCK` and explicit operational boundary disclosure (S2 Shared-`/24`). |
| **Arp et al. (2022)** | Eliminates raw PPS/lab-rate shortcut features in Tier 2B (`f0..f5` scale-invariant), enforces cold-start drift bounds (`V5_MAX_DRIFT_MU`), freezes population learning during macro attacks (`allow_pop = 0`), gates attack launch on `ml_ready == 1` (`--require-ml-ready`), and reports disjoint-IP multi-engine evaluations. |
| **Pevný (2016) / HorusEye (2023) / Wang et al. (2022)** | Implements LODA via 24 analytic Q8 unit-norm projections with integer LUT log-density in `bpf_timer` (avoiding per-packet ML cost) and restricts per-source LRU allocation strictly to verified sources (zero spoofed-IP state exhaustion). |

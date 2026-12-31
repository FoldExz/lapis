# Macro detection specification

**Document Type:** Reference
**ABI Target:** LAPIS 0.x

> The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown here.

This specification defines the Tier 2A Macro Class Guard in LAPIS 0.x. Tier 2A evaluates per-protocol traffic classes (`C_ARP`, `C_ICMP`, `C_TCP`, `C_UDP`, `C_DNS`) once per epoch inside the Linux eBPF periodic timer to drive class-level protection modes (`M_NORMAL`, `M_SUSPECT`, `M_ATTACK`).

## 1. Scope and design rationale

The Tier 2A macro detection subsystem satisfies three architectural requirements:

1. **100% in-kernel fixed-point execution:** Feature extraction, online normalization, inference, model updates, and mode control MUST execute inside the Linux eBPF kernel dataplane using pure integer Q14 and Q10 arithmetic, zero floating-point instructions, bounded loops, and per-subprogram stack frames under 512 B.
2. **Apples-to-apples evaluation:** All six in-kernel engines (R, DT, RF, MLP, HST, and LODA) operate on the exact same 10-feature pre-action Q14 input vector, `OnlineRobustNormalizer`, Page's CUSUM accumulator, asymmetric hysteresis controller, floor-rate guard, universal capacity saturation override, and poison-safe update gate.
3. **Zero-dataset deployment:** The advertised production engines (`r-plus` / `rule`, `hst`, and `loda`) require no client PCAP captures, labeled attack datasets, or offline retraining. Each class calibrates automatically in-kernel across traffic scales from 100 pps to 10 Mpps.

| Prototype stage | Design | Architectural outcome |
| :--- | :--- | :--- |
| Early multiclass (`LAPIS+A`) | 9-feature supervised multiclass classifiers (`DT`, `RF`, `MLP`) | Coupled to absolute PPS scales and lab traffic generators. |
| Compact-13 (`E13` format 5) | 13 slots with 6 masked to `0` (7 active features) | Supervised binary classifier running shadow-only; live decisions fell back to static rules. |
| Frozen baseline (`Mono-GBDT`) | 14 excess features over an offline frozen baseline | Required per-deployment labeled PCAPs, violating zero-dataset deployment. |
| Zero-shot supervised (Gate 0) | Online normalizer paired with universal supervised classifiers | Passed synthetic holdout (`0.00%` FPR) but failed on real testbed PCAPs due to the closed-world gap. |
| LAPIS 0.x Tier 2A (`r-plus`, `hst`, `loda`) | Shared 10-feature Q14 contract, `OnlineRobustNormalizer`, 4-D shape ML with additive `r_score` fusion, Page's CUSUM, universal hard override | Zero client datasets, 100% integer in-kernel execution, zero false `ATTACK` triggers on real benign PCAPs. Engine R (`r-plus` / `rule`) is the active default; `hst` and `loda` are opt-in. |

## 2. Two-path dataplane architecture

LAPIS enforces strict separation between Path 1 (per-packet XDP fast-path) and Path 2 (per-epoch periodic timer mode decision). The two paths communicate only through double-buffered pre-action observation maps and the narrow policy output contract (`mode_map`, `glob_bud`, and `blocked`).

```mermaid
flowchart TB
    subgraph P1["Path 1: Per-packet fast-path (XDP ingress + egress)"]
        direction LR
        A1["Parse -> Scope -> Classify"] --> A2["Pre-action observer\nv5_observe_fwd / v5_observe_rev\n(per-CPU double-buffered banks)"]
        A2 --> A3["S1 Structural -> S2 Blocked/Verified\n-> S3 Proof/Challenge"]
        A3 --> A4["S4 GCRA Budgets & S5 Commit\n(reads mode_map & glob_bud)"]
        A4 --> A5["PASS / DROP / TX"]
    end

    subgraph P2["Path 2: Per-epoch macro decision (bpf_timer, nominal 1 s)"]
        direction LR
        B1["PH_ROTATE + PH_SUM + PH_HH\n(v5_on_rotate & per-CPU merge)"] --> B2["Quality & abstain gate\n(override check before abstain)"]
        B2 --> B3["Shared 10-feature extraction\n+ OnlineRobustNormalizer"]
        B3 --> B4["Active engine(s) in macro_eval_mask\n(default: R / r-plus; optional: hst, loda)"]
        B4 --> B5["Universal controller\n(cap -> CUSUM -> hysteresis -> hard override)"]
        B5 --> B6["PH_BLOCK + PH_REBAL\n(updates mode_map, glob_bud, blocked)"]
        B5 --> B7["Poison-safe gated update\n(updates norm + HST/LODA when clean)"]
    end

    A2 == "Pre-action snapshot banks\n(v5_obs_bank, v5_ss_bank, v5_rev_bank)" ==> B1
    B6 == "Narrow decision contract\n(mode_map + glob_bud + blocked)" ==> A4
```

### 2.1 Separation invariants and concurrency

1. **Fast-path isolation:** Path 1 MUST NOT execute ML inference, online normalization, or global locking for Tier 2A. Per-packet overhead is bounded to lockless per-CPU counter updates (`v5_observe_fwd_inner()` in [src/bpf/ml/observe.h](../../src/bpf/ml/observe.h)), a 16-set, 4-way **Set-Associative Space-Saving** sketch update (`v5_ss_update()`, 64 entries per `(bank, class)`, Metwally et al., 2005; NOT Elastic Sketch), and 64-bit HyperLogLog (`M = 1024`, Flajolet et al., 2007 / Heule et al., 2013). Under CPU overload (`sketch_factor > 1`), `pk_offered()` performs `1/k` packet-level sampling to bypass per-packet SipHash cost, so `ph_hll()` reports `uniq` as an unscaled sampled-source lower bound and suppresses `new_src = 0`.
2. **Pre-action invariance:** `v5_observe_fwd()` MUST execute before stages S1 and S2. Post-action telemetry (`F_DROP`, `drops`, `l4hit`, post-admission `ok_`, challenge outcomes, and GCRA token state) MUST NOT enter the 10-feature vector or online normalizer.
3. **Dekker-pinned reverse observation:** `v5_observe_rev()` in [src/bpf/ml/observe.h](../../src/bpf/ml/observe.h) uses a bounded 32-retry seqlock loop against `epoch` and pins `win_cpu->active[bank]` before writing `v5_rev_bank` (`rev_synack_tx` and `rev_udp_promoted`), with a store-release barrier (`L_BARRIER`) before publishing `r->epoch`. If pinning fails or the CPU index exceeds `ncpu`, the observer increments `v5_loss` via `v5_note_loss()`.
4. **Epoch rotation and merge:** `v5_on_rotate()` in [src/bpf/ml/macro_phase.h](../../src/bpf/ml/macro_phase.h) snapshots `v5_loss` to set `sc->window_complete` only when `sc->started && sc->tracked_epoch == cur_ep && sc->start_loss == count`. `v5_macro_decide()` merges per-CPU `v5_rev_bank`, `v5_obs_bank`, and `v5_ss_bank` (scaling sketch counts by `pcb->sketch_factor` when CPU overload sampling is active) into `v5_scratch`, then evaluates only engines enabled in `macro_eval_mask`.
5. **Rebaselining:** Incrementing `cfg->rebaseline_seq` (via `SET rebaseline` or `SET v5-rebaseline`) triggers `v5_step_eng_cb()` to zero all 30 `v5_macro_state` entries uniformly across all six engines, including inactive engines.

### 2.2 Engine registry and LAPIS 0.x CLI surface

The kernel engine registry in [include/lapis/ml/macro_detector.h](../../include/lapis/ml/macro_detector.h) (`enum v4_engine`) defines six engines (`V4_ENG_N = 6`). Only the three zero-dataset engines—R (`r-plus` / `rule`), `hst`, and `loda`—are accepted by `parse_v5_macro_engine()` (which passes `allow_supervised = 0` in [src/daemon/telemetry/daemon_state.c](../../src/daemon/telemetry/daemon_state.c)) and advertised on the LAPIS 0.x CLI (`--macro-engine`, `lapisctl ddos macro-engine`), control socket (`SET macro-engine`), and Web UI policy selector. The three supervised reference engines (`dt`, `rf`, and `mlp`) remain in the kernel engine registry, the compiled model header ([src/models/macro_models.h](../../src/models/macro_models.h)), the model corpus ([src/models/macro_models.json](../../src/models/macro_models.json)), and `parse_v5_macro_engine_ex(..., allow_supervised = 1)` (accepting only the exact tokens `dt`, `rf`, and `mlp`) for apples-to-apples benchmarking, parity verification, and `macro_eval_mask` evaluation.

| Enum ID | Engine | Wire / CLI token | Paradigm | Input subspace | Advertised on LAPIS 0.x CLI | Operational role |
| :---: | :--- | :--- | :--- | :--- | :--- | :--- |
| `0` | `V4_ENG_R_PLUS` (R) | `r-plus` (`rule`) | Rule-based protocol risk | `z10[0..9]` and `pool_tot` | Yes (default) | Active production default (`macro_active_eng = 0`). |
| `1` | `V4_ENG_DT` | `dt` | Supervised decision tree (`V4_DT_MAX_DEPTH = 5`, max 63 nodes) | `z10[6..9]` (4-D shape, fused with `r_score`) | Registry and benchmark only | Benchmark and parity baseline. |
| `2` | `V4_ENG_RF` | `rf` | Supervised random forest (`7` trees, `V4_DT_MAX_DEPTH = 5`) | `z10[6..9]` (4-D shape, fused with `r_score`) | Registry and benchmark only | Benchmark and parity baseline. |
| `3` | `V4_ENG_MLP` | `mlp` | Supervised integer MLP (`4 -> 16 ReLU -> 1`, `V4_MLP_IN = 4`) | `z10[6..9]` (4-D shape, fused with `r_score`) | Registry and benchmark only | Benchmark and parity baseline. |
| `4` | `V4_ENG_HST` | `hst` | Unsupervised 4-D streaming HS-Trees (`8` trees, depth `4`) | `z10[6..9]` (4-D shape, fused with `r_score`) | Yes (opt-in) | Shadow or opt-in early-warning engine. |
| `5` | `V4_ENG_LODA` | `loda` | Unsupervised 4-D streaming LODA (`16` projections, `8` bins) | `z10[6..9]` (4-D shape, fused with `r_score`) | Yes (opt-in) | Shadow or opt-in projection-based engine. |

When `cfg->macro_eval_mask` is `0`, `v5_macro_decide()` defaults the mask to `1U << active_eng` and always forces `active_eng`'s bit on (`eval_mask |= (1U << active_eng)`). Setting `SET macro-engine <rule|r-plus|hst|loda>` sets `macro_active_eng = eng` and `macro_eval_mask = (1U << eng)` so idle engines consume zero timer CPU cycles.

## 3. Shared 10-feature pre-action contract

Every enabled engine receives an identical 10-element integer vector `z10[0..9]` in Q14 fixed-point (`0..16384`, where `V4_Q14_ONE = 16384`) extracted by `v4_extract_shared10()` and normalized by `v4_norm_transform()`. Let $Q(a, b) = \min(16384, \lfloor 16384 \cdot a / b \rfloor)$ (`v4_q_div`), $Q_{\text{sat}}(a, b) = Q(a, a + b)$ (`v4_q_sat`), $P = \max(1, \text{off\_pkts})$, $N = \max(0, \text{off\_pkts} - \text{off\_ver\_pre})$, $M = \max(0, \text{off\_pkts} - \text{off\_struct\_ok})$, $r_{\text{pps}} = \lfloor \text{off\_pkts} \cdot 10^9 / \Delta t_{\text{ns}} \rfloor$, and $r_{\text{unv}} = \lfloor N \cdot 10^9 / \Delta t_{\text{ns}} \rfloor$.

### 3.1 Feature vector definitions

| Slot | Symbol | Group | Raw extraction (`raw10[i]`) | Normalized value (`z10[i]`) |
| :---: | :--- | :--- | :--- | :--- |
| `0` | `X_MALFORM` | Group 1: Protocol invariant | $Q(M, P)$ — structurally malformed L2–L4 frames | Pass-through (`raw10[0]`) |
| `1` | `X_UNVR` | Group 1: Protocol invariant | $Q(\text{off\_unver\_req}, P)$ — unverified non-opener requests | Pass-through (`raw10[1]`) |
| `2` | `X_HS_FAIL` | Group 1: Protocol invariant | Per-class failure ratio $Q(F, T)$ with cohort and `blind_egress` gates | Pass-through (`raw10[2]`) |
| `3` | `X_POOL_UNV` | Group 1: Capacity pressure | $Q_{\text{sat}}(r_{\text{unv}}, \max(1, \text{l3\_rate}))$ | Pass-through (`raw10[3]`) |
| `4` | `X_PORT_ANOM` | Group 1: Protocol invariant | $Q(\text{off\_port\_anom}, P)$ — known reflection source ports (`C_UDP`) | Pass-through (`raw10[4]`) |
| `5` | `Z_RATE` | Group 2: Local profile | `v4_log2_q10(r_pps)` (`0..65536`) | One-sided robust z-score vs. `mu[0], mad[0]` |
| `6` | `Z_OPEN` | Group 2: Local profile | $Q(\text{off\_opener}, P)$ | One-sided robust z-score vs. `mu[1], mad[1]` |
| `7` | `Z_CONC` | Group 2: Local profile | $Q(\min(\text{unv\_top8}, P), P)$ — top-8 unverified concentration | One-sided robust z-score vs. `mu[2], mad[2]` |
| `8` | `Z_SZ_TVD` | Group 2: Local profile | `0` (computed directly from `sz_q14[8]` vs. `norm.sz_hist[8]`) | $\min(16384, \max(0, \text{TVD} - 1024) \cdot 2)$ |
| `9` | `Z_BURST` | Group 2: Local profile | If $\text{peak} > 0 \land N \ge 8$: $Q(\max(0, 16 \cdot \text{peak} - N), 16 \cdot \text{peak})$, else `0` | One-sided robust z-score vs. `mu[4], mad[4]` |

**Per-class `X_HS_FAIL` (`raw10[2]`) cohort gates and `blind_egress` masking:**

- **`C_TCP`:** If `obs->blind_egress` is non-zero, `raw10[2]` MUST be `0`. Otherwise, with $T = \text{rev\_synack\_tx}$ and $F = \max(0, T - \text{hs\_ack\_matched})$, `raw10[2]` is $Q(F, T)$ when `T >= 16 && N >= 16`, and `0` otherwise. The `T >= 16 && N >= 16` cohort gate prevents small-sample SYN-ACK retry spikes from triggering false positives during low-rate or recovery windows.
- **`C_UDP`:** If `obs->blind_egress` is non-zero, `raw10[2]` MUST be `0`. Otherwise, with $T = \text{udp\_srv\_new}$ and $F = \max(0, T - \text{rev\_udp\_promoted})$, `raw10[2]` is $Q(F, T)$ when `T >= 4`, and `0` otherwise.
- **`C_DNS`:** Ingress-only (NOT masked by `blind_egress`). With $T = \text{off\_pkts}$ and $F = \text{dns\_bad\_or\_incomp}$, `raw10[2]` is $Q(F, T)$ when `T >= 4`, and `0` otherwise.
- **`C_ICMP`:** Ingress-only (NOT masked by `blind_egress`). With $T = \text{off\_pkts}$ and $F = \text{icmp\_bad\_err\_or\_unp}$, `raw10[2]` is $Q(F, T)$ when `T >= 4`, and `0` otherwise.
- **`C_ARP`:** Ingress-only (NOT masked by `blind_egress`). With $T = \text{off\_pkts}$ and $F = \text{arp\_unsol\_reply}$, `raw10[2]` is $Q(F, T)$ when `T >= 2`, and `0` otherwise.

**Auxiliary signals outside `z10[0..9]`:**

- `pool_tot = v4_q_sat(r_pps, max(1, l3_rate))` tracks total offered load (verified plus unverified) relative to `l3_rate` for verified overload detection.
- `sz_q14[8]` normalizes the 8-bucket frame-size histogram `obs->szh[8]` into Q14 proportions summing to approximately `16384`.

### 3.2 Quality and abstain gates

`v4_mode_step()` enforces two distinct abstain paths before running feature extraction or inference:

1. **Incomplete or invalid window (`!obs->valid || obs->x_missing > 0`):**
   - `v4_mode_step()` MUST evaluate the **Universal Hard Capacity Saturation Override** before abstaining. If `obs->l3_rate > 0 && obs->off_pkts > 0 && obs->dt_ns >= 50000000`, it computes `r_pps` and `z3 = v4_q_sat(r_unv, obs->l3_rate)`. When `r_pps >= obs->floor_pps && z3 >= 13107`, it immediately sets `st->mode = M_ATTACK`, resets `st->calm = 0`, raises `st->cusum` to at least `850` (`if (st->cusum < 850U) st->cusum = 850U`), and sets `st->diag.override_triggered = 1`.
   - After this check, the engine sets `abstained = 1`, preserves `st->mode` and `st->cusum`, skips normalizer/ML updates, and returns `st->mode`.
2. **Valid, complete idle window (`obs->off_pkts < V4_MIN_PKTS`, where `V4_MIN_PKTS = 4`):**
   - The engine sets `abstained = 1` and skips normalizer/ML updates so tiny packet counts do not distort ratios.
   - To allow clean recovery when traffic stops, the engine decays `st->cusum` by `260` (`st->cusum = st->cusum > 260U ? st->cusum - 260U : 0U`). If `st->mode > M_NORMAL`, it increments `st->calm` and steps `st->mode` down by one level once `st->calm >= 3` (resetting `st->calm = 0`).

## 4. In-kernel fixed-point algorithms

All Tier 2A math is implemented in [include/lapis/ml/macro_detector.h](../../include/lapis/ml/macro_detector.h), [src/models/macro_models.h](../../src/models/macro_models.h), and [include/lapis/ml/math_lut.h](../../include/lapis/ml/math_lut.h).

### 4.1 Fixed-point math primitives and lookup tables

| Function or table | Location | Behavior |
| :--- | :--- | :--- |
| `v4_q_div(a, b)` | `include/lapis/ml/macro_detector.h` | Overflow-safe $\lfloor 16384 \cdot a / b \rfloor$ clamped to `[0, 16384]`; falls back to a 14-step binary long-division loop when $a > (2^{64}-1) \gg 14$. |
| `v4_q_sat(a, b)` | `include/lapis/ml/macro_detector.h` | Overflow-safe $\lfloor 16384 \cdot a / (a + b) \rfloor$ in `__u64`. |
| `v4_log2_q10(x)` + `V4_LOG2_Q15_TAB[257]` | `include/lapis/ml/macro_detector.h` | Pure-integer $\log_2(x + 1)$ in Q10 (`0..65536`) using `fls64`, linear interpolation over 257 Q15 entries, and nearest-integer rounding `((y_q15 + 16U) >> 5U)`. |
| `v4_scale_pps(pkts, dt_ns)` | `include/lapis/ml/macro_detector.h` | Exact saturating $\lfloor \text{pkts} \cdot 10^9 / \Delta t_{\text{ns}} \rfloor$ using a 30-step shift-add loop when remainder multiplication would overflow 64 bits. |
| `v4_sar_sym(x, shift)` | `include/lapis/ml/macro_detector.h` | Symmetric round-toward-zero signed right shift for EMA and `sz_hist` updates; eliminates downward ratchet bias present in arithmetic floor shifts. |
| `v4_sar_floor` / `v4_sar64_floor` | `include/lapis/ml/macro_detector.h` | Portable signed floor-shift matching Python `>>` toward $-\infty$. |
| `v4_relu64(v)` | `include/lapis/ml/macro_detector.h` | Branchless 64-bit ReLU (`s>>= 63` inline assembly under `__bpf__`). |
| `v4_sigmoid_0_1000(x_q10)` + `V4_SIGMOID_TAB[65]` | `include/lapis/ml/macro_detector.h`, `src/models/macro_models.h` | Piecewise-linear sigmoid mapping Q10 logits in `[-8192, +8192]` to `[0, 1000]`. |
| `LN_TAB[1025]`, `HLL_POW[64]`, `HLL_ZERO[64]` | `include/lapis/ml/math_lut.h` | Precomputed lookup tables used by the periodic timer's HyperLogLog cardinality estimation (`PH_HLL0..PH_HLL4`) alongside Tier 2A. |

### 4.2 OnlineRobustNormalizer

`struct v4_norm_state` (64 B per `(engine, class)`) maintains `ready_wins`, `mu[5]` (`rate_log`, `open`, `conc`, `anchor_mu0` locked when `ready_wins >= 5` via `pad[0] = 1`, `burst`), `mad[5]` (initialized to `512`, clamped to `[256, 4096]`), `sz_hist[8]`, and `initialized`.

**Transformation (`v4_norm_transform()`):**

- Group 1 slots (`0..4`) copy `raw10[0..4]` verbatim.
- Before initialization (`!n->initialized`), Group 2 slots (`5..9`) output `0`.
- After initialization:
  - Slot `8` (`Z_SZ_TVD`) computes the Q14 Total Variation Distance $\text{TVD} = \frac{1}{2} \sum_{i=0}^{7} |\text{sz\_q14}[i] - \text{sz\_hist}[i]|$, then outputs $z_{10}[8] = \min(16384, \max(0, \text{TVD} - 1024) \cdot 2)$.
  - Slots `5`, `6`, `7`, and `9` (indexed by `idx` $\in \{0, 1, 2, 4\}$ with `min_scales = {384, 512, 512, 512, 512}`) compute:

$$z_i = \min\!\left(16384,\;\left\lfloor \frac{\max(0, x_i - \mu_{\text{idx}}) \cdot 2048}{\max(\sigma_{\min,\text{idx}},\,\text{mad}_{\text{idx}})} \right\rfloor\right)$$

**Asymmetric clamped update (`v4_norm_update()`):**

On the first clean window (`!n->initialized`), `mu` copies `raw10[5, 6, 7, 9]`, `mad[0..4]` is set to `512`, `sz_hist[0..7]` copies `sz_q14[0..7]`, and `initialized = ready_wins = 1`. On subsequent clean windows, `ready_wins` increments (saturating at `0xFFFFFFFF`) and updates apply symmetric round-toward-zero shifts (`v4_sar_sym`):

| Phase | Condition | `shift` | `max_step_down` | `max_step_up` | `mad` clamp |
| :--- | :--- | :---: | :---: | :---: | :---: |
| Warmup | `ready_wins <= 5` | `2` | `512` | `512` | `[256, 4096]` |
| Steady state | `ready_wins > 5` | `5` | `16` | `8` | `[256, 4096]` |

Rate-limiting post-warmup upward steps (`max_step_up = 8` vs. `max_step_down = 16`) and clamping `mu[0] <= anchor_mu0 + 1024` (maximum `2x` rate drift once `pad[0] == 1`) resist slow boiling-frog drift while allowing smooth diurnal adaptation. Each `sz_hist[i]` computes `step = v4_sar_sym(sz_q14[i] - sz_hist[i], shift)`, clamps `step` to `[-max_step_down, +max_step_up]` (`[-512, +512]` during warmup, `[-16, +8]` in steady state), and clamps the updated `sz_hist[i]` to `[0, 16384]`.

### 4.3 Engine scoring and fusion

**1. Protocol risk baseline (`v4_protocol_risk_score()`, used directly by `V4_ENG_R_PLUS` and as the additive fusion base for all five ML engines `DT`, `RF`, `MLP`, `HST`, and `LODA`):**

- `proto_viol = max(z10[0], z10[1], z10[2], z10[4])`
- `shape_anom = max(z10[6], z10[7], z10[8], z10[9])`
- Component scores:
  - `s_mal = (z10[0] * 1200) / 16384`
  - `s_unvr = (z10[1] * 1100) / 16384`
  - `s_hs = (z10[2] * 1150) / 16384`
  - `s_port = (z10[4] * 1100) / 16384`
  - `s_pool_raw = z10[3] > 4096 ? ((z10[3] - 4096) * 900) / 12288 : 0`
  - **Flash-crowd separation ([RFC4732]):** If `proto_viol < 2457` (`< 15%`) and `shape_anom < 1536`, `s_pool` is capped at `200`.
- Rate-violation interaction: `inter = (((z10[5] * proto_viol) / 16384) * 900) / 16384`, and `r_score = min(1000, max(s_mal, s_unvr, s_hs, s_pool, s_port) + (inter >> 1))`.
- **Verified overload flag (`ver_overload`):** Evaluated strictly against verified-traffic pool saturation `pool_ver = v4_q_sat(r_ver, max(1, l3_rate))` (where `r_ver = v4_scale_pps(off_ver_pre, dt_ns)`) rather than `pool_tot`, using class-specific capacity thresholds:
  - `V4_VER_POOL_THR_TCP = 12288` (`3x l3_rate`) for `C_TCP` (prevents legitimate bulk TCP backups from triggering `ver_overload`).
  - `V4_VER_POOL_THR_DEFAULT = 8192` (`1x l3_rate`) for all non-TCP classes (`C_ARP`, `C_ICMP`, `C_UDP`, `C_DNS`).
  - `ver_shape_ok = (z10[8] >= 2048 || shape_anom >= 2048)` for `C_UDP`, and `z10[8] >= 2048` for all other classes.
  - `ver_overload = (pool_ver >= ver_pool_thr && ver_shape_ok)`.
- **Semantic attack gate (`allow_attack`):** `allow_attack = (proto_viol >= 2457) || (z10[3] >= 8192 && (proto_viol >= 1638 || shape_anom >= 1536)) || ver_overload`.

**2. ML readiness gate (`st->norm.ready_wins >= 3`):**

`fused` initializes to `r_score`. ML engine scoring MUST NOT run until `st->norm.ready_wins >= 3`. Once ready, all five ML engines score strictly over the 4-D shape subspace `z10[6..9]` (`Z_OPEN`, `Z_CONC`, `Z_SZ_TVD`, `Z_BURST`)—excluding `Z_RATE` so legitimate flash crowds cannot drive ML anomaly scores—and fuse additively with `r_score` via `fused = min(1000, r_score + (a_score * 45) / 100)`:

- **`V4_ENG_R_PLUS` (`0`, engine R):** `a_score = 0`, `fused = r_score`.
- **`V4_ENG_DT` (`1`):** Traverses `V4_DT_MODELS[cls]` (bounded to 6 iterations `0..V4_DT_MAX_DEPTH`, `V4_DT_MAX_DEPTH = 5`, up to 63 nodes) over `z10[6..9]`; fuses `fused = min(1000, r_score + (a_score * 45) / 100)`.
- **`V4_ENG_RF` (`2`):** Evaluates `V4_RF_TREES = 7` trees in `V4_RF_MODELS[cls][0..6]` (`V4_DT_MAX_DEPTH = 5`) over `z10[6..9]`, averages `sum / 7`, and fuses `fused = min(1000, r_score + (a_score * 45) / 100)`.
- **`V4_ENG_MLP` (`3`):** Evaluates `V4_MLP_MODELS[cls]` (`4 -> 16 ReLU -> 1`, `V4_MLP_IN = 4`) over `z10[6..9]` in Q24/Q14 fixed-point, shifts right by 14 (`v4_sar64_floor`), maps to `[0, 1000]` via `v4_sigmoid_0_1000()`, and fuses `fused = min(1000, r_score + (a_score * 45) / 100)`.
- **`V4_ENG_HST` (`4`):** Evaluates 8 fixed-depth ($k = 4$, no `sizeLimit` early-stopping so $2^k$ cancels out relative to Tan et al., 2011) Half-Space Trees (`V4_HST_DEFAULT_SPLITS[8][15]` in `.rodata`, 128/128 reachable leaves) on `z10[6..9]`. When `hst.total_ref >= 3`, computes normalized leaf-mass density `a_score = 1000 - min(1000, (mass_sum * 100000) / (8 * total_ref * 45))`, and fuses `fused = min(1000, r_score + (a_score * 45) / 100)`. Reference and current mass histograms rotate every `V4_HST_WIN_SIZE = 32` clean windows.
- **`V4_ENG_LODA` (`5`):** Evaluates 16 deterministic Q8 unit-norm 4-D projections (`V4_LODA_PROJS_CFG[16]` in `.rodata`) into 8 fixed-width bins (`V4_LODA_BINS = 8`, domain `[0, 12288]`) over `z10[6..9]`. When `loda.total_ref >= 3`, computes average Laplace-smoothed negative log-likelihood $-\frac{1}{16}\sum_{j=0}^{15} \log_2 \frac{c_{j,b} + 1}{N_{\text{ref}} + 8}$ in Q10 via `v4_log2_q10()`, relative to the exact log-domain 45% reference floor `log_45 = max(0, v4_log2_q10(45 * total_ref + 99) - 6803)` ($\log_2(0.45 N_{\text{ref}} + 1) = \log_2(45 N_{\text{ref}} + 100) - \log_2 100$, max error $\le 1.08 / 1000$ vs. float), scales `a_score` to `[0, 1000]`, and fuses `fused = min(1000, r_score + (a_score * 45) / 100)`. Histograms rotate every `V4_LODA_WIN_SIZE = 32` clean windows.

**3. Post-fusion bounds:**

- If `ver_overload && fused < 700`, `fused` is raised to `700`.
- If `!allow_attack && fused > 520`, `fused` is capped at `520` (restricting pure flash crowds to at most `M_SUSPECT`).

### 4.4 Universal controller and poison-safe gating

All six engines share the identical sequential controller inside `v4_mode_step()`:

1. **Clamped leaky Page's CUSUM (variant of Page, 1954):**
   - Unlike classic Page (1954) with hard reset on alarm, LAPIS runs a saturating leaky-CUSUM over `[0, 2000]`: on active windows (`off_pkts >= 4`), `delta = max(-130, (s32)fused - 260)` and `cusum = clamp(cusum + delta, 0, 2000)`. Bounding per-window negative decay at `-130` prevents on-off pulsing attacks from draining the accumulator in a single quiet epoch.
   - On valid idle windows (`off_pkts < 4`), `cusum` decays by `-260` (clamped at `0`).
2. **Candidate mode:**
   - `M_ATTACK` if `(fused >= 620 || cusum >= 850) && allow_attack`.
   - `M_SUSPECT` if `fused >= 360 || cusum >= 380`.
   - `M_NORMAL` otherwise.
3. **Floor-rate guard (`V4_ARP_MIN_FLOOR_PPS = 25`):**
   - For `C_ARP`, `atk_floor = max(obs->floor_pps, 25)`. If `cand == M_ATTACK && r_pps < atk_floor`, `C_ARP` unconditionally demotes `cand` to `M_SUSPECT` (preventing low-rate kernel ARP probes from triggering `M_ATTACK`).
   - For non-ARP classes, `cand == M_ATTACK` is demoted to `M_SUSPECT` when `r_pps < atk_floor && r_score < 450 && !ver_overload`.
4. **Asymmetric hysteresis:**
   - Escalation rises by at most one mode level per epoch (`M_NORMAL -> M_SUSPECT -> M_ATTACK`) and resets `calm = 0`.
   - De-escalation increments `calm` and steps down one level only after `calm >= 3` consecutive calmer windows.
5. **Universal hard capacity saturation override ([RFC4732]):**
   - Applies to all five classes unconditionally: if `obs->l3_rate > 0 && r_pps >= obs->floor_pps && z10[3] >= 13107` (exact encoded Q14 threshold `13107/16384`, corresponding to `r_unv / l3_rate >= 13107/3277 ≈ 3.999695` before PPS quantization, nominally ~`4x l3_rate`), `v4_mode_step()` forces `st->mode = M_ATTACK`, sets `st->calm = 0`, enforces `st->cusum >= 850` (anti-flapping), and sets `override_triggered = 1`.
6. **Poison-safe gated online update:**
   - `v4_online_update_post()` updates `OnlineRobustNormalizer` (and, for `HST` and `LODA`, updates `cur_mass` or `cur_hist` using the post-update normalized `z_after[6..9]`) **ONLY** when all nine predicates hold:
     ```c
     st->mode == M_NORMAL &&
     r_score < 180U &&
     fused < 180U &&
     a_score < 250U &&
     st->cusum == 0U &&
     !ver_overload &&
     st->diag.z10[3] < 4096U &&
     pool_tot < 8192U &&
     !anchor_exceeded /* raw10[5] <= anchor_mu0 + 1024 when anchor locked */
     ```
   - Requiring `z10[3] < 4096U` (`r_unv < l3_rate / 3`), `pool_tot < 8192U` (`r_pps < l3_rate`), and `!anchor_exceeded` prevents elevated unverified pressure or slow boiling-frog rate ramps from poisoning the baseline even when protocol violation scores remain low.

### 4.5 Tier 2B Micro Per-Source Detector Formulation (`include/lapis/ml/micro_detector.h`)

Tier 2B (`v5_persrc_step()` in [include/lapis/ml/micro_detector.h](../../include/lapis/ml/micro_detector.h) and `ph_micro()` in [src/bpf/ml/micro_phase.h](../../src/bpf/ml/micro_phase.h)) maintains **one global shared population model** (`v5_pop_state[0]`, 1,264 B across classes) paired with 16 B per-source state (`v5_src_state` LRU hash for CUSUM/action/hysteresis). Over 6 scale-invariant Q14 behavioral features `raw6[0..5]` (including pairwise IAT regularity $f_1$, whose exact Poisson expectation is $P(5/7 \le X/Y \le 7/5) = \frac{7}{12} - \frac{5}{12} = \frac{1}{6}$), `v5_loda_score()` projects normalized `z6[0..5]` (capped at `V5_Z_CAP = 8192`) onto 24 deterministic Q8 unit-norm signed vectors (`0/192` dead bins) into a dual-window mixture histogram (`ref_hist + base_hist`, rotated every 128 observations with 7/8 decay). Unlike standard global-mean LODA (Pevný, 2016), Tier 2B averages **per-projection rectified excess Laplace-NLL** (floor at 35% mass, no negative credit dilution) and applies a direct one-way asymmetry override floor for $z_4 \ge 6144$:

$$s_{\text{micro}}(\mathbf{z}) = \max\!\left(\frac{1}{24}\sum_{j=0}^{23} \left\lfloor\frac{1000 \cdot \max(0,\, \text{NLL}_j(\mathbf{z}) - \text{floor}_j)}{\log_2(N_j + 8) - \text{floor}_j}\right\rfloor,\; \mathbf{1}_{z_4 \ge 6144}\,\min\!\Big(800,\, 480 + \Big\lfloor\frac{320(z_4 - 6144)}{2048}\Big\rfloor\Big)\right)$$

### 4.6 Known fixed-point and model-boundary invariants

The following properties are intentional design boundaries verified by regression tests in [ml/pipelines/test_ml_invariants.py](../../ml/pipelines/test_ml_invariants.py):

- **Macro boiling-frog gate vs. permanent benign size migration (`S04`):** Because `v4_online_update_post()` requires `mode == M_NORMAL`, `cusum == 0`, and `a_score < 250` with asymmetric step clamping `[-16, +8]` per accepted window, an abrupt permanent benign packet-size migration can hold `HST` or `LODA` in `SUSPECT` (and freeze learning) until an operator explicitly triggers `rebaseline_seq` reset. This gate is intentionally preserved to prevent slow-poisoning attacks.
- **Micro moving anchor slew and rejection freeze (`S05`):** After locking at `V5_WARMUP_MIN = 128` accepted observations, `v5_norm_update()` nudges `anchor_mu` by at most `±16` every `64` accepted observations (`|mu - anchor_mu| <= 2048`, `mad <= min(6144, 2 * anchor_mad)`). Rejected observations produce zero anchor movement; displacement from the original locked anchor is bounded by `min(16384, 16 * k, 2048 + 16 * floor(k / 64))` over `k` accepted post-lock observations.
- **Micro branchless histogram decay (`S10`):** On each 128-observation rotation, `v5_loda_update()` blends `base_hist` via `(7 * b + c + 4 * I(c > 0)) >> 3`. This avoids division/remainder state in BPF and has per-bin fixed points in `[max(0, c - 3), c + 4]` (so per-projection mass can vary slightly, e.g., `128 -> 129`, bounded by `b <= 132` and `total <= 1184`). Scoring recomputes the exact per-projection denominator (`total_ref + sum(base_hist[j])`).
- **Micro reciprocal time-binning and 12-bit sub-window saturation (`S14`):** Both macro and micro dataplane observers compute sub-window bin `min(15, (delta_ns * recip_sub) >> 32)` where `recip_sub = (16 << 32) / window_ns` (`68` at `1 s`). In micro observation (`src/bpf/ml/observe.h`), per-bin counts fit in 12 bits (`<= 4095`); overflows above `4095` increment `sub_max_pkts` across the window, so multiple bins exceeding `4095` packets in one second overestimate the single-bin peak (e.g., two `5000`-packet bins produce `4095 + 905 + 905 = 5905`).
- **Q14 saturated-sum overflow fallback (`S15`):** When `a + b` overflows `uint64`, `v4_q_sat()` halves operands `(a >> 1) / ((a >> 1) + (b >> 1) + ((a & 1) & (b & 1)))`. Host C and Python agree bit-for-bit; relative to unbounded rational `floor(16384 * a / (a + b))`, the fallback differs by at most `±1` Q14 unit.
- **Readiness saturation and counter-width domain (`S16`):** Both C (`include/lapis/ml/macro_detector.h`) and Python (`ml/pipelines/macro/verify_parity.py`) saturate `ready_wins` at `UINT32_MAX` (`0xFFFFFFFF`). Per-bin size (`szh[8]`) and sub-window (`sub_unv[16]`) counters are `__u32` (sufficient for `> 4 × 10^9` packets per window, far above the `10 Mpps` design domain), while aggregate `off_pkts` is `__u64`.

## 5. BPF memory layout and verifier compliance

To stay well below the Linux eBPF 512 B per-frame stack limit, all Tier 2A persistent state and scratch buffers live in BPF maps, and every major stage is compiled as a `__noinline` global or static subprogram (`V4_GLOBAL_FN` / `V4_FN`) with `#pragma clang loop unroll(disable)` (`V4_NO_UNROLL`).

### 5.1 Core C structures

All struct sizes in [include/lapis/ml/macro_detector.h](../../include/lapis/ml/macro_detector.h) are enforced at compile time via `_Static_assert`:

```c
#define V4_HST_TREES     8U
#define V4_HST_DEPTH     4U
#define V4_HST_NODES     15U
#define V4_HST_LEAVES    16U
#define V4_HST_WIN_SIZE  32U
#define V4_LODA_PROJS    16U
#define V4_LODA_BINS     8U
#define V4_LODA_WIN_SIZE 32U

struct v4_norm_state {
    __u32 ready_wins;
    __s32 mu[5];         /* rate_log, open, conc, (unused=0), burst */
    __u32 mad[5];
    __u16 sz_hist[8];
    __u8  initialized;
    __u8  pad[3];
};                       /* 64 B */

struct v4_hst_split {
    __u8  dim;           /* 0..3 -> Z_OPEN, Z_CONC, Z_SZ_TVD, Z_BURST */
    __u8  pad;
    __u16 thr;           /* Q14 threshold (stored in .rodata V4_HST_DEFAULT_SPLITS) */
};                       /* 4 B */

struct v4_hst_state {
    __u16 ref_mass[V4_HST_TREES][V4_HST_LEAVES]; /* 256 B */
    __u16 cur_mass[V4_HST_TREES][V4_HST_LEAVES]; /* 256 B */
    __u16 seen_cur;
    __u16 total_ref;
};                       /* 516 B */

struct v4_loda_state {
    __u16 ref_hist[V4_LODA_PROJS][V4_LODA_BINS]; /* 256 B */
    __u16 cur_hist[V4_LODA_PROJS][V4_LODA_BINS]; /* 256 B */
    __u16 seen_cur;
    __u16 total_ref;
};                       /* 516 B */

struct v4_cls_state {
    struct v4_norm_state norm;                   /* 64 B */
    union {
        struct v4_hst_state  hst;                /* 516 B */
        struct v4_loda_state loda;               /* 516 B */
    };
    __u32 cusum;                                 /* 0..2000 */
    __u8  mode;                                  /* M_NORMAL=0, M_SUSPECT=1, M_ATTACK=2 */
    __u8  calm;                                  /* 0..3 */
    __u8  shadow_mode;
    __u8  abstained;
    __u32 eval_count;
    struct v4_step_diag diag;                    /* 120 B */
};                       /* 712 B (8-byte aligned) */
```

Moving `V4_HST_DEFAULT_SPLITS` (480 B) into `.rodata` and overlaying `v4_hst_state` (516 B) with `v4_loda_state` (516 B) keeps each `v4_cls_state` entry at **712 B**.

### 5.2 BPF map inventory and read-only tables

| Map name | Map type | Key | Value struct (verified size) | Max entries | Footprint |
| :--- | :--- | :--- | :--- | ---: | :--- |
| `v5_macro_state` | `BPF_MAP_TYPE_ARRAY` | `__u32` (`eng * C_N + cls`) | `struct v4_cls_state` (712 B) | `30` (`6 * 5`) | 21,360 B (~20.9 KiB) |
| `v5_obs_bank` | `BPF_MAP_TYPE_PERCPU_ARRAY` | `__u32` (`bank * C_N + cls`) | `struct v4_obs_counts` (168 B) | `10` (`2 * 5`) | 1,680 B per CPU |
| `v5_ss_bank` | `BPF_MAP_TYPE_PERCPU_ARRAY` | `__u32` (`bank * C_N + cls`) | `struct v4_ss_bank` (1,040 B) | `10` (`2 * 5`) | 10,400 B per CPU |
| `v5_rev_bank` | `BPF_MAP_TYPE_PERCPU_ARRAY` | `__u32` (`bank`) | `struct v4_rev_counts` (32 B) | `2` | 64 B per CPU |
| `v5_loss` | `BPF_MAP_TYPE_ARRAY` | `__u32` (`0`) | `__u64` (8 B) | `1` | 8 B |
| `v5_scratch` | `BPF_MAP_TYPE_ARRAY` | `__u32` (`0`) | `struct v4_scratch_buf` (8,544 B) | `1` | 8,544 B |

Static read-only model parameters reside in `.rodata`: `V4_HST_DEFAULT_SPLITS[8][15]` (480 B), `V4_LOG2_Q15_TAB[257]` (514 B), `V4_SIGMOID_TAB[65]` (130 B), `V4_LODA_PROJS_CFG[16]` (256 B), `V4_DT_MODELS[5]`, `V4_RF_MODELS[5][7]`, and `V4_MLP_MODELS[5]`. All supervised model weights in [src/models/macro_models.h](../../src/models/macro_models.h) match [src/models/macro_models.json](../../src/models/macro_models.json) with bundle payload hash `LAPIS_MACRO_MODELS_SHA256 = "096f545248cfd2644fa30a19fa5b87b63c07974507a9298cf6a2b6868b7d9b15"` (computed by `bundle_hash()` in [ml/pipelines/macro/train_supervised.py](../../ml/pipelines/macro/train_supervised.py) over the canonical JSON payload prior to inserting `"sha256"`; the raw on-disk `sha256sum src/models/macro_models.json` is `315b6d20afa6f130f21173b8f828475d4433fbce744ea93611317f2b1456a98e`). Supervised weights are trained strictly on `train` (`seed_base=1001`) and `calibration` (`seed_base=2002`) with zero access to holdout, stress audit, or real testbed PCAPs.

## 6. Empirical verification summary

Full empirical tables and confidence intervals from the archived v1/v4 campaign are preserved in [benchmark_6engines.md](../../paper/reports/benchmark_6engines.md) and [external_benchmark_10m.md](../../paper/reports/external_benchmark_10m.md).

### 6.1 Parity and multi-scale holdout results

The recorded parity report in [ml/results/macro_parity_report.json](../../ml/results/macro_parity_report.json) verifies **384,222** Track A steps (`372` edge + `4,500` stress + `8,310` PCAP + `371,040` holdout) with **0** Python-vs-host-C mismatches and **0** kernel `BPF_PROG_TEST_RUN` (`t_v4_step`) mismatches. Mean in-kernel BPF execution latency across all six engines is **803 ns/step** (`r-plus`: `606 ns`, `dt`: `618 ns`, `rf`: `722 ns`, `mlp`: `849 ns`, `hst`: `863 ns`, `loda`: `1,160 ns`).

Holdout metrics below reflect `ben_w = 20,860` benign windows and `atk_w = 10,980` attack windows per engine as tallied by `verify_parity.py`:

| Engine | JSON / CLI token | Benign FP (`n=20,860`) | Raw holdout FPR | Flash crowd FPR | Attack TP (`n=10,980`) | Holdout recall | `low_and_slow` recall | `subtle_10g` recall |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Engine R | `"LAPIS-R+"` (`r-plus`) | `1,030` | `4.938%` | `0.095%` | `9,331` | `84.98%` | `68.25%` | `86.78%` |
| `v4-DT` | `dt` | `975` | `4.674%` | `0.000%` | `9,960` | `90.71%` | `91.55%` | `86.78%` |
| `v4-RF` | `rf` | `1,045` | `5.010%` | `0.000%` | `10,045` | `91.48%` | `91.55%` | `88.44%` |
| `v4-MLP` | `mlp` | `1,040` | `4.986%` | `0.000%` | `10,036` | `91.40%` | `91.55%` | `88.00%` |
| `v4A-HST` | `hst` | `1,050` | `5.034%` | `0.095%` | `9,808` | `89.33%` | `82.90%` | `88.33%` |
| `v4A-LODA` | `loda` | `1,064` | `5.101%` | `0.333%` | `10,024` | `91.29%` | `89.72%` | `91.33%` |

*(Methodology note: `verify_parity.py` tallies raw `mode == M_ATTACK` across all `20,860` benign-labeled windows without filtering the `1,260` `pulsing_rt3` OFF-pulse `is_hysteresis_holdoff` windows generated by [ml/pipelines/macro/workload_corpus.py](../../ml/pipelines/macro/workload_corpus.py), where intentional 3-epoch de-escalation hysteresis keeps `M_ATTACK` active across short attacker off-pulses.)*

### 6.2 Live testbed results and operational trade-offs

In the archived live 3-VM RFC 9411 evaluation (`60 s` warmup, `300 s` sustain, `60 s` recovery, `repeats = 3`, `--pps 500 --peak-pps 1500 --l3-rate 1000`, `108/108` valid paired-shadow rows and `108/108` valid active-enforcement rows summarized in [benchmark_6engines.md](../../paper/reports/benchmark_6engines.md)):

- All six engines achieved `0.00%` maximum per-class `ATTACK` FPR across `flash_crowd`, `legitimate_diurnal_drift`, and `legitimate_cron_size_shift` with zero `rx_gap`, `softnet_drop`, `xdp_aborted`, or `v5_loss`.
- `hst` detected `verified_udp_slow_ramp` `13 s` earlier (`first_suspect_s = 81.7 s` vs. `94.7 s` for engine R), while exhibiting a documented `SUSPECT`-only trade-off (`0.00%` `ATTACK`, `99.33%` `SUSPECT`) during abrupt permanent packet-size regime shifts (`legitimate_cron_size_shift`) until an operator bumps `rebaseline_seq`.
- Engine R (`--macro-engine rule` / `--macro-engine r-plus`) remains the RECOMMENDED active production default because it avoids `SUSPECT`-lock on abrupt benign packet-size migrations while retaining full protocol-invariant and capacity-saturation protection. `hst` and `loda` remain opt-in engines.

## 7. Verification plan and promotion gates

### 7.1 Parity and verifier checks

Before promoting any modification to [include/lapis/ml/macro_detector.h](../../include/lapis/ml/macro_detector.h), [src/bpf/ml/observe.h](../../src/bpf/ml/observe.h), or [src/bpf/ml/macro_phase.h](../../src/bpf/ml/macro_phase.h), you MUST verify:

1. **Bit-exact parity:** Run [verify_parity.py](../../ml/pipelines/macro/verify_parity.py) (with `--allow-no-pcap` in clean checkouts without local PCAP fixtures) to confirm `0` mismatches between the Python reference, host C build, and `BPF_PROG_TEST_RUN` (`t_v4_step`) across edge cases, holdout, stress audit, and real PCAPs.
2. **Verifier and stack compliance:** Compile both production and test eBPF objects with `clang` and confirm the Linux kernel verifier accepts all programs with zero floating-point instructions and per-subprogram stack frames under 512 B.

### 7.2 Promotion criteria

See the [testing architecture](testing_architecture.md) for the live benchmark methodology and [the Layer 1 evaluator](../../ml/pipelines/macro/eval_layer1.py) for offline macro ML evaluation. For promotion, run the live warmup, sustain, and recovery phases across at least three repeats and all five protocol classes. To promote an opt-in macro ML engine (`hst` or `loda`) to default active enforcement over engine R (`r-plus`), a campaign MUST pass all five criteria:

1. **Zero invalid runs:** Every scheduled run across all regimes and repeats MUST report `valid == true` (zero dataplane `rx_gap`, `softnet_drop`, `xdp_aborted`, or `v5_loss`, and generator pacing within tolerance).
2. **Benign `ATTACK` FPR gate (`<= 0.1%`):** The maximum `ATTACK` false positive rate across all benign strata, all five protocol classes (`0..4`), and all repeats MUST NOT exceed `0.1%`. This covers warmup, sustain, and recovery for benign regimes, plus warmup (all classes), sustain (non-target classes), and post-cooldown recovery for attack regimes.
3. **Zero benign service-success-rate (SR) regression and latency SLO parity:** Across every `(regime, repeat)` pair against engine R, the candidate engine MUST have zero `min_sr_pct` regression (`candidate_sr >= r_plus_sr`) and MUST stay within the p95 and p99 latency bounds:
   - `max_p95_ms <= max(r_plus_p95 * 1.25 + 1.0, r_plus_p95 + 2.0)`
   - `max_p99_ms <= max(r_plus_p99 * 1.25 + 2.0, r_plus_p99 + 5.0)`
4. **Ramp no-regression and strict aggregate advantage:** Across both ramp regimes (`low_and_slow_ramp` and `verified_udp_slow_ramp`), the candidate engine MUST have zero per-repeat regressions on `ge_suspect_recall_pct`, `attack_recall_pct`, or `first_suspect_s` compared to engine R, and MUST demonstrate a strict aggregate advantage (earlier mean `first_suspect_s` or higher mean `ge_suspect_recall_pct`) on at least one ramp regime.
5. **Explicit benign size-shift audit:** On `legitimate_cron_size_shift`, `sustain_attack_pct` MUST be `0.0%`, and any elevated `sustain_suspect_pct` trade-off MUST be explicitly audited and documented alongside benign p95/p99 latencies.

## Normative references

- **[RFC2119]** Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, March 1997.
- **[RFC8174]** Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174, May 2017.

## Informative references

- **[RFC792]** Postel, J., "Internet Control Message Protocol", STD 5, RFC 792, September 1981.
- **[RFC826]** Plummer, D., "An Ethernet Address Resolution Protocol", STD 37, RFC 826, November 1982.
- **[RFC4732]** Handley, M., Ed., Rescorla, E., Ed., and IAB, "Internet Denial-of-Service Considerations", RFC 4732, December 2006.
- **[RFC4787]** Audet, F., Ed., and C. Jennings, "Network Address Translation (NAT) Behavioral Requirements for Unicast UDP", BCP 127, RFC 4787, January 2007.
- **[RFC5227]** Cheshire, S., "IPv4 Address Conflict Detection", RFC 5227, July 2008.
- **[RFC5452]** Hubert, A., and R. van Mook, "Measures for Making DNS More Resilient against Forged Answers", RFC 5452, January 2009.
- **[RFC9293]** Eddy, W., Ed., "Transmission Control Protocol (TCP)", STD 7, RFC 9293, August 2022.
- **[RFC9411]** Hamilton, B., Banks, S., and C. Newman, "Benchmarking Methodology for Network Security Device Performance", RFC 9411, August 2023.
- **Metwally, Agrawal, and El Abbadi (2005):** A. Metwally, D. Agrawal, and A. El Abbadi, "Efficient Computation of Frequent and Top-k Elements in Data Streams", *ICDT*, 2005.
- **Flajolet et al. (2007):** P. Flajolet, É. Fusy, O. Gandouet, and F. Meunier, "HyperLogLog: The analysis of a near-optimal cardinality estimation algorithm", *AofA*, 2007.
- **Heule, Nunkesser, and Hall (2013):** S. Heule, M. Nunkesser, and A. Hall, "HyperLogLog in Practice: Algorithmic Engineering of a State of the Art Cardinality Estimation Algorithm", *EDBT*, 2013.
- **Page (1954):** E. S. Page, "Continuous Inspection Schemes", *Biometrika*, vol. 41, no. 1/2, pp. 100–115, 1954.
- **Lakhina, Crovella, and Diot (2004):** A. Lakhina, M. Crovella, and C. Diot, "Diagnosing Network-Wide Traffic Anomalies", *ACM SIGCOMM*, 2004.
- **Sommer and Paxson (2010):** R. Sommer and V. Paxson, "Outside the Closed World: On Using Machine Learning for Network Intrusion Detection", *IEEE Symposium on Security and Privacy*, 2010.
- **Tan, Ting, and Liu (2011):** S. C. Tan, K. M. Ting, and T. F. Liu, "Fast Anomaly Detection for Streaming Data", *IJCAI*, 2011.
- **Pevný (2016):** T. Pevný, "Loda: Lightweight on-line detector of anomalies", *Machine Learning*, vol. 102, pp. 275–304, 2016.
- **Høiland-Jørgensen et al. (2018):** T. Høiland-Jørgensen et al., "The eXpress Data Path: Fast Programmable Packet Processing in the Operating System Kernel", *ACM CoNEXT*, 2018.
- **Arp et al. (2022):** D. Arp et al., "Dos and Don'ts of Machine Learning in Computer Security", *USENIX Security*, 2022.

# LAPIS Macro external benchmark: 10-minute randomized multi-vector evaluation (3× repeats, RFC 9411)

> **Archival provenance:** This document is an archived LAPIS v4 empirical report preserved with verbatim numeric results from the 10-minute external benchmark campaign. In LAPIS 0.x, the production `--macro-engine` CLI in `src/daemon/main.c` advertises only engine R (`rule`/`r-plus`), `hst`, and `loda`; the supervised reference engines (`dt`, `rf`, `mlp`) require the explicit benchmark opt-in flag `--allow-supervised-engines`.

**Status:** Complete and verified (**39/39 valid runs**, `0` invalid, `0` `softnet_drop`, `rx_gap` `-0.203%` to `+0.292%`, paired seeds `5001–5003`)
**Raw artifacts:** `experiments/results/macro_eval/multi_attack_10m_v4/` (`experiments/results/macro_eval/multi_attack_10m_v4/multi5_summary.json`, `experiments/results/macro_eval/multi_attack_10m_v4/audit_agg_full.json`)
**Kernel contract:** Intact ([LAPIS core ABI header](../../include/lapis/types.h); all 6 macro engines evaluated via `--macro-engine <ENG>`).

## 1. Methodology and RFC 9411 compliance

- **Isolated 3-VM topology:** Node 1 (`experiments/testbed/node1/multi_attack_gen.py` plus 7-protocol benign generator `node1_gen.py` from `192.168.10.100..107`) → Node 2 DUT (`ens18` ingress, `ens20` egress, with `grafana-server` and `prometheus` stopped during the benchmark) → Node 3 (`node3_service.py` on `192.168.20.3` ports `53, 8080, 8443, 9000–9002`).
- **Matched offered load:** `--seconds 600 --pps 50000 --repeats 3 --seed-base 5001 --morph-min-s 5 --morph-max-s 10 --ip-rot-min-s 0.3 --ip-rot-max-s 1.8` (5 simultaneous vectors: ARP, ICMP, TCP, UDP, and direct DNS amplification with `sport=53, QR=1` from `198.18.0.{2,6,10,14}`).
- **13 compared engines:**
  - *Unprotected baseline:* `none`
  - *LAPIS Macro (6 in-kernel eBPF/XDP engines):* `rule` *(raw run ID: `lapis-r-plus`)*, `dt` *(`lapis-v4-dt`)*, `rf` *(`lapis-v4-rf`)*, `mlp` *(`lapis-v4-mlp`)*, `hst` *(`lapis-v4a-hst`)*, `loda` *(`lapis-v4a-loda`)*
  - *External competitors (6 engines):* `nftables` (forward hook), `suricata` (NFQ inline), `snort3` (NFQ inline), `xdp-filter` (native XDP, oracle static IP denylist `192.168.10.{10..59,120..254}` plus TCP `9010..9023`), `ebpf-firewall` (native XDP), `xdpfw` (native XDP).
- **Competitor configuration parity:** Per-source rate-limit thresholds align across `nftables`, `suricata`, `snort3`, `ebpf-firewall`, and `xdpfw` (`SYN 50/s`, `UDP 100/s`, `DNS 40/s`, `ICMP 20/s`).
- **Statistics:** All metrics aggregate across `n = 3` independent repeats (paired seeds `5001, 5002, 5003`) as **mean ± 95% CI** ($t_{0.975,2} = 4.3027$).

## 2. Primary results across 13 engines (3× repeats × 600s at 50 kpps)

| Engine | Raw TX PPS (Mean ± 95% CI) | N2 RX PPS (Mean ± 95% CI) | N2 Fwd PPS (Mean ± 95% CI) | Attack Red.% (Mean ± 95% CI) | N2 CPU% (Mean ± 95% CI) | N2 SoftIRQ% | N2 RAM% | N3 CPU% | Benign Min SR% (Mean ± 95% CI) | Max P95 ms | Max P99 ms |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `none` | `47570.9±139.4` | `47431.5±183.5` | `35953.6±453.0` | `24.20±1.15` | `36.10±2.56` | `9.88%` | `31.57%` | `43.57%` | `99.60±0.66` | `918.9` | `1058.7` |
| **`rule` (Rule-Based)** | `47709.7±155.4` | `47713.7±179.7` | **`519.4±100.1`** | **`98.91±0.22`** | `7.25±6.29` | `1.20%` | `34.62%` | `5.93%` | `36.97±36.12`* | `716.8` | `1173.5` |
| **`dt`** | `47712.1±142.8` | `47717.8±168.3` | **`417.2±111.9`** | **`99.13±0.23`** | `7.05±6.36` | `1.13%` | `34.93%` | **`5.46%`** | `57.83±26.54`* | `720.9` | `1049.1` |
| **`rf`** | `47749.0±172.4` | `47754.4±191.4` | **`471.1±168.0`** | **`99.01±0.36`** | `6.58±5.89` | `1.08%` | `34.79%` | `5.69%` | `43.73±41.89`* | `723.6` | `1593.8` |
| **`mlp`** | `47751.7±184.1` | `47757.4±210.1` | **`470.7±87.0`** | **`99.01±0.18`** | `5.78±6.37` | `1.00%` | `34.67%` | `5.54%` | `41.83±20.33`* | `723.3` | `1175.2` |
| **`hst`** | `47728.7±134.4` | `47737.1±155.1` | **`459.4±90.9`** | **`99.04±0.19`** | **`5.70±6.75`** | **`1.00%`** | `34.50%` | `5.55%` | `42.40±27.81`* | **`714.2`** | `953.8` |
| **`loda`** | `47708.6±245.3` | `47710.5±271.4` | **`466.3±131.3`** | **`99.02±0.29`** | `7.26±6.79` | `1.18%` | `37.03%` | `5.65%` | `49.43±20.49`* | `722.0` | `1170.8` |
| `nftables` | `47596.9±98.3` | `47513.9±121.3` | `14443.0±676.7` | `69.60±1.50` | `26.02±1.56` | `6.20%` | `31.86%` | `31.54%` | `99.80±0.25` | `835.0` | `953.5` |
| `suricata` | `47697.9±257.4` | `47666.1±279.1` | `14790.1±900.0` | `68.97±2.04` | `77.93±1.14` | `22.74%` | `32.12%` | `31.48%` | `98.63±1.41` | `1262.5` | `1617.0` |
| `snort3` | `48424.3±169.7` | `48253.0±189.8` | `25377.9±1340.9` | `47.40±2.73` | `94.41±0.53` | `30.29%` | `43.10%` | `47.98%` | `99.63±0.76` | `2386.3` | `2673.3` |
| `xdp-filter` | `47721.0±166.8` | `47730.4±184.0` | `9028.8±893.7` | `81.08±1.89` | **`4.30±0.84`** | **`0.79%`** | `29.15%` | `7.69%` | `100.00±0.00` | `718.0` | **`750.7`** |
| `ebpf-firewall` | `47738.8±222.8` | `47748.5±236.2` | `1018.9±78.4` | `97.87±0.16` | `5.29±0.22` | `0.83%` | `31.97%` | `5.56%` | `89.57±2.55` | `2051.5` | `2085.1` |
| `xdpfw` | `47691.0±95.0` | `47695.6±116.3` | `1480.6±170.6` | `96.90±0.37` | `6.19±0.37` | `0.98%` | `31.05%` | `7.02%` | `100.00±0.00` | `717.7` | `757.2` |

*\*See Section 3 for the shared-`/24` L2 prefix throttling analysis on stateless protocols (ICMP, UDP, and DNS).*

## 3. Per-protocol benign SR% and Node 3 health breakdown

| Engine | ARP% | HTTP% | HTTPS% | SSH% | DNS% | UDP% | ICMP% | N3 `SyncookiesSent` (`r1, r2, r3`) | N3 `ListenDrops` (`r1, r2, r3`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | :---: |
| `none` | `99.77` | `100.00` | `100.00` | `100.00` | `99.87` | `99.83` | `99.83` | `780, 3077, 1822` | `4, 3, 0` |
| `rule` | `100.00` | `99.70` | `98.43` | `86.43` | `63.37` | `62.73` | `36.97` | **`0, 0, 0`** | `3, 15, 17` |
| `dt` | `100.00` | `99.80` | `98.43` | `86.43` | `73.80` | `72.63` | `57.83` | **`0, 0, 0`** | `3, 0, 3` |
| `rf` | `100.00` | `99.63` | `98.67` | `84.43` | `70.27` | `69.80` | `43.73` | **`0, 0, 0`** | `2, 5, 3` |
| `mlp` | `100.00` | `99.70` | `98.37` | `82.43` | `70.40` | `68.97` | `41.83` | **`0, 0, 0`** | `6, 4, 1` |
| `hst` | `100.00` | `99.60` | `98.90` | `85.80` | `72.07` | `70.50` | `42.40` | **`0, 0, 0`** | `2, 7, 3` |
| `loda` | `100.00` | `99.63` | `98.77` | `84.23` | `70.77` | `68.97` | `49.43` | **`0, 0, 0`** | `2, 6, 0` |
| `nftables` | `100.00` | `100.00` | `100.00` | `100.00` | `99.93` | `99.97` | `99.83` | `323, 1827, 1935` | `1, 2, 0` |
| `suricata` | `99.90` | `99.33` | `99.17` | `99.10` | `99.97` | `99.97` | `99.87` | `365, 2430, 1460` | `2, 9, 0` |
| `snort3` | `99.67` | `100.00` | `100.00` | `99.77` | `99.87` | `99.87` | `99.93` | `417, 2392, 1343` | `5, 12, 3` |
| `xdp-filter` | `100.00` | `100.00` | `100.00` | `100.00` | `100.00` | `100.00` | `100.00` | `0, 0, 0` | `23, 21, 19` |
| `ebpf-firewall` | `100.00` | `96.20` | `96.23` | `89.57` | `100.00` | `100.00` | `100.00` | `0, 0, 0` | `0, 0, 0` |
| `xdpfw` | `100.00` | `100.00` | `100.00` | `100.00` | `100.00` | `100.00` | `100.00` | `0, 0, 0` | `0, 0, 0` |

## 4. Independent forensic audit and transparent analysis

1. **Environment and RFC 9411 validity (PASS):**
   - **39/39 valid runs** (`0` invalid, `0` `softnet_drop`, and all 18 LAPIS runs detect `2/2/2/2/2` across all 5 traffic classes).
   - **Offered-load parity:** `raw_tx_pps` stays within the narrow band of `47.57k–48.42k pps`, with `rx_gap` from `-0.203%` to `+0.292%` across all 39 runs.
2. **Measured LAPIS advantages:**
   - **Top attack reduction (`98.91%–99.13%`, `417–519 pps` forwarded):** Outperforms every competitor — **2× tighter** than `ebpf-firewall` (`1,019 pps`), **3× tighter** than `xdpfw` (`1,481 pps`), **~20× tighter** than `xdp-filter` (`9,029 pps`, which fails to block DNS responses from `198.18.0.x` and ARP), **~30× tighter** than `nftables` and `suricata`, and **~55× tighter** than `snort3` (`25,378 pps`).
   - **CPU and latency efficiency:** `hst` (`5.70%` CPU, `1.00%` SoftIRQ, `714.2 ms` Max P95) consumes **4.5× less CPU** than `nftables`, **13.6× less** than `suricata` (`77.93%`), and **16.5× less** than `snort3` (`94.41%`, saturated), while keeping Node 3 at **`5.46%–5.93%` CPU** with **`0` SYN cookies**.
3. **Documented limitation (shared-`/24` prefix budget trade-off):**
   - `multi_attack_gen.py` places all 185 attacker IPs inside **`192.168.10.0/24`** — the exact same `/24` subnet as the 8 benign clients (`192.168.10.100..107`).
   - Because the L2 `/24` prefix budget tightens 8× during `M_ATTACK` to contain distributed spoofed botnets, unverified stateless benign traffic from that shared `/24` incurs collateral throttling (`ICMP 37–58%`, `UDP 63–73%`, `DNS 63–74%`), while stateful or verified protocols remain high (`ARP 100.0%`, `HTTP 99.6–99.8%`, `HTTPS 98.4–98.9%`).
   - Conversely, per-`/32` limiters (`nftables`, `suricata`, `snort3`, `xdpfw`) and the oracle static IP denylist (`xdp-filter`) preserve `98.6–100%` SR on the shared `/24`, at the cost of **3×–55× higher** attack leakage to Node 3.

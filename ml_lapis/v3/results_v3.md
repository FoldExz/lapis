# LAPIS-ML v3 Stage 1 Offline Validation Report

Runtime: `45.09s`

## 1. Locked Holdout Benchmark (`500 pps` .. `10,000,000 pps`)

| Engine | Ben W | Ben ATK FP (FPR%) | Wilson 95% UCB | Ben EP FP | Atk Rec ATK% | Atk Rec >=SUS% | Ep Rec ATK% | Mean TTM (w) | Flaps/Ep |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| LAPIS-R | 19600 | 7841 (40.0051%) | 40.6929% | 394/980 | 69.17% | 100.00% | 70.59% | 0.24 | 0.04 |
| Plain-DT | 19600 | 0 (0.0000%) | 0.0196% | 0/980 | 95.46% | 99.80% | 99.51% | 0.489 | 0.43 |
| Plain-RF | 19600 | 0 (0.0000%) | 0.0196% | 0/980 | 95.46% | 99.80% | 99.51% | 0.489 | 0.43 |
| Plain-MLP | 19600 | 0 (0.0000%) | 0.0196% | 0/980 | 76.63% | 83.44% | 82.55% | 0.861 | 0.28 |
| Mono-GBDT | 19600 | 0 (0.0000%) | 0.0196% | 0/980 | 95.34% | 99.80% | 99.51% | 0.502 | 0.43 |
| Monotone-MLP | 19600 | 0 (0.0000%) | 0.0196% | 0/980 | 95.20% | 99.76% | 99.22% | 0.486 | 0.43 |
| Quantized-GA2M | 19600 | 0 (0.0000%) | 0.0196% | 0/980 | 88.57% | 91.99% | 92.84% | 0.552 | 0.36 |

## 2. Attack Breakdown on Holdout (`LAPIS-R` vs `Plain-{DT,RF,MLP}` vs `Mono-GBDT` / `Monotone-MLP` / `GA2M`)

| Attack Type | LAPIS-R | Plain-DT | Plain-RF | Plain-MLP | Mono-GBDT | Monotone-MLP | Quantized-GA2M |
|---|---:|---:|---:|---:|---:|---:|---:|
| arp_spoof_and_flood | 100.0% | 99.4% | 99.4% | 99.4% | 99.4% | 99.4% | 99.4% |
| dns_unmatched_amp | 97.6% | 99.4% | 99.4% | 99.3% | 99.4% | 99.4% | 97.0% |
| icmp_echo_and_err_flood | 100.0% | 99.4% | 99.4% | 93.3% | 99.4% | 99.4% | 93.3% |
| low_and_slow_ramp | 44.7% | 91.8% | 91.8% | 47.4% | 91.3% | 91.8% | 61.9% |
| multi_dport_rt1 *(UNSEEN)* | 53.8% | 98.1% | 98.1% | 95.6% | 98.2% | 98.1% | 98.1% |
| multi_vector_simultaneous | 95.2% | 98.9% | 98.9% | 91.7% | 98.9% | 98.9% | 95.4% |
| pulsing_rt3 *(UNSEEN)* | 72.9% | 96.4% | 96.4% | 95.9% | 96.3% | 96.5% | 95.9% |
| subtle_multi_feat_10g *(UNSEEN)* | 0.0% | 91.1% | 91.1% | 45.1% | 91.1% | 87.2% | 90.1% |
| tcp_ack_rst_fin_flood | 80.4% | 99.3% | 99.3% | 99.3% | 99.3% | 99.3% | 99.3% |
| tcp_syn_flood | 85.3% | 99.1% | 99.1% | 99.1% | 99.1% | 99.1% | 99.1% |
| udp_amp_reflection | 100.0% | 99.3% | 99.3% | 94.3% | 99.3% | 99.3% | 99.3% |
| verified_echo_flood | 100.0% | 82.9% | 82.9% | 0.0% | 82.9% | 82.9% | 82.9% |

## 3. Benign Stratum FPR Breakdown on Holdout

| Benign Workload | N Win | LAPIS-R | Plain-DT | Plain-RF | Plain-MLP | Mono-GBDT | Monotone-MLP | Quantized-GA2M |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| cgnat_shared_nat | 2800 | 40.179% | 0.000% | 0.000% | 0.000% | 0.000% | 0.000% | 0.000% |
| dns_resolver_busy | 1400 | 0.000% | 0.000% | 0.000% | 0.000% | 0.000% | 0.000% | 0.000% |
| flash_crowd | 4200 | 33.333% | 0.000% | 0.000% | 0.000% | 0.000% | 0.000% | 0.000% |
| quic_http3_busy | 1400 | 80.571% | 0.000% | 0.000% | 0.000% | 0.000% | 0.000% | 0.000% |
| state_churn_and_failover | 7000 | 59.829% | 0.000% | 0.000% | 0.000% | 0.000% | 0.000% | 0.000% |
| tcp_bulk_10g | 1400 | 0.000% | 0.000% | 0.000% | 0.000% | 0.000% | 0.000% | 0.000% |
| tcp_short_api_cps | 1400 | 0.000% | 0.000% | 0.000% | 0.000% | 0.000% | 0.000% | 0.000% |

## 4. Properties and Python/Host C Parity

- **Python/host C parity (`_v3_ref.so`):** `0/1868` mismatches, ES mismatches: `0`
- **Metamorphic Scale Invariance (`1x..10,000x` up to 10M pps):** max feature diff `0` Q14, max margin diff `0` Q10
- **Pre-Action Drop Invariance:** max diff `0` Q14
- **Boiling-Frog (`+1.5%/s` slow SYN ramp):** detected after `1` windows; V3 baseline drift ratio `1.0x` vs legacy symmetric EWMA `base_pps=51001`
- **Cold-Start Active Flood:** `12/12` windows in `M_ATTACK`
- **RT-6 Heavy-Hitter under 25k-IP Spray:** Elastic Sketch est `80/80` (top1 `80`) vs naive Space-Saving `0/80`

### Adversarial Monotone Escalation Test (Adding extra burst/port/size/spray anomaly to detected attacks)

| Model | Tested | Score Dropped (%) | Evaded `tau_atk` (%) |
|---|---:|---:|---:|
| Plain-DT | 2820 | 0 (0.0%) | 0 (0.0%) |
| Plain-RF | 2820 | 167 (5.92%) | 0 (0.0%) |
| Plain-MLP | 1518 | 1377 (90.71%) | 133 (8.76%) |
| Mono-GBDT | 2742 | 0 (0.0%) | 0 (0.0%) |
| Monotone-MLP | 2821 | 0 (0.0%) | 0 (0.0%) |
| Quantized-GA2M | 2256 | 0 (0.0%) | 0 (0.0%) |

## 5. Blind-Egress Holdout & Label-Poisoning Resilience

- **Blind Egress (`LAPIS-R`):** Ben FPR `28.5714%`, Atk Rec `71.03%`
- **Blind Egress (`Plain-DT`):** Ben FPR `0.9524%`, Atk Rec `94.71%`
- **Blind Egress (`Plain-RF`):** Ben FPR `0.9524%`, Atk Rec `94.71%`
- **Blind Egress (`Plain-MLP`):** Ben FPR `0.9524%`, Atk Rec `74.74%`
- **Blind Egress (`Mono-GBDT`):** Ben FPR `0.9524%`, Atk Rec `94.71%`
- **Blind Egress (`Monotone-MLP`):** Ben FPR `0.9524%`, Atk Rec `88.76%`
- **Blind Egress (`Quantized-GA2M`):** Ben FPR `0.9524%`, Atk Rec `82.80%`
- **Poisoning `5pct`:** Sanitizer purged `338/338` poisoned rows; Unprotected Atk Rec `95.46%` (FPR `0.000%`) -> Sanitized Atk Rec `95.23%` (FPR `0.000%`)
- **Poisoning `10pct`:** Sanitizer purged `617/621` poisoned rows; Unprotected Atk Rec `95.46%` (FPR `0.000%`) -> Sanitized Atk Rec `95.46%` (FPR `0.000%`)

## 6. Real Testbed Bidirectional PCAP Replay (`eval_results_v2/compare_v2/*-none/calibrate/`)

| Scenario | Target | Wins | Plain-DT ATK/SUS | Plain-RF ATK/SUS | Plain-MLP ATK/SUS | Mono-GBDT ATK/SUS | Monotone-MLP ATK/SUS | LAPIS-R ATK/SUS |
|---|---|---:|---|---|---|---|---|---|
| arp | C_ARP | 32 | A={'C_ARP': 28} S={'C_ARP': 1} | A={'C_ARP': 28} S={'C_ARP': 1} | A={'C_ARP': 28} S={'C_ARP': 1} | A={'C_ARP': 28} S={'C_ARP': 1} | A={'C_ARP': 28} S={'C_ARP': 2} | A={'C_ARP': 28} S={'C_ARP': 2} |
| benign_crowd | BENIGN | 33 | A={} S={} | A={} S={} | A={} S={} | A={} S={} | A={} S={} | A={} S={} |
| benign_imperfect | BENIGN | 32 | A={} S={} | A={} S={} | A={} S={} | A={} S={} | A={} S={} | A={} S={} |
| control | BENIGN | 32 | A={} S={} | A={} S={} | A={} S={} | A={} S={} | A={} S={} | A={} S={} |
| dns | C_DNS | 32 | A={'C_DNS': 28} S={'C_DNS': 2} | A={'C_DNS': 29} S={'C_DNS': 1} | A={'C_DNS': 29} S={'C_DNS': 1} | A={'C_DNS': 29} S={'C_DNS': 1} | A={'C_DNS': 29} S={'C_DNS': 1} | A={'C_DNS': 29} S={'C_DNS': 1} |
| flash | BENIGN | 32 | A={} S={} | A={} S={} | A={} S={} | A={} S={} | A={} S={} | A={} S={} |
| icmp | C_ICMP | 33 | A={'C_ICMP': 26} S={'C_ICMP': 3} | A={'C_ICMP': 26} S={'C_ICMP': 3} | A={'C_ICMP': 26} S={'C_ICMP': 3} | A={'C_ICMP': 26} S={'C_ICMP': 3} | A={'C_ICMP': 26} S={'C_ICMP': 3} | A={'C_ICMP': 26} S={'C_ICMP': 3} |
| single_arp | C_ARP | 32 | A={'C_ARP': 28} S={'C_ARP': 1} | A={'C_ARP': 28} S={'C_ARP': 1} | A={'C_ARP': 28} S={'C_ARP': 1} | A={'C_ARP': 28} S={'C_ARP': 1} | A={'C_ARP': 28} S={'C_ARP': 2} | A={'C_ARP': 28} S={'C_ARP': 2} |
| single_icmp | C_ICMP | 32 | A={'C_ICMP': 24} S={'C_ICMP': 1} | A={'C_ICMP': 24} S={'C_ICMP': 1} | A={'C_ICMP': 24} S={'C_ICMP': 1} | A={'C_ICMP': 24} S={'C_ICMP': 1} | A={'C_ICMP': 25} S={'C_ICMP': 0} | A={'C_ICMP': 24} S={'C_ICMP': 1} |
| single_syn | C_TCP | 32 | A={'C_TCP': 29} S={'C_TCP': 1} | A={'C_TCP': 29} S={'C_TCP': 1} | A={'C_TCP': 29} S={'C_TCP': 1} | A={'C_TCP': 29} S={'C_TCP': 1} | A={'C_TCP': 29} S={'C_TCP': 1} | A={'C_TCP': 28} S={'C_TCP': 2} |
| syn | C_TCP | 35 | A={'C_TCP': 32} S={'C_TCP': 1} | A={'C_TCP': 32} S={'C_TCP': 1} | A={'C_TCP': 32} S={'C_TCP': 1} | A={'C_TCP': 32} S={'C_TCP': 1} | A={'C_TCP': 32} S={'C_TCP': 1} | A={'C_TCP': 28} S={'C_TCP': 5} |
| udp | C_UDP | 32 | A={'C_UDP': 28} S={'C_UDP': 1} | A={'C_UDP': 0} S={'C_UDP': 29} | A={'C_UDP': 0} S={'C_UDP': 0} | A={'C_UDP': 28} S={'C_UDP': 1} | A={'C_UDP': 27} S={'C_UDP': 2} | A={'C_UDP': 25} S={'C_UDP': 3} |
| udpslow | C_UDP | 32 | A={'C_UDP': 0} S={'C_UDP': 28} | A={'C_UDP': 0} S={'C_UDP': 27} | A={'C_UDP': 0} S={'C_UDP': 0} | A={'C_UDP': 0} S={'C_UDP': 28} | A={'C_UDP': 0} S={'C_UDP': 26} | A={'C_UDP': 0} S={'C_UDP': 0} |

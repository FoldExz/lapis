# Analisis Dugaan Cacat Generator & Ketidaksebandingan Beban Kampanye 600 s

Analisis ini memeriksa [`testbed/node1/multi_attack_gen.py`](../../../testbed/node1/multi_attack_gen.py), [`eval_suite/multi_attack_bench.py`](../../../eval_suite/multi_attack_bench.py), serta rekaman mentah di `eval_results_v2/multi_attack_10m/` (`16` direktori run + `bench.log`). **Generator `multi_attack_gen.py` tidak dimodifikasi**; usulan perbaikan disimpan terpisah pada [`multi_attack_gen_review.patch`](multi_attack_gen_review.patch).

## 1. Bukti Kuantitatif dari Rekaman Kampanye

Data lengkap tersedia di [`generator-impact-audit.json`](generator-impact-audit.json).

| Kelompok Arm | `raw_tx_pps` (Node 1) | `n2_rx_pps_avg` (Node 2) | Rasio `rx / tx` | `n2_cpu` (%) | `n2_steal_avg` (%) | `n3_cpu` (%) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| LAPIS (`lapis-*`, `n=7`) | 170.463 – 243.611 | 171.302 – 244.243 | 1,002 – 1,005 | 18,5 – 20,4 | 6,46 – 7,40 | 4,63 – 5,43 |
| Baseline XDP (`xdp-filter`, `ebpf-firewall`, `xdpfw`) | 181.522 – 230.126 | 180.173 – 230.468 | 0,992 – 1,002 | 12,4 – 22,5 | 6,88 – 12,66 | 3,00 – 5,69 |
| Non-XDP (`none`, `nftables`, `suricata`, `snort3`, `n=4`) | 117.237 – 140.016 | 56.081 – 74.181 | **0,410 – 0,600** | 49,7 – 96,3 | **22,78 – 25,33** | 36,66 – 64,98 |

### Dampak Terukur
1. **Penyebaran Laju Antar-Seed & Mode Unpaced (`target_pps=0`):** Bahkan pada kelompok LAPIS yang CPU Node 2-nya ringan (~19%) dan tidak mengalami kehilangan pra-NIC, `raw_tx_pps` bervariasi **1,43×** (`170.463` pada `lapis-prop-rf` vs `243.611` pada `lapis-mlp`), jauh melampaui toleransi berpasangan **5%** (`offered_relative_tolerance = 0,05`).
2. **Kopling Beban DUT ke Generator & Kehilangan Pra-NIC (VM Hypervisor):** Pada arm non-XDP (`none`, `nftables`, `suricata`, `snort3`), penerusan trafik ke kernel Node 2/3 menaikkan CPU `n2_steal_avg` dari **6,5–7,4%** menjadi **22,8–25,3%**. Akibatnya, `raw_tx_pps` Node 1 turun hingga **117,2k** (setengah dari `lapis-mlp`) dan **40–59%** paket yang sudah dikirim `sendmmsg` hilang pada antrean virtual sebelum terhitung di `ens18` Node 2 (`rx_dropped = 0`, `softnet_drop = 0`).
3. **Rentang Total:** Laju RX Node 2 membentang **56.081 – 244.243 PPS (4,35×)**, sehingga perbedaan goodput, latensi, dan CPU antar-arm mencampurkan perubahan offered load dengan efek engine.

## 2. Akar Masalah di Kode `multi_attack_gen.py`

1. **Mode Default `target_pps=0` + `batch_min` Acak (`L394`, `L711`):** Tanpa `--pps > 0` dan tanpa `--fixed-batch`, jumlah paket per `sendmmsg` diacak dalam `[bmin, 64]` dengan `bmin ∈ {8, 16, 24, 32, 48}` per epoch morph. Ini mengubah rasio syscall-per-paket hingga 8× antar-epoch dan membuat laju tergantung pada kontensi CPU host.
2. **Pacing Drift pada Mode `--pps > 0` (`L709`):** `next_due = max(float(time.monotonic_ns()), next_due + interval_ns)` menghapus hutang jadwal setiap kali `sendmmsg` atau jeda GIL melewati `interval_ns`, sehingga laju aktual cenderung lebih rendah dari `--pps` secara tidak simetris.
3. **Alokasi Ulang Bank & Kontensi `state_lock`/GIL (`L621–669`, `L692–695`):** `_morph_worker` membangun ulang 4.096 frame + 4.096 buffer `ctypes` + 64 array `_Mmsghdr` setiap `0,3–1,8` detik di dalam proses Python yang sama, sementara thread TX mengambil `state_lock` pada setiap batch dan `_dns_worker` melakukan busy-spin (`while time.monotonic_ns() < next_due: pass`, `L529–530`).
4. **Pergeseran Morph Berbasis Wall-Clock (`L628–662`):** `_morph_worker` memicu `morph_rng` berdasarkan `time.monotonic()` bukan jumlah paket/batch deterministik; ketika CPU steal berubah (6,5% vs 25,3%), dua run dengan `--seed` identik tetap dapat bergeser profil morph-nya.
5. **Akuntansi Per-Kelas Perkiraan Tanpa Byte L2 (`L718–719`):** `raw_class_approx[cname] += rc * w` memakai bobot `prof["class_weights"]` alih-alih kelas dan panjang L2 Ethernet aktual dari `rc` frame yang terkirim (`bank["batches"][idx][:rc]`).

## 3. Rekomendasi untuk Kampanye v2 Berpasangan

- Jangan gunakan `target_pps=0` untuk perbandingan berpasangan 5%; pilih `--pps` tetap di bawah titik jenuh vhost/bridge yang terukur pada kualifikasi pra-kampanye (dengan `n2_steal` stabil dan rasio `rx/tx ≈ 1,0`).
- Tinjau dan terapkan perbaikan pada [`multi_attack_gen_review.patch`](multi_attack_gen_review.patch) sebelum memulai kampanye campuran v2 baru.

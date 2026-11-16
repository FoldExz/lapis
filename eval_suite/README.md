# LAPIS Non-ML & Comparative Evaluation Suite

Suite evaluasi ini melengkapi `testbed/node2/lapis_controller.py`, `user/lapis_run.c`, dan `testbed/node2/node2_recorder.py` untuk menguji mitigasi aktif (`--enforce`), sensitivitas parameter (`window_ns`, `tc netem`, beban `PPS`), dampak trafik normal (RFC 9411), dan perbandingan baseline inline (`nftables`, `Suricata`, `Snort 3`).

## Perubahan pada Program Inti

- `user/lapis_run.c` & `user/lapis_attach.c`: menambah flag `--window-ms <100..60000>` selain `--model <r|dt|rf|mlp>` agar `window_ns` dan `recip_sub` dapat diuji tanpa kompilasi ulang.
- `testbed/node2/node2_recorder.py`: menambah sampling CPU (`/proc/stat` total/active/softirq) ke `host_stats`, dukungan `--phase baseline` (tanpa XDP) untuk baseline inline, serta field `forwarded_ratio` pada `compare.json`.
- `testbed/node2/lapis_campaign.py` & `testbed/node2/lapis_controller.py`: mendukung `--model` dan `--window-ms` pada plan/CLI dan menghitung `node2_cpu_util_pct` / `node2_softirq_pct` pada `impact`.

## Modul Evaluasi Baru

1. `eval_suite/compare_baselines.py`
   Menjalankan pekerjaan identik 3-node melintasi `lapis-r`, `lapis-dt`, `lapis-rf`, `lapis-mlp`, `nftables`, `suricata`, `snort` (Snort 2.9 dari paket Ubuntu `apt install snort`), dan `snort3` (Snort 3 dari source via `eval_suite/install_snort3.sh`).
   - Default IPS untuk `suricata`, `snort`, & `snort3` menggunakan `--ips-mode nfq` karena Node 2 beroperasi sebagai router L3 (`ens18 <-> ens20`); tersedia `--ips-mode afpacket` untuk topologi bridge L2.
2. `eval_suite/sweep_runner.py`
   - `pps`: sweep saturasi beban (`--pps-list 1000 5000 16000 32000 64000`)
   - `window`: sweep `window_ns` (`--windows-ms 500 1000 2000` across `--models r dt rf mlp`)
   - `netem`: injeksi latensi/jitter WAN (`baseline`, `regional 20+-8ms`, `cross_continent 98+-24ms`, `severe_wan 176+-10ms`) via `tc qdisc replace/del ... netem` dengan jaminan cleanup di blok `finally:`.
3. `eval_suite/summarize_enforce.py`
   Menghasilkan ringkasan JSON + tabel Markdown berisi **Mitigation Ratio (`1 - forwarded/offered`)**, **Time-to-Mitigation (`TTM ms`)**, **RFC 9411 7-Protocol Benign Min Success & Δp95**, **Node 2 CPU%**, dan **`cb_ns` P95**.

## Contoh Pemakaian di Node 2

```bash
# 1. Cek tools baseline yang terpasang di Node 2
python3 eval_suite/compare_baselines.py --check-tools

# 2. Generate plan enforce (semua skenario ABI 8)
python3 testbed/node2/lapis_campaign.py plan --seed 1001 --enforce --out /tmp/plan_enforce.json

# 3. Perbandingan LAPIS-R vs LAPIS-RF vs nftables (dry-run dulu)
python3 eval_suite/compare_baselines.py \
  --plan /tmp/plan_enforce.json --job-id lapis-1001-udp --job-id lapis-1001-syn \
  --engines lapis-r lapis-rf nftables --with-benign --runs-dir /tmp/bench_cmp --dry-run

# 4. Sweep window_ns (500 / 1000 / 2000 ms)
python3 eval_suite/sweep_runner.py \
  --plan /tmp/plan_enforce.json --job-id lapis-1001-udp --with-benign \
  --runs-dir /tmp/sweep_win --isolated-confirmed \
  window --windows-ms 500 1000 2000 --models r dt rf mlp

# 5. Sweep WAN latency/jitter (tc netem)
python3 eval_suite/sweep_runner.py \
  --plan /tmp/plan_enforce.json --job-id lapis-1001-syn --with-benign \
  --runs-dir /tmp/sweep_netem --isolated-confirmed \
  netem --profiles baseline regional cross_continent severe_wan

# 6. Ringkas seluruh hasil eksperimen menjadi tabel Markdown + JSON
python3 eval_suite/summarize_enforce.py --runs-dir /tmp/bench_cmp \
  --out-json /tmp/bench_cmp/summary.json --out-md /tmp/bench_cmp/summary.md
```


#!/usr/bin/env bash
# Fresh, reproducible eval_suite runner (seed=4004) against frozen CV-selected models.
# Keeps all results strictly isolated in eval_results_v2/ (never mixes with old eval_results/).
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_ROOT"

OUT_ROOT="${REPO_ROOT}/eval_results_v2"
mkdir -p "$OUT_ROOT"
PLAN="${OUT_ROOT}/plan-enforce-4004.json"

echo "[0/5] Verifying frozen artifacts & passwordless sudo..."
python3 - <<'PY'
import hashlib, json, pathlib, subprocess, sys
root = pathlib.Path.cwd()
prereg = json.loads((root / "eval_suite_preregistration.json").read_text())
for rel, exp in prereg["frozen_artifacts_sha256"].items():
    got = hashlib.sha256((root / rel).read_bytes()).hexdigest()
    if got != exp:
        raise SystemExit(f"Frozen artifact mismatch for {rel}: {got} != {exp}")
if subprocess.run(["sudo", "-n", "true"]).returncode != 0:
    raise SystemExit("sudo -n true failed; configure /etc/sudoers.d/lapis-eval first")
print("Frozen hashes & sudoers verified.")
PY

python3 testbed/node2/lapis_campaign.py plan --seed 4004 --enforce --include-supplemental --out "$PLAN"
python3 testbed/node2/lapis_controller.py check

echo "[1/5] compare_baselines.py: 13 scenarios x 12 engines (--with-benign, seed=4004)..."
python3 eval_suite/compare_baselines.py \
  --plan "$PLAN" \
  --job-id lapis-4004-control --job-id lapis-4004-flash \
  --job-id lapis-4004-benign_crowd --job-id lapis-4004-benign_imperfect \
  --job-id lapis-4004-arp --job-id lapis-4004-icmp --job-id lapis-4004-syn --job-id lapis-4004-udp --job-id lapis-4004-dns \
  --job-id lapis-4004-single_arp --job-id lapis-4004-single_icmp --job-id lapis-4004-single_syn \
  --job-id lapis-4004-udpslow \
  --engines none observe lapis-r lapis-dt lapis-rf lapis-mlp lapis-prop-dt lapis-prop-rf lapis-prop-mlp nftables suricata snort3 \
  --with-benign --resume --runs-dir "${OUT_ROOT}/compare_v2" --isolated-confirmed \
  2>&1 | tee "${OUT_ROOT}/step1_compare.log"

echo "[2/5] sweep_runner.py pps: syn/udp/dns across 1k..64k pps..."
python3 eval_suite/sweep_runner.py \
  --plan "$PLAN" --job-id lapis-4004-syn --job-id lapis-4004-udp --job-id lapis-4004-dns \
  --with-benign --resume --runs-dir "${OUT_ROOT}/sweep_pps" --isolated-confirmed \
  pps --pps-list 1000 5000 16000 32000 64000 --engines lapis-rf lapis-prop-rf lapis-r nftables suricata snort3 \
  2>&1 | tee "${OUT_ROOT}/step2_pps.log"

echo "[3/5] sweep_runner.py window: udp/syn across 500/1000/2000 ms & all 7 selectors..."
python3 eval_suite/sweep_runner.py \
  --plan "$PLAN" --job-id lapis-4004-udp --job-id lapis-4004-syn \
  --with-benign --resume --runs-dir "${OUT_ROOT}/sweep_window" --isolated-confirmed \
  window --windows-ms 500 1000 2000 --models r dt rf mlp prop-dt prop-rf prop-mlp \
  2>&1 | tee "${OUT_ROOT}/step3_window.log"

echo "[4/5] sweep_runner.py netem: WAN latency/jitter profiles (rf & prop-rf)..."
python3 eval_suite/sweep_runner.py \
  --plan "$PLAN" --job-id lapis-4004-syn --model rf \
  --with-benign --resume --runs-dir "${OUT_ROOT}/sweep_netem_rf" --isolated-confirmed \
  netem --profiles baseline regional cross_continent severe_wan \
  2>&1 | tee "${OUT_ROOT}/step4_netem_rf.log"
python3 eval_suite/sweep_runner.py \
  --plan "$PLAN" --job-id lapis-4004-syn --model prop-rf \
  --with-benign --resume --runs-dir "${OUT_ROOT}/sweep_netem_prop_rf" --isolated-confirmed \
  netem --profiles baseline regional cross_continent severe_wan \
  2>&1 | tee "${OUT_ROOT}/step4_netem_prop_rf.log"

echo "[5/5] breaking_point.py: SYN & UDP saturation 64k..wire-max..."
for prof in syn udp; do
  python3 eval_suite/breaking_point.py \
    --profile "$prof" \
    --pps-list 64000 100000 150000 200000 0 \
    --engines none lapis-r lapis-dt lapis-rf lapis-mlp lapis-prop-dt lapis-prop-rf lapis-prop-mlp nftables suricata snort3 \
    --resume --runs-dir "${OUT_ROOT}/breaking_point" --isolated-confirmed \
    2>&1 | tee "${OUT_ROOT}/step5_bp_${prof}.log"
done

echo "ALL EVAL_SUITE_V2 STAGES COMPLETE."

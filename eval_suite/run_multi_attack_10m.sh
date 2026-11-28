#!/usr/bin/env bash
# Run 10-minute (600s) 5-vector adaptive morphing attack benchmark across all engines.
# Supports matched offered load (PPS > 0) and independent repetitions (REPEATS >= 3) per RFC 9411.
# Writes incremental results after each engine to eval_results_v2/multi_attack_10m/ (or OUT_DIR).
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

PPS="${PPS:-0}"
REPEATS="${REPEATS:-1}"
SEED_BASE="${SEED_BASE:-5001}"
SECONDS_PER_RUN="${SECONDS_PER_RUN:-600}"
OUT_DIR="${OUT_DIR:-${REPO_ROOT}/eval_results_v2/multi_attack_10m}"
mkdir -p "$OUT_DIR"
LOG="${OUT_DIR}/bench.log"

if [ "${1:-}" = "--detach" ]; then
    shift
    nohup setsid env PPS="$PPS" REPEATS="$REPEATS" SEED_BASE="$SEED_BASE" SECONDS_PER_RUN="$SECONDS_PER_RUN" OUT_DIR="$OUT_DIR" bash "$0" "$@" </dev/null >>"$LOG" 2>&1 &
    pid=$!
    echo "$pid" > "${OUT_DIR}/bench.pid"
    echo "Started ${SECONDS_PER_RUN}s x ${REPEATS}r multi-attack benchmark in background (PID=$pid)"
    echo "Log: $LOG"
    echo "Summary: ${OUT_DIR}/multi5_summary.md"
    exit 0
fi

echo "== Multi-Attack ${SECONDS_PER_RUN}s (pps=${PPS}, repeats=${REPEATS}, seed_base=${SEED_BASE}) started $(date -u +%FT%TZ) (PID=$$) =="
python3 "${SCRIPT_DIR}/multi_attack_bench.py" \
  --engines none lapis-r lapis-dt lapis-rf lapis-mlp lapis-prop-dt lapis-prop-rf lapis-prop-mlp nftables suricata snort3 xdp-filter ebpf-firewall xdpfw \
  --seconds "$SECONDS_PER_RUN" \
  --pps "$PPS" \
  --repeats "$REPEATS" \
  --seed-base "$SEED_BASE" \
  --morph-min-s 5 \
  --morph-max-s 10 \
  --ip-rot-min-s 0.3 \
  --ip-rot-max-s 1.8 \
  --resume \
  --runs-dir "$OUT_DIR" \
  --isolated-confirmed
echo "== Multi-Attack benchmark finished $(date -u +%FT%TZ) =="

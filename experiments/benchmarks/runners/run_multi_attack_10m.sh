#!/usr/bin/env bash
# Run 5-vector adaptive morphing attack benchmark across LAPIS v4/v5 and external baselines.
# Supports --ip-mode, --disjoint-ips, --warmup-s, --engines, --shuffle-engines, and --detach (setsid, TTY=?).
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
cd "$REPO_ROOT"

PPS="${PPS:-50000}"
REPEATS="${REPEATS:-3}"
SEED_BASE="${SEED_BASE:-5001}"
SECONDS_PER_RUN="${SECONDS_PER_RUN:-600}"
IP_MODE="${IP_MODE:-disjoint}"
DISJOINT_IPS="${DISJOINT_IPS:-4096}"
WARMUP_S="${WARMUP_S:-15}"
MAX_WARMUP_S="${MAX_WARMUP_S:-}"
REQUIRE_ML_READY="${REQUIRE_ML_READY:-}"
SHUFFLE_ENGINES="${SHUFFLE_ENGINES:-1}"
OUT_DIR="${OUT_DIR:-${REPO_ROOT}/experiments/results/final_eval/multi_attack_10m}"
ENGINES_DEFAULT=(
    none
    lapis-macro-only-rule lapis-two-tier-rule
    nftables suricata snort3 xdp-filter ebpf-firewall xdpfw
)
if [ -n "${ENGINES:-}" ]; then
    # shellcheck disable=SC2206
    ENGINES_ARR=($ENGINES)
else
    ENGINES_ARR=("${ENGINES_DEFAULT[@]}")
fi

DETACH=0
DRY_RUN=0
EXTRA_ARGS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --detach) DETACH=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        --out-dir|--runs-dir) OUT_DIR="$2"; shift 2 ;;
        --pps) PPS="$2"; shift 2 ;;
        --repeats) REPEATS="$2"; shift 2 ;;
        --seed-base) SEED_BASE="$2"; shift 2 ;;
        --seconds) SECONDS_PER_RUN="$2"; shift 2 ;;
        --ip-mode) IP_MODE="$2"; shift 2 ;;
        --disjoint-ips) DISJOINT_IPS="$2"; shift 2 ;;
        --warmup-s|--min-warmup-s) WARMUP_S="$2"; shift 2 ;;
        --max-warmup-s) MAX_WARMUP_S="$2"; shift 2 ;;
        --require-ml-ready) REQUIRE_ML_READY=1; shift ;;
        --no-require-ml-ready) REQUIRE_ML_READY=0; shift ;;
        --no-shuffle) SHUFFLE_ENGINES=0; shift ;;
        --shuffle-engines) SHUFFLE_ENGINES=1; shift ;;
        --engines)
            shift
            ENGINES_ARR=()
            while [ $# -gt 0 ] && [[ "$1" != --* ]]; do
                ENGINES_ARR+=("$1")
                shift
            done
            ;;
        *) EXTRA_ARGS+=("$1"); shift ;;
    esac
done

LOG="${OUT_DIR}/bench.log"
PID_FILE="${OUT_DIR}/bench.pid"

if [ "$DETACH" -eq 1 ]; then
    REEXEC_ARGS=(
        --out-dir "$OUT_DIR" --pps "$PPS" --repeats "$REPEATS" --seed-base "$SEED_BASE"
        --seconds "$SECONDS_PER_RUN" --ip-mode "$IP_MODE" --disjoint-ips "$DISJOINT_IPS"
        --warmup-s "$WARMUP_S"
    )
    if [ -n "$MAX_WARMUP_S" ]; then
        REEXEC_ARGS+=(--max-warmup-s "$MAX_WARMUP_S")
    fi
    if [ "$REQUIRE_ML_READY" = "1" ]; then
        REEXEC_ARGS+=(--require-ml-ready)
    elif [ "$REQUIRE_ML_READY" = "0" ]; then
        REEXEC_ARGS+=(--no-require-ml-ready)
    fi
    if [ "$SHUFFLE_ENGINES" -eq 1 ]; then
        REEXEC_ARGS+=(--shuffle-engines)
    else
        REEXEC_ARGS+=(--no-shuffle)
    fi
    REEXEC_ARGS+=(--engines "${ENGINES_ARR[@]}")
    if [ ${#EXTRA_ARGS[@]} -gt 0 ]; then
        REEXEC_ARGS+=("${EXTRA_ARGS[@]}")
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
        printf 'DRY_REEXEC:'
        printf ' %q' "$0" "${REEXEC_ARGS[@]}"
        printf '\n'
        exit 0
    fi
    mkdir -p "$OUT_DIR"
    nohup setsid bash "$0" "${REEXEC_ARGS[@]}" </dev/null >>"$LOG" 2>&1 &
    pid=$!
    echo "$pid" > "$PID_FILE"
    sleep 0.3
    echo "Started ${SECONDS_PER_RUN}s x ${REPEATS}r multi-attack benchmark detached (PID=${pid})"
    echo "Log: ${LOG}"
    echo "PID file: ${PID_FILE}"
    echo "Summary: ${OUT_DIR}/multi5_summary.md"
    ps -o pid,ppid,sid,tty,stat,cmd -p "$pid" || true
    exit 0
fi

echo "== Multi-Attack ${SECONDS_PER_RUN}s (pps=${PPS}, repeats=${REPEATS}, ip_mode=${IP_MODE}, disjoint_ips=${DISJOINT_IPS}, warmup_s=${WARMUP_S}, max_warmup_s=${MAX_WARMUP_S:-auto}, require_ml_ready=${REQUIRE_ML_READY:-auto}, seed_base=${SEED_BASE}) started $(date -u +%FT%TZ) (PID=$$) =="
CMD=(
    python3 "${REPO_ROOT}/experiments/benchmarks/multi_attack_bench.py"
    --engines "${ENGINES_ARR[@]}"
    --seconds "$SECONDS_PER_RUN"
    --pps "$PPS"
    --repeats "$REPEATS"
    --seed-base "$SEED_BASE"
    --ip-mode "$IP_MODE"
    --disjoint-ips "$DISJOINT_IPS"
    --warmup-s "$WARMUP_S"
    --morph-min-s 5
    --morph-max-s 10
    --ip-rot-min-s 0.3
    --ip-rot-max-s 1.8
    --resume
    --runs-dir "$OUT_DIR"
    --isolated-confirmed
)
if [ -n "$MAX_WARMUP_S" ]; then
    CMD+=(--max-warmup-s "$MAX_WARMUP_S")
fi
if [ "$REQUIRE_ML_READY" = "1" ]; then
    CMD+=(--require-ml-ready)
elif [ "$REQUIRE_ML_READY" = "0" ]; then
    CMD+=(--no-require-ml-ready)
fi
if [ "$SHUFFLE_ENGINES" -eq 1 ]; then
    CMD+=(--shuffle-engines)
fi
if [ ${#EXTRA_ARGS[@]} -gt 0 ]; then
    CMD+=("${EXTRA_ARGS[@]}")
fi
if [ "$DRY_RUN" -eq 1 ]; then
    printf 'DRY_CMD:'
    printf ' %q' "${CMD[@]}"
    printf '\n'
    exit 0
fi
mkdir -p "$OUT_DIR"
"${CMD[@]}"
echo "== Multi-Attack benchmark finished $(date -u +%FT%TZ) =="

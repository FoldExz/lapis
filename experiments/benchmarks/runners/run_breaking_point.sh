#!/usr/bin/env bash
# Run wire breaking-point PPS sweep across LAPIS v4/v5 and external baselines.
# Supports --ip-mode, --warmup-s, --profile, --pps-list, --engines, --shuffle-engines, and --detach (setsid, TTY=?).
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
cd "$REPO_ROOT"

PROFILE="${PROFILE:-mix}"
SECONDS_PER_RUN="${SECONDS_PER_RUN:-30}"
REPEATS="${REPEATS:-3}"
SEED_BASE="${SEED_BASE:-6001}"
IP_MODE="${IP_MODE:-disjoint}"
WARMUP_S="${WARMUP_S:-15}"
MAX_WARMUP_S="${MAX_WARMUP_S:-}"
REQUIRE_ML_READY="${REQUIRE_ML_READY:-}"
SHUFFLE_ENGINES="${SHUFFLE_ENGINES:-1}"
OUT_DIR="${OUT_DIR:-${REPO_ROOT}/experiments/results/final_eval/breaking_point}"
PPS_LIST_DEFAULT=(50000 100000 150000 200000 0)
if [ -n "${PPS_LIST:-}" ]; then
    # shellcheck disable=SC2206
    PPS_ARR=($PPS_LIST)
else
    PPS_ARR=("${PPS_LIST_DEFAULT[@]}")
fi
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
        --profile) PROFILE="$2"; shift 2 ;;
        --repeats) REPEATS="$2"; shift 2 ;;
        --seed-base) SEED_BASE="$2"; shift 2 ;;
        --seconds) SECONDS_PER_RUN="$2"; shift 2 ;;
        --ip-mode) IP_MODE="$2"; shift 2 ;;
        --warmup-s|--min-warmup-s) WARMUP_S="$2"; shift 2 ;;
        --max-warmup-s) MAX_WARMUP_S="$2"; shift 2 ;;
        --require-ml-ready) REQUIRE_ML_READY=1; shift ;;
        --no-require-ml-ready) REQUIRE_ML_READY=0; shift ;;
        --no-shuffle) SHUFFLE_ENGINES=0; shift ;;
        --shuffle-engines) SHUFFLE_ENGINES=1; shift ;;
        --pps-list)
            shift
            PPS_ARR=()
            while [ $# -gt 0 ] && [[ "$1" != --* ]]; do
                PPS_ARR+=("$1")
                shift
            done
            ;;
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
        --out-dir "$OUT_DIR" --profile "$PROFILE" --repeats "$REPEATS" --seed-base "$SEED_BASE"
        --seconds "$SECONDS_PER_RUN" --ip-mode "$IP_MODE" --warmup-s "$WARMUP_S"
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
    REEXEC_ARGS+=(--pps-list "${PPS_ARR[@]}" --engines "${ENGINES_ARR[@]}")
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
    echo "Started breaking-point sweep (${PROFILE}, ${SECONDS_PER_RUN}s x ${REPEATS}r) detached (PID=${pid})"
    echo "Log: ${LOG}"
    echo "PID file: ${PID_FILE}"
    echo "Summary: ${OUT_DIR}/breaking_summary.md"
    ps -o pid,ppid,sid,tty,stat,cmd -p "$pid" || true
    exit 0
fi

echo "== Breaking-Point ${PROFILE} ${SECONDS_PER_RUN}s (ip_mode=${IP_MODE}, warmup_s=${WARMUP_S}, max_warmup_s=${MAX_WARMUP_S:-auto}, require_ml_ready=${REQUIRE_ML_READY:-auto}, repeats=${REPEATS}, seed_base=${SEED_BASE}) started $(date -u +%FT%TZ) (PID=$$) =="
CMD=(
    python3 "${REPO_ROOT}/experiments/benchmarks/breaking_point.py"
    --engines "${ENGINES_ARR[@]}"
    --pps-list "${PPS_ARR[@]}"
    --profile "$PROFILE"
    --seconds "$SECONDS_PER_RUN"
    --repeats "$REPEATS"
    --seed-base "$SEED_BASE"
    --ip-mode "$IP_MODE"
    --warmup-s "$WARMUP_S"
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
echo "== Breaking-Point sweep finished $(date -u +%FT%TZ) =="

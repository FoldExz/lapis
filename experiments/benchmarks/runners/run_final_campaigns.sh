#!/usr/bin/env bash
# Phase 4 Final External Campaigns Orchestrator for LAPIS v5 (RFC 9411).
# Runs Campaign 4A (Matched-Load 50 kpps, 300s, n=3, disjoint 4096) followed by
# Campaign 4B (Breaking-Point Sweep mix, 50k/100k/150k/200k/0, 30s, n=3, disjoint)
# across 9 engines in a detached nohup setsid session (TTY=?) with automatic
# monitoring service restoration on EXIT/INT/TERM.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
cd "$REPO_ROOT"

USER_OUT_4A="${OUT_4A:-}"
USER_OUT_4B="${OUT_4B:-}"
OUT_ROOT="${OUT_ROOT:-${REPO_ROOT}/experiments/results/final_eval_r1}"
RESULTS_DIR_SET=0
WARMUP_S="${WARMUP_S:-25}"
MAX_WARMUP_S="${MAX_WARMUP_S:-}"
REQUIRE_ML_READY="${REQUIRE_ML_READY:-}"

ENGINES=(
    none
    lapis-macro-only-rule
    lapis-two-tier-rule
    nftables
    suricata
    snort3
    xdp-filter
    ebpf-firewall
    xdpfw
)
MONITORING_SERVICES=(
    grafana-server
    prometheus
    prometheus-node-exporter
)

DETACH=0
DRY_RUN=0
SKIP_4A=0
SKIP_4B=0
while [ $# -gt 0 ]; do
    case "$1" in
        --detach) DETACH=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        --skip-4a) SKIP_4A=1; shift ;;
        --skip-4b) SKIP_4B=1; shift ;;
        --results-dir|--out-root)
            [ $# -ge 2 ] || { echo "Missing value for $1" >&2; exit 2; }
            OUT_ROOT="$2"
            RESULTS_DIR_SET=1
            shift 2
            ;;
        --warmup-s|--min-warmup-s)
            [ $# -ge 2 ] || { echo "Missing value for $1" >&2; exit 2; }
            WARMUP_S="$2"
            shift 2
            ;;
        --max-warmup-s)
            [ $# -ge 2 ] || { echo "Missing value for $1" >&2; exit 2; }
            MAX_WARMUP_S="$2"
            shift 2
            ;;
        --require-ml-ready) REQUIRE_ML_READY=1; shift ;;
        --no-require-ml-ready) REQUIRE_ML_READY=0; shift ;;
        --engines)
            shift
            ENGINES=()
            while [ $# -gt 0 ] && [[ "$1" != --* ]]; do
                ENGINES+=("$1")
                shift
            done
            [ ${#ENGINES[@]} -gt 0 ] || { echo "--engines requires at least one engine" >&2; exit 2; }
            ;;
        -h|--help)
            echo "Usage: $0 [--detach] [--dry-run] [--skip-4a] [--skip-4b] [--results-dir DIR] [--engines ...] [--warmup-s S] [--max-warmup-s S] [--require-ml-ready|--no-require-ml-ready]"
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

resolve_abs_path() {
    python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$1"
}

ABS_REPO_ROOT="$(resolve_abs_path "$REPO_ROOT")"
ABS_OUT_ROOT="$(resolve_abs_path "$OUT_ROOT")"
if [ "$RESULTS_DIR_SET" -eq 1 ] || [ -z "$USER_OUT_4A" ]; then
    OUT_4A="${ABS_OUT_ROOT}/campaign_4a_50k_disjoint"
else
    OUT_4A="$(resolve_abs_path "$USER_OUT_4A")"
fi
if [ "$RESULTS_DIR_SET" -eq 1 ] || [ -z "$USER_OUT_4B" ]; then
    OUT_4B="${ABS_OUT_ROOT}/campaign_4b_breaking_point"
else
    OUT_4B="$(resolve_abs_path "$USER_OUT_4B")"
fi
LOG="${ABS_OUT_ROOT}/final_orchestrator.log"
PID_FILE="${ABS_OUT_ROOT}/final_orchestrator.pid"

check_protected_results_dir() {
    local candidate
    candidate="$(resolve_abs_path "$1")"
    local prot prot_abs
    for prot in experiments/results/pcap_calibration_fixtures experiments/results/macro_eval experiments/results/final_eval; do
        prot_abs="${ABS_REPO_ROOT}/${prot}"
        if [ "$candidate" = "$prot_abs" ] || [[ "$candidate" == "${prot_abs}/"* ]]; then
            echo "Refusing to write into protected prior results directory: ${candidate} (protected: ${prot_abs}; use eval_results_v5_1)" >&2
            exit 2
        fi
    done
}

check_protected_results_dir "$ABS_OUT_ROOT"
check_protected_results_dir "$OUT_4A"
check_protected_results_dir "$OUT_4B"

if [ "$DETACH" -eq 1 ]; then
    REEXEC_ARGS=(--results-dir "$ABS_OUT_ROOT")
    [ "$SKIP_4A" -eq 1 ] && REEXEC_ARGS+=(--skip-4a)
    [ "$SKIP_4B" -eq 1 ] && REEXEC_ARGS+=(--skip-4b)
    REEXEC_ARGS+=(--warmup-s "$WARMUP_S")
    [ -n "$MAX_WARMUP_S" ] && REEXEC_ARGS+=(--max-warmup-s "$MAX_WARMUP_S")
    if [ "$REQUIRE_ML_READY" = "1" ]; then
        REEXEC_ARGS+=(--require-ml-ready)
    elif [ "$REQUIRE_ML_READY" = "0" ]; then
        REEXEC_ARGS+=(--no-require-ml-ready)
    fi
    REEXEC_ARGS+=(--engines "${ENGINES[@]}")

    if [ "$DRY_RUN" -eq 1 ]; then
        echo "OUT_ROOT=${ABS_OUT_ROOT}"
        echo "OUT_4A=${OUT_4A}"
        echo "OUT_4B=${OUT_4B}"
        echo "LOG=${LOG}"
        echo "PID_FILE=${PID_FILE}"
        printf 'DRY_REEXEC:'
        printf ' %q' "$0" "${REEXEC_ARGS[@]}"
        printf '\n'
        exit 0
    fi

    mkdir -p "$ABS_OUT_ROOT"
    nohup setsid bash "$0" "${REEXEC_ARGS[@]}" </dev/null >>"$LOG" 2>&1 &
    pid=$!
    echo "$pid" > "$PID_FILE"
    sleep 0.4
    echo "Started Phase 4 Final Campaigns Orchestrator detached (PID=${pid})"
    echo "Log: ${LOG}"
    echo "PID file: ${PID_FILE}"
    echo "Campaign 4A: ${OUT_4A}"
    echo "Campaign 4B: ${OUT_4B}"
    ps -eo pid,ppid,sid,tty,stat,cmd -p "$pid" || true
    exit 0
fi

COMMON_WARMUP_ARGS=(--warmup-s "$WARMUP_S")
[ -n "$MAX_WARMUP_S" ] && COMMON_WARMUP_ARGS+=(--max-warmup-s "$MAX_WARMUP_S")
if [ "$REQUIRE_ML_READY" = "1" ]; then
    COMMON_WARMUP_ARGS+=(--require-ml-ready)
elif [ "$REQUIRE_ML_READY" = "0" ]; then
    COMMON_WARMUP_ARGS+=(--no-require-ml-ready)
fi

if [ "$DRY_RUN" -eq 1 ]; then
    echo "OUT_ROOT=${ABS_OUT_ROOT}"
    echo "OUT_4A=${OUT_4A}"
    echo "OUT_4B=${OUT_4B}"
    echo "LOG=${LOG}"
    echo "PID_FILE=${PID_FILE}"
    if [ "$SKIP_4A" -eq 0 ]; then
        printf 'DRY_4A:'
        printf ' %q' bash "${SCRIPT_DIR}/run_multi_attack_10m.sh" \
            --out-dir "$OUT_4A" --pps 50000 --seconds 300 --repeats 3 \
            "${COMMON_WARMUP_ARGS[@]}" --ip-mode disjoint --disjoint-ips 4096 \
            --shuffle-engines --seed-base 5101 --engines "${ENGINES[@]}"
        printf '\n'
    fi
    if [ "$SKIP_4B" -eq 0 ]; then
        printf 'DRY_4B:'
        printf ' %q' bash "${SCRIPT_DIR}/run_breaking_point.sh" \
            --out-dir "$OUT_4B" --profile mix --pps-list 50000 100000 150000 200000 0 \
            --seconds 30 --repeats 3 "${COMMON_WARMUP_ARGS[@]}" --ip-mode disjoint \
            --shuffle-engines --seed-base 6101 --engines "${ENGINES[@]}"
        printf '\n'
    fi
    exit 0
fi

mkdir -p "$ABS_OUT_ROOT"

export PYTHONUNBUFFERED=1

RESTORED=0
restore_monitoring() {
    local rc=$?
    if [ "$RESTORED" -eq 1 ]; then
        return
    fi
    RESTORED=1
    echo "== [TRAP] Restoring monitoring services (exit_code=${rc}) at $(date -u +%FT%TZ) =="
    sudo -n systemctl start "${MONITORING_SERVICES[@]}" || echo "WARN: failed to restart one or more monitoring services" >&2
    for svc in "${MONITORING_SERVICES[@]}"; do
        st="$(systemctl is-active "$svc" 2>/dev/null || true)"
        echo "  monitoring ${svc}: ${st}"
    done
}

on_signal() {
    local sig="$1"
    echo "== [SIGNAL ${sig}] Orchestrator interrupted at $(date -u +%FT%TZ) =="
    restore_monitoring
    trap - EXIT
    exit 143
}

trap restore_monitoring EXIT
trap 'on_signal INT' INT
trap 'on_signal TERM' TERM

echo "========================================================================"
echo "== LAPIS v5 Phase 4 Final Campaigns Orchestrator started $(date -u +%FT%TZ) =="
echo "== PID=$$ PPID=${PPID:-?} SID=$(ps -o sid= -p $$ | tr -d ' ') TTY=$(ps -o tty= -p $$ | tr -d ' ') =="
echo "========================================================================"

echo "== [PREFLIGHT 1/2] Running experiments/testbed/setup_disjoint_topology.sh =="
bash "${REPO_ROOT}/experiments/testbed/setup_disjoint_topology.sh"

echo "== [PREFLIGHT 2/2] Stopping monitoring services for clean RFC 9411 isolation =="
sudo -n systemctl stop "${MONITORING_SERVICES[@]}"
for svc in "${MONITORING_SERVICES[@]}"; do
    st="$(systemctl is-active "$svc" 2>/dev/null || true)"
    echo "  monitoring ${svc}: ${st}"
    if [ "$st" = "active" ]; then
        echo "FAIL: ${svc} is still active after stop" >&2
        exit 1
    fi
done

if [ "$SKIP_4A" -eq 0 ]; then
    mkdir -p "$OUT_4A"
    echo "== [CAMPAIGN 4A] Matched-Load RFC 9411 (50 kpps, 300s, n=3, warmup=${WARMUP_S}s, max_warmup=${MAX_WARMUP_S:-auto}, disjoint=4096, ${#ENGINES[@]} engines, seed_base=5101) started $(date -u +%FT%TZ) =="
    bash "${SCRIPT_DIR}/run_multi_attack_10m.sh" \
        --out-dir "$OUT_4A" \
        --pps 50000 \
        --seconds 300 \
        --repeats 3 \
        "${COMMON_WARMUP_ARGS[@]}" \
        --ip-mode disjoint \
        --disjoint-ips 4096 \
        --shuffle-engines \
        --seed-base 5101 \
        --engines "${ENGINES[@]}" \
        2>&1 | tee -a "${OUT_4A}/bench.log"
    echo "== [CAMPAIGN 4A] Finished $(date -u +%FT%TZ) =="
fi

if [ "$SKIP_4B" -eq 0 ]; then
    mkdir -p "$OUT_4B"
    echo "== [CAMPAIGN 4B] Breaking-Point Sweep (mix, pps=50k/100k/150k/200k/0, 30s, n=3, warmup=${WARMUP_S}s, max_warmup=${MAX_WARMUP_S:-auto}, disjoint, ${#ENGINES[@]} engines, seed_base=6101) started $(date -u +%FT%TZ) =="
    bash "${SCRIPT_DIR}/run_breaking_point.sh" \
        --out-dir "$OUT_4B" \
        --profile mix \
        --pps-list 50000 100000 150000 200000 0 \
        --seconds 30 \
        --repeats 3 \
        "${COMMON_WARMUP_ARGS[@]}" \
        --ip-mode disjoint \
        --shuffle-engines \
        --seed-base 6101 \
        --engines "${ENGINES[@]}" \
        2>&1 | tee -a "${OUT_4B}/bench.log"
    echo "== [CAMPAIGN 4B] Finished $(date -u +%FT%TZ) =="
fi

echo "== LAPIS v5 Phase 4 Final Campaigns Orchestrator completed $(date -u +%FT%TZ) =="


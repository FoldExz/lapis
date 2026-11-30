#!/usr/bin/env bash
# measure_arrival_profile.sh — Paced workload calibration per seed
# Runs multi_attack_gen.py on Node 1 for DURATION_S seconds per seed
# and reports per-class PPS + L2 bytes/s to stdout as JSON.
#
# Usage:
#   SEEDS="489168721 816221763 1233311521"
#   DURATION_S=20   # sustain window; must be >= 10
#   bash eval_suite/measure_arrival_profile.sh > frozen-artifacts/arrival_profile.json
#
# Requires: Node 1 reachable via SSH; multi_attack_gen.py on Node 1; root on Node 1.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NODE1="fxz@192.168.10.100"
IFACE="${IFACE:-ens21}"
DST_IP="${DST_IP:-192.168.20.3}"
DST_MAC="${DST_MAC:-}"          # optional; auto-detected if empty
SRC_MAC="${SRC_MAC:-}"          # optional
IP_POOL="${IP_POOL:-}"          # optional
SEEDS="${SEEDS:-489168721 816221763 1233311521}"
DURATION_S="${DURATION_S:-20}"
PPS="${PPS:-25000}"
GEN_SCRIPT="${GEN_SCRIPT:-/home/fxz/lapis/testbed/node1/multi_attack_gen.py}"
LOG_DIR="${LOG_DIR:-/tmp/arrival-profile-$$}"

mkdir -p "$LOG_DIR"

echo "measure_arrival_profile: duration=${DURATION_S}s pps=${PPS} seeds=${SEEDS}" >&2

declare -A PROFILE
for SEED in $SEEDS; do
    REPORT_PATH="${LOG_DIR}/report-${SEED}.json"
    echo "[seed=$SEED] starting paced run on Node 1..." >&2

    CMD="sudo -n python3 ${GEN_SCRIPT} \
        --iface ${IFACE} \
        --dst-ip ${DST_IP} \
        --pps ${PPS} \
        --seconds ${DURATION_S} \
        --seed ${SEED} \
        --morph-mode packets \
        --no-jitter \
        --isolated-confirmed \
        --out /tmp/gen-report-${SEED}.json \
        2>/dev/null; cat /tmp/gen-report-${SEED}.json"
    if [[ -n "${DST_MAC}" ]]; then CMD="${CMD} --dst-mac ${DST_MAC}"; fi
    if [[ -n "${SRC_MAC}" ]]; then CMD="${CMD} --src-mac ${SRC_MAC}"; fi
    if [[ -n "${IP_POOL}" ]];  then CMD="${CMD} --ip-pool ${IP_POOL}"; fi

    RAW=$(ssh -T -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=4 "${NODE1}" "${CMD}" 2>"${LOG_DIR}/stderr-${SEED}.txt") || {
        echo "[seed=$SEED] FAILED: $(cat "${LOG_DIR}/stderr-${SEED}.txt")" >&2
        exit 1
    }

    echo "${RAW}" > "${REPORT_PATH}"
    echo "[seed=$SEED] done." >&2
    PROFILE[$SEED]="${REPORT_PATH}"
done

# Build arrival_profile JSON keyed by seed string
python3 - <<'PYEOF'
import json, os, sys

log_dir = os.environ.get("LOG_DIR", "/tmp/arrival-profile-$$")
seeds = os.environ.get("SEEDS", "489168721 816221763 1233311521").split()
duration_s = int(os.environ.get("DURATION_S", "20"))

profile = {}
for seed in seeds:
    report_path = os.path.join(log_dir, f"report-{seed}.json")
    report = json.loads(open(report_path).read())
    # multi_attack_gen reports: raw_class_exact or class_stats
    # Expect keys: total_packets, total_bytes, class_stats[cls][packets/bytes]
    # or offered_* fields; fall back to raw totals
    class_stats = report.get("class_stats") or report.get("raw_class_exact")
    duration = report.get("duration_s", duration_s)
    if class_stats:
        profile[seed] = {
            cls: {
                "packets": class_stats[cls]["packets"] / duration,
                "bytes":   class_stats[cls]["bytes"]   / duration,
            }
            for cls in ("arp", "icmp", "tcp", "udp", "dns")
        }
    else:
        # Fallback: use raw_class_counts_approx if present
        approx = report.get("raw_class_counts_approx", {})
        duration = report.get("duration_s", duration_s)
        total_l2 = report.get("raw_l2_bytes_total", 0)
        n_cls = max(len(approx) or 5, 1)
        profile[seed] = {
            cls: {"packets": approx.get(cls, 0) / duration,
                  "bytes": total_l2 / n_cls / duration}
            for cls in ("arp", "icmp", "tcp", "udp", "dns")
        }

json.dump(profile, sys.stdout, indent=2)
print()
PYEOF

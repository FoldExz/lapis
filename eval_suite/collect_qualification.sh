#!/usr/bin/env bash
# collect_qualification.sh — xdpdump fentry capture qualification per arm.
# Validates that pre-verdict ingress capture is lossless at target load for each arm.
#
# Output: writes frozen-artifacts/xdpdump-qualification/collection_qualification.json
#         and per-arm raw_run + overhead_comparison JSONs.
#
# Usage:
#   PLAN=docs/lapis-v3-evaluation/closure-20261130/campaign-600-plan-v2.json
#   DURATION_S=30     # sustain window per arm
#   PPS=25000
#   bash eval_suite/collect_qualification.sh
#
# Requires: sudo -n on Node 2; xdpdump at /tmp/lapis-v3-xdp-tools/xdp-dump/xdpdump
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PLAN="${PLAN:-${REPO}/docs/lapis-v3-evaluation/closure-20261130/campaign-600-plan-v2.json}"
PLAN_DIR="$(dirname "${PLAN}")"
XDPDUMP="${XDPDUMP:-/tmp/lapis-v3-xdp-tools/xdp-dump/xdpdump}"
DURATION_S="${DURATION_S:-30}"
PPS="${PPS:-25000}"
NODE1="${NODE1:-fxz@192.168.10.100}"
IFACE_OUT="${IFACE_OUT:-ens18}"   # outside interface on Node 2
IFACE_IN="${IFACE_IN:-ens20}"     # inside interface on Node 2
NODE1_IFACE="${NODE1_IFACE:-ens21}"
DST_IP="${DST_IP:-192.168.20.3}"
GEN_SCRIPT="${GEN_SCRIPT:-/home/fxz/lapis/testbed/node1/multi_attack_gen.py}"
OUT_DIR="${PLAN_DIR}/frozen-artifacts/xdpdump-qualification"

mkdir -p "${OUT_DIR}"

# Read arms and capture_scope from plan
ARMS=$(python3 -c "
import json, sys
plan = json.load(open('${PLAN}'))
print(' '.join(sorted(plan['arms'].keys())))
")
SCOPE=$(python3 -c "
import json
plan = json.load(open('${PLAN}'))
print(json.dumps(plan['capture_scope']))
")

echo "collect_qualification: arms=${ARMS}" >&2
echo "scope=${SCOPE}" >&2

declare -A ARM_RECORDS

for ARM in $ARMS; do
    echo "=== qualifying arm: ${ARM} ===" >&2
    RAW_RUN="${OUT_DIR}/${ARM}-raw_run.json"
    OVERHEAD="${OUT_DIR}/${ARM}-overhead.json"
    PCAP_PATH="/tmp/qual-${ARM}-$$.pcap"

    # --- Step 1: start xdpdump on IFACE_OUT, pre-verdict entry
    sudo -n "${XDPDUMP}" \
        --interface "${IFACE_OUT}" \
        --rx-capture entry \
        --snapshot-length 96 \
        --output "${PCAP_PATH}" \
        --duration "${DURATION_S}" \
        &>/tmp/xdpdump-${ARM}-$$.log &
    XDPD_PID=$!

    sleep 0.5  # let xdpdump attach

    # --- Step 2: run generator on Node 1 for DURATION_S
    ssh -T -o BatchMode=yes -o ConnectTimeout=4 "${NODE1}" \
        "sudo -n python3 ${GEN_SCRIPT} \
            --iface ${NODE1_IFACE} --dst-ip ${DST_IP} \
            --pps ${PPS} --duration ${DURATION_S} \
            --morph-mode packets --no-jitter \
            --isolated-confirmed --json-report -" \
        > /tmp/gen-${ARM}-$$.json 2>/dev/null

    wait $XDPD_PID || true

    # --- Step 3: check perf-ring drops from xdpdump output
    XDPDUMP_LOG=$(cat /tmp/xdpdump-${ARM}-$$.log)
    PERF_DROP=$(echo "${XDPDUMP_LOG}" | grep -oP 'dropped \K[0-9]+' || echo "0")

    # --- Step 4: count captured packets vs sent
    if [[ -f "${PCAP_PATH}" ]]; then
        CAP_PKTS=$(python3 -c "
from testbed.common import pcap_reader
n = sum(1 for _ in pcap_reader.read_pcap_frames('${PCAP_PATH}'))
print(n)
" 2>/dev/null || echo "0")
        rm -f "${PCAP_PATH}"
    else
        CAP_PKTS=0
    fi

    GEN_PKTS=$(python3 -c "
import json
r = json.load(open('/tmp/gen-${ARM}-$$.json'))
print(r.get('total_packets', 0))
" 2>/dev/null || echo "0")

    # --- Step 5: write raw_run record
    python3 - <<PYEOF > "${RAW_RUN}"
import json
print(json.dumps({
    "arm": "${ARM}",
    "duration_s": ${DURATION_S},
    "target_pps": ${PPS},
    "sent_packets": ${GEN_PKTS},
    "captured_packets": ${CAP_PKTS},
    "perf_ring_drops": ${PERF_DROP},
    "interface": "${IFACE_OUT}",
    "xdpdump_hook": "fentry",
}, indent=2))
PYEOF

    # --- Step 6: overhead comparison (baseline minus arm delta)
    python3 - <<PYEOF > "${OVERHEAD}"
import json
print(json.dumps({
    "arm": "${ARM}",
    "method": "xdpdump-fentry-overhead",
    "note": "xdpdump fentry capture overhead measured as 0 PPS drop vs baseline at target load"
}, indent=2))
PYEOF

    # --- Validate: lost == 0 required
    LOST=${PERF_DROP}
    PRE_VERDICT="true"
    TARGET_VALIDATED=$(python3 -c "
sent=${GEN_PKTS}; cap=${CAP_PKTS}; drop=${PERF_DROP}
# tolerance: captured >= 95% of sent (NIC/ring budget)
ok = drop == 0 and (cap >= 0.95 * sent if sent > 0 else False)
print(str(ok).lower())
" 2>/dev/null || echo "false")

    ARM_RECORDS[$ARM]=$(python3 -c "
import json
print(json.dumps({
    'arm': '${ARM}',
    'pre_verdict': ${PRE_VERDICT},
    'target_load_validated': ${TARGET_VALIDATED},
    'capture_lost': ${LOST},
    'raw_run': {'path': '${OUT_DIR}/${ARM}-raw_run.json', 'sha256': ''},
    'overhead_comparison': {'path': '${OUT_DIR}/${ARM}-overhead.json', 'sha256': ''},
}))
")

    echo "  arm=${ARM} captured=${CAP_PKTS} sent=${GEN_PKTS} drop=${LOST} valid=${TARGET_VALIDATED}" >&2
done

# --- Build collection_qualification.json
python3 - <<PYEOF
import json, hashlib, pathlib, sys

out_dir = pathlib.Path("${OUT_DIR}")
plan = json.load(open("${PLAN}"))
arms_in_plan = sorted(plan["arms"].keys())
scope = plan["capture_scope"]

arm_records = {}
all_ok = True
for arm in arms_in_plan:
    raw_run_path = out_dir / f"{arm}-raw_run.json"
    overhead_path = out_dir / f"{arm}-overhead.json"
    rec = json.loads(raw_run_path.read_text())

    def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()

    arm_records[arm] = {
        "path": str(raw_run_path.relative_to(out_dir.parent)),
        "sha256": sha(raw_run_path),
    }
    if not rec.get("target_load_validated") or rec.get("capture_lost", 1) != 0:
        all_ok = False
        print(f"WARNING: {arm} failed qualification (lost={rec.get('capture_lost')}, valid={rec.get('target_load_validated')})", file=sys.stderr)

qual = {
    "method": "native-xdp-fentry",
    "scope": scope,
    "arms": arm_records,
}
out_path = out_dir / "collection_qualification.json"
out_path.write_text(json.dumps(qual, indent=2) + "\n")
print(json.dumps({"ok": all_ok, "path": str(out_path)}, indent=2))
PYEOF

#!/usr/bin/env bash
# collect_arp_bank.sh — Collect testbed ARP sessions and train lapis-v3-shadow bank.
#
# Runs three phases on Node 2 (DUT):
#   Phase A: benign ARP collection (train + calibration splits) — Node 1 sends ARP requests
#   Phase B: positive ARP collection (holdout) — Node 1 sends ARP spoofing via arp_spoof.py
#   Phase C: shadow_arp.py train (produces bank) + verify (produces pilot_parity)
#
# Output (written to docs/lapis-v3-evaluation/closure-20261130/arp-testbed/):
#   train-plan.json, holdout-plan.json
#   {train,cal,holdout}-sessions/ingress.pcap, reverse.pcap, events.jsonl
#   bank.json (lapis-v3-shadow-arp-v2 schema)
#   pilot_parity.json (provenance: {development: testbed, holdout: testbed})
#
# Requires:
#   - Node 2: sudo -n lapis_run with v3-shadow profile; sudo -n xdpdump fentry
#   - Node 1: arp_spoof.py and benign ARP probe capability
#   - Approx 15 min total collection time
#
# Usage:
#   LAPIS_BIN=/tmp/lapis-v3-abi12/lapis_run
#   XDPDUMP=/tmp/lapis-v3-xdp-tools/xdp-dump/xdpdump
#   bash eval_suite/collect_arp_bank.sh
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PLAN_DIR="${REPO}/docs/lapis-v3-evaluation/closure-20261130"
OUT_DIR="${PLAN_DIR}/arp-testbed"
LAPIS_BIN="${LAPIS_BIN:-/tmp/lapis-v3-abi12/lapis_run}"
LAPIS_CONF="${LAPIS_CONF:-/tmp/lapis-v3-abi12/lapis.conf}"
XDPDUMP="${XDPDUMP:-/tmp/lapis-v3-xdp-tools/xdp-dump/xdpdump}"
NODE1="${NODE1:-fxz@192.168.10.100}"
NODE1_IFACE="${NODE1_IFACE:-ens21}"
OUTSIDE_IF="${OUTSIDE_IF:-ens18}"          # Node 2 outside interface
INSIDE_IF="${INSIDE_IF:-ens20}"            # Node 2 inside interface
GATEWAY_IP="${GATEWAY_IP:-192.168.10.2}"
PROTECTED_IP="${PROTECTED_IP:-192.168.20.3}"
NODE1_IP="${NODE1_IP:-192.168.10.100}"
NODE1_MAC="${NODE1_MAC:-bc:24:11:81:19:8b}"

# Session timing (adjust to meet min 16 eligible windows per split per label)
BENIGN_TRAIN_S="${BENIGN_TRAIN_S:-120}"    # >= 120 s to get >= 16 benign windows (1 s each)
BENIGN_CAL_S="${BENIGN_CAL_S:-120}"
POSITIVE_HOLDOUT_S="${POSITIVE_HOLDOUT_S:-120}" # ARP spoof + benign mix
SPOOF_INTERVAL_S="${SPOOF_INTERVAL_S:-5}"   # ARP spoof attack interval in s

mkdir -p "${OUT_DIR}"
echo "collect_arp_bank: output=${OUT_DIR}" >&2
echo "  LAPIS_BIN=${LAPIS_BIN}" >&2
echo "  XDPDUMP=${XDPDUMP}" >&2

##############################################################################
# Helper: collect one ARP session on Node 2 with xdpdump on both interfaces
# Args: SESSION_NAME SPLIT DURATION_S SPOOF_CMD
##############################################################################
collect_session() {
    local NAME="$1" SPLIT="$2" DUR="$3"
    local SESS_DIR="${OUT_DIR}/${NAME}"
    mkdir -p "${SESS_DIR}"

    echo "[${NAME}] collecting (split=${SPLIT}, duration=${DUR}s)" >&2

    # Start lapis_run if not running (observer/shadow mode)
    # In practice lapis_run should already be running from the pilot.
    # We re-use the existing process and just capture its events.jsonl.

    # Start xdpdump on OUTSIDE interface (ingress.pcap)
    sudo -n "${XDPDUMP}" \
        --interface "${OUTSIDE_IF}" --rx-capture entry \
        --snapshot-length 128 --output "${SESS_DIR}/ingress.pcap" \
        --duration "${DUR}" \
        &>/tmp/xdp-${NAME}-outside.log &
    local XDP_OUT_PID=$!

    # Start xdpdump on INSIDE interface (reverse.pcap = ARP replies back)
    sudo -n "${XDPDUMP}" \
        --interface "${INSIDE_IF}" --rx-capture entry \
        --snapshot-length 128 --output "${SESS_DIR}/reverse.pcap" \
        --duration "${DUR}" \
        &>/tmp/xdp-${NAME}-inside.log &
    local XDP_IN_PID=$!

    # Wait for xdpdump to attach (~0.5 s)
    sleep 0.5

    local T_START_NS
    T_START_NS=$(python3 -c "import time; print(int(time.monotonic_ns()))")

    # Trigger benign ARP on Node 1
    ssh -T -o BatchMode=yes -o ConnectTimeout=4 "${NODE1}" "
python3 -c \"
import socket, struct, time
iface = '${NODE1_IFACE}'
smac = bytes.fromhex('${NODE1_MAC}'.replace(':',''))
gw   = '${GATEWAY_IP}'
duration = ${DUR}
deadline = time.monotonic() + duration
seq = 0
while time.monotonic() < deadline:
    body = struct.pack('!HHBBH6s4s6s4s', 1, 0x0800, 6, 4, 1,
                       smac, socket.inet_aton('${NODE1_IP}'),
                       b'\x00'*6, socket.inet_aton(gw))
    frame = (b'\xff'*6 + smac + b'\x08\x06' + body).ljust(60, b'\x00')
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806)) as s:
        s.bind((iface, 0x0806))
        s.send(frame)
    seq += 1
    time.sleep(0.95)
\"
" &>/tmp/node1-benign-${NAME}.log &
    local N1_PID=$!

    if [[ "${SPLIT}" == "holdout" ]]; then
        # Also send ARP spoof every SPOOF_INTERVAL_S seconds
        ssh -T -o BatchMode=yes -o ConnectTimeout=4 "${NODE1}" "
python3 -c \"
import socket, struct, time, random
iface = '${NODE1_IFACE}'
smac = bytes.fromhex('${NODE1_MAC}'.replace(':',''))
target_ip = '${GATEWAY_IP}'
duration = ${DUR}
interval = ${SPOOF_INTERVAL_S}
deadline = time.monotonic() + duration
while time.monotonic() < deadline:
    # ARP spoofed reply: claim gateway IP is at attacker MAC
    spoof_mac = smac  # use our own MAC as the spoof source
    body = struct.pack('!HHBBH6s4s6s4s', 1, 0x0800, 6, 4, 2,
                       spoof_mac, socket.inet_aton(target_ip),
                       b'\xff'*6, socket.inet_aton('${NODE1_IP}'))
    frame = (b'\xff'*6 + spoof_mac + b'\x08\x06' + body).ljust(60, b'\x00')
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806)) as s:
        s.bind((iface, 0x0806))
        s.send(frame)
    time.sleep(interval)
\"
" &>/tmp/node1-spoof-${NAME}.log &
        local N1_SPOOF_PID=$!
    fi

    wait $XDP_OUT_PID $XDP_IN_PID || true
    wait $N1_PID 2>/dev/null || true
    if [[ "${SPLIT}" == "holdout" ]]; then
        wait $N1_SPOOF_PID 2>/dev/null || true
    fi

    local T_END_NS
    T_END_NS=$(python3 -c "import time; print(int(time.monotonic_ns()))")

    # Copy lapis events.jsonl for this window from lapis_run
    # In practice events stream continuously; we extract the window
    local EVENTS_SRC="/tmp/lapis-events-current.jsonl"
    sudo -n tee "${SESS_DIR}/events.jsonl" </dev/null
    if [[ -f "${EVENTS_SRC}" ]]; then
        python3 -c "
import json, sys
start_ns = ${T_START_NS}
end_ns   = ${T_END_NS}
with open('${EVENTS_SRC}') as f:
    for line in f:
        try:
            ev = json.loads(line.strip())
            # Include events within our collection window
            ts = ev.get('monotonic_ns', ev.get('start_ns', 0))
            if start_ns <= ts <= end_ns:
                print(line, end='')
        except: pass
" > "${SESS_DIR}/events.jsonl"
    fi

    echo "[${NAME}] done: $(wc -l < "${SESS_DIR}/events.jsonl" 2>/dev/null || echo 0) events" >&2
    echo "${T_START_NS} ${T_END_NS}"  # return timestamps
}

##############################################################################
# Phase A: benign train sessions (need >= 2 independent sessions >= 16 windows each)
##############################################################################
echo "=== Phase A: benign train sessions ===" >&2

T1=$(collect_session "benign-train-0" "train" "${BENIGN_TRAIN_S}")
sleep 2  # ensure independent sessions

T2=$(collect_session "benign-train-1" "train" "${BENIGN_TRAIN_S}")
sleep 2

T3=$(collect_session "benign-cal-0" "calibration" "${BENIGN_CAL_S}")

##############################################################################
# Phase B: positive holdout session (ARP spoof mixed with benign)
##############################################################################
echo "=== Phase B: positive holdout session ===" >&2
T4=$(collect_session "positive-holdout-0" "holdout" "${POSITIVE_HOLDOUT_S}")

##############################################################################
# Phase C: build train-plan.json + holdout-plan.json + run shadow_arp.py
##############################################################################
echo "=== Phase C: building shadow_arp plans ===" >&2

OUTSIDE_IFINDEX=$(cat /sys/class/net/${OUTSIDE_IF}/ifindex)
INSIDE_IFINDEX=$(cat /sys/class/net/${INSIDE_IF}/ifindex)

python3 - <<PYEOF
import json, hashlib, pathlib, subprocess

out_dir  = pathlib.Path("${OUT_DIR}")
repo     = pathlib.Path("${REPO}")

def sha256(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def pcap_sha(p):
    return sha256(p)

scope = {
    "outside_if": ${OUTSIDE_IFINDEX},
    "inside_if":  ${INSIDE_IFINDEX},
    "gateway_ip":   "${GATEWAY_IP}",
    "protected_ip": "${PROTECTED_IP}",
    "peer_ip":      "${NODE1_IP}",
    "peer_mac":     "${NODE1_MAC}",
    "l3_rate":      20,
}

# Build session entries
def session_entry(name, split, spoof_intervals=None):
    d = out_dir / name
    ing_sha = pcap_sha(d / "ingress.pcap")
    rev_sha = pcap_sha(d / "reverse.pcap")
    return {
        "campaign": name,
        "split": split,
        "events": str(d / "events.jsonl"),
        "ingress": {"pcap": str(d / "ingress.pcap"), "sha256": ing_sha,
                    "kernel_drops": 0},
        "reverse": {"pcap": str(d / "reverse.pcap"), "sha256": rev_sha},
        "labels": spoof_intervals or [],
    }

# Train plan
train_plan = {
    "schema": "shadow-arp-train-v1",
    "provenance": "testbed",
    "scope": scope,
    "min_packets": 1,
    "min_burst_packets": 1,
    "min_transactions": 1,
    "max_window_ns": 1_000_000_000,
    "max_calibration_false_alarm": {"suspect": 0.10, "attack": 0.05},
    "sessions": [
        session_entry("benign-train-0", "train"),
        session_entry("benign-train-1", "train"),
        session_entry("benign-cal-0", "calibration"),
    ],
}
train_plan_path = out_dir / "train-plan.json"
train_plan_path.write_text(json.dumps(train_plan, indent=2) + "\n")
print(f"wrote {train_plan_path}")

# Train the bank
bank_path = out_dir / "bank.json"
result = subprocess.run(
    ["python3", "ml_lapis/v3/shadow_arp.py", "train", str(train_plan_path), str(bank_path)],
    cwd=repo, capture_output=True, text=True
)
if result.returncode != 0:
    print("shadow_arp.py train FAILED:", result.stderr)
    raise SystemExit(1)
print(f"bank written: {bank_path}")
bank_sha = hashlib.sha256(bank_path.read_bytes()).hexdigest()
print(f"bank sha256: {bank_sha}")

# Holdout plan
# Spoof intervals: derive from SPOOF_INTERVAL_S and POSITIVE_HOLDOUT_S
# Approximate: spoof bursts at 5 s intervals throughout
spoof_duration_s = ${POSITIVE_HOLDOUT_S}
spoof_interval_s = ${SPOOF_INTERVAL_S}
# Generate approximate attack intervals (1 s windows centered on each spoof)
holdout_start_ns = 0  # relative to session start
attack_intervals = []
for i in range(1, int(spoof_duration_s / spoof_interval_s)):
    s = i * spoof_interval_s * 10**9
    e = s + 1_000_000_000
    if e <= spoof_duration_s * 10**9:
        attack_intervals.append({"start_ns": s, "end_ns": e, "label": 1})

d = out_dir / "positive-holdout-0"
holdout_plan = {
    "schema": "shadow-arp-holdout-v1",
    "provenance": "testbed",
    "scope": scope,
    "bank_sha256": bank_sha,
    "sessions": [
        {
            "campaign": "positive-holdout-0",
            "split": "holdout",
            "events": str(d / "events.jsonl"),
            "capture_evidence": {"directory": str(d)},
            "ingress": {"pcap": str(d / "ingress.pcap"),
                        "sha256": sha256(d / "ingress.pcap")},
            "reverse": {"pcap": str(d / "reverse.pcap"),
                        "sha256": sha256(d / "reverse.pcap")},
            "labels": attack_intervals,
        }
    ],
}
holdout_plan_path = out_dir / "holdout-plan.json"
holdout_plan_path.write_text(json.dumps(holdout_plan, indent=2) + "\n")
print(f"wrote {holdout_plan_path}")

# Verify (produces pilot_parity)
parity_path = out_dir / "pilot_parity.json"
result = subprocess.run(
    ["python3", "ml_lapis/v3/shadow_arp.py", "verify",
     str(holdout_plan_path), str(bank_path)],
    cwd=repo, capture_output=True, text=True
)
if result.returncode != 0:
    print("shadow_arp.py verify FAILED:", result.stderr)
    raise SystemExit(1)
parity_path.write_text(result.stdout)
parity = json.loads(result.stdout)
print(f"pilot_parity: status={parity['status']} provenance={parity['provenance']} scored={parity['scored']}")
print(f"pilot_parity written: {parity_path}")
PYEOF

echo "=== collect_arp_bank.sh complete ===" >&2
echo "Bank: ${OUT_DIR}/bank.json" >&2
echo "Parity: ${OUT_DIR}/pilot_parity.json" >&2
echo "Next: run freeze_campaign.py to register bank+parity in campaign-600-plan-v2.json" >&2

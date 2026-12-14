#!/usr/bin/env bash
# LAPIS 10-Minute Live Interactive Demo (Two-Tier Rule + Full Attack Mix + Wire-Max)
#
# Runs against the live `lapisd.service` (/run/lapis/lapisd.sock) so the WebUI
# Overview (Live Telemetry + Latency Heatmap + Active Attacks + Protocol Matrix)
# stays continuously online throughout the 10-minute presentation.
#
# Usage:
#   bash experiments/testbed/demo_10m_bimbingan.sh              # Run full 10-minute live demo
#   bash experiments/testbed/demo_10m_bimbingan.sh --dry-run    # Print timeline & commands only
#   bash experiments/testbed/demo_10m_bimbingan.sh --observe    # Start in OBSERVE mode (switch live via WebUI)
#   bash experiments/testbed/demo_10m_bimbingan.sh --no-config  # Keep current lapisd config untouched

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
NODE1_SSH="${LAPIS_NODE1_SSH:-fxz@10.0.0.101}"
VIP_V4="${LAPIS_VIP_V4:-198.18.20.10}"
GW_IP="${LAPIS_GATEWAY_IP:-192.168.10.2}"
SEED_BASE="${DEMO_SEED:-9100}"

DRY_RUN=0
NO_CONFIG=0
LAPIS_MODE="enforce"

for arg in "$@"; do
  case "$arg" in
    --dry-run)   DRY_RUN=1 ;;
    --no-config) NO_CONFIG=1 ;;
    --observe)   LAPIS_MODE="observe" ;;
    --enforce)   LAPIS_MODE="enforce" ;;
    -h|--help)
      sed -n '2,12p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

PROBE_PID=""
DEMO_T0=0

elapsed_mmss() {
  if [[ "$DEMO_T0" -eq 0 ]]; then
    printf "00:00"
    return
  fi
  local now el
  now="$(date +%s)"
  el=$(( now - DEMO_T0 ))
  printf "%02d:%02d" $(( el / 60 )) $(( el % 60 ))
}

banner() {
  local phase="$1"
  local title="$2"
  local detail="$3"
  printf "\n========================================================================\n"
  printf "[%s / 10:00] %s — %s\n" "$(elapsed_mmss)" "$phase" "$title"
  printf "  %s\n" "$detail"
  printf "========================================================================\n"
}

run_node1() {
  local cmd="$1"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "  [DRY-RUN node1] $cmd"
    return 0
  fi
  ssh -o BatchMode=yes -o ConnectTimeout=8 "$NODE1_SSH" "$cmd"
}

cleanup() {
  local rc=$?
  if [[ "$DRY_RUN" -eq 0 ]]; then
    echo ""
    echo "[Cleanup] Stopping any active generators on node1 ($NODE1_SSH)..."
    if [[ -n "$PROBE_PID" ]] && kill -0 "$PROBE_PID" 2>/dev/null; then
      kill "$PROBE_PID" 2>/dev/null || true
      wait "$PROBE_PID" 2>/dev/null || true
    fi
    ssh -o BatchMode=yes -o ConnectTimeout=5 "$NODE1_SSH" \
      "sudo -n pkill -f 'burst_sender\.py|multi_attack_gen\.py|paced_gen\.py|traffic_v2.*probe-loop' 2>/dev/null || true" \
      >/dev/null 2>&1 || true
    echo "[Cleanup] Done. lapisd.service & lapis-webui.service remain active."
  fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

echo "========================================================================"
echo "  LAPIS 10-Minute Live Demo (Two-Tier Rule + Spoofed/Non-Spoofed/WireMax)"
echo "  Target VIP : $VIP_V4  |  Gateway : $GW_IP  |  Generator : $NODE1_SSH"
echo "  Policy     : two-tier + macro=r-plus + mode=$LAPIS_MODE"
echo "  WebUI      : tetap aktif sepanjang demo (tidak restart lapisd.service)"
echo "========================================================================"

# ------------------------------------------------------------------------------
# Pre-flight & Live Policy Configuration (without restarting lapisd.service)
# ------------------------------------------------------------------------------
if [[ "$DRY_RUN" -eq 0 ]]; then
  if ! systemctl is-active --quiet lapisd.service; then
    echo "[Setup] Starting lapisd.service..."
    sudo -n systemctl start lapisd.service
    sleep 2
  fi
  if ! systemctl is-active --quiet lapis-webui.service; then
    echo "[Setup] Starting lapis-webui.service..."
    sudo -n systemctl start lapis-webui.service
  fi
  if [[ "$NO_CONFIG" -eq 0 ]]; then
    echo "[Setup] Configuring live LAPIS -> two-tier, macro=r-plus, mode=$LAPIS_MODE, active probe=1000ms..."
    sudo -n lapisctl ddos detection-mode two-tier
    sudo -n lapisctl ddos macro-engine r-plus
    sudo -n lapisctl ddos mode "$LAPIS_MODE"
    sudo -n lapisctl ddos rebaseline
    COMMIT_OUT="$(sudo -n lapisctl tx commit --persist)"
    echo "[Setup] $COMMIT_OUT"
    PERSIST_ID="$(echo "$COMMIT_OUT" | sed -n 's/.*persist_id=\([^[:space:]]*\).*/\1/p')"
    sleep 2
    if [[ -n "$PERSIST_ID" ]]; then
      sudo -n lapisctl tx confirm --persist-id "$PERSIST_ID" || true
    else
      sudo -n lapisctl tx confirm || true
    fi
    sudo -n lapisctl net probe enable --interval 1000 --timeout 1000 || true
  fi
  echo "[Status] $(sudo -n lapisctl inspect status)"
  # Make sure no stale generators remain on node1
  ssh -o BatchMode=yes -o ConnectTimeout=5 "$NODE1_SSH" \
    "sudo -n pkill -f 'burst_sender\.py|multi_attack_gen\.py|paced_gen\.py|traffic_v2.*probe-loop' 2>/dev/null || true" \
    >/dev/null 2>&1 || true
else
  echo "[DRY-RUN] Would configure: lapisctl ddos detection-mode two-tier / macro-engine r-plus / mode $LAPIS_MODE / rebaseline / tx commit / net probe enable"
fi

DEMO_T0="$(date +%s)"

# ------------------------------------------------------------------------------
# Continuous 600s Background Benign Probe Loop (6 services, 1 Hz)
# Keeps Passive eBPF RTT & Active Probe Heatmap alive throughout all 10 minutes
# ------------------------------------------------------------------------------
PROBE_CMD="cd /home/fxz/lapis && python3 -m experiments.benchmarks.campaign_v2.traffic_v2 \
  --mode probe-loop --families ipv4 --duration-s 600 --interval-s 1.0 \
  --seed $((SEED_BASE + 1)) --ssh-user fxz --ssh-key /home/fxz/.ssh/xdp_lab_ed25519 \
  --known-hosts /home/fxz/.ssh/known_hosts --src-v4 198.18.10.10 \
  --out /tmp/lapis_demo_10m_probe.json"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "  [DRY-RUN bg node1 600s] $PROBE_CMD"
else
  ssh -o BatchMode=yes "$NODE1_SSH" "$PROBE_CMD" >/tmp/lapis_demo_10m_probe.log 2>&1 &
  PROBE_PID=$!
  echo "[Background] Continuous 600s benign 6-service probe-loop started (PID=$PROBE_PID)"
fi

# ------------------------------------------------------------------------------
# FASE 1 + 2 (00:00 -> 01:45, 105s):
#   - 60s Benign Warmup (Macro + Micro LODA baseline learning -> ML Engine Ready)
#   - 45s Benign Flash Crowd (500 -> 2500 pps sah, membuktikan Anti-FP)
# ------------------------------------------------------------------------------
banner "FASE 1 & 2 (105s)" "Benign Warmup (60s) -> Benign Flash Crowd (45s)" \
  "00:00-01:00 Macro & Micro belajar baseline bersih (ML Engine: Ready) | 01:00-01:45 Flash Crowd sah 5x (Anti-FP, 0% drop)"
run_node1 "cd /home/fxz/lapis && sudo -n env LAPIS_PROTECTED_IP=$VIP_V4 LAPIS_GATEWAY_IP=$GW_IP \
  python3 experiments/testbed/node1/paced_gen.py \
  --regime flash_crowd --pps 500 --peak-pps 2500 --l3-rate 4000 \
  --warmup-s 60 --sustain-s 45 --recovery-s 0 \
  --dst-ip $VIP_V4 --seed $((SEED_BASE + 2)) --isolated-confirmed"

# ------------------------------------------------------------------------------
# FASE 3 (01:45 -> 02:45, 60s):
#   Multi-Vector SPOOFED + Evasion (ARP + ICMP + TCP SYN/evasion + UDP + DNS amp)
#   Auto-morphing setiap 5-10 detik
# ------------------------------------------------------------------------------
banner "FASE 3 (60s)" "Multi-Vector SPOOFED + Evasion (5 Protokol, Morphing 5-10s)" \
  "disjoint random IPs | ARP + ICMP + TCP SYN/Evasion + UDP + DNS Amp @ 15,000 pps"
run_node1 "cd /home/fxz/lapis && sudo -n env LAPIS_PROTECTED_IP=$VIP_V4 LAPIS_GATEWAY_IP=$GW_IP \
  python3 experiments/testbed/node1/multi_attack_gen.py \
  --dst-ip $VIP_V4 --ip-mode disjoint --pps 15000 --seconds 60 \
  --morph-min-s 5 --morph-max-s 10 --dns-direct --include-evasion \
  --seed $((SEED_BASE + 3)) --isolated-confirmed"

# ------------------------------------------------------------------------------
# FASE 4 (02:45 -> 03:45, 60s):
#   WIRE-MAX Unthrottled SYN + UDP Mix (SPOOFED)
# ------------------------------------------------------------------------------
banner "FASE 4 (60s)" "WIRE-MAX Unthrottled SYN+UDP Mix (SPOOFED)" \
  "pps=0 (unthrottled wire-max) | disjoint spoofed IPs | puncak kapasitas XDP Native"
run_node1 "cd /home/fxz/lapis && sudo -n env LAPIS_PROTECTED_IP=$VIP_V4 LAPIS_GATEWAY_IP=$GW_IP \
  python3 experiments/testbed/node1/burst_sender.py \
  --profile mix --ip-mode disjoint --pps 0 --seconds 60 \
  --seed $((SEED_BASE + 4)) --isolated-confirmed"

# ------------------------------------------------------------------------------
# FASE 5 (03:45 -> 04:15, 30s):
#   Recovery Pause #1 (Benign Only)
# ------------------------------------------------------------------------------
banner "FASE 5 (30s)" "Recovery Pause #1 (Benign Only)" \
  "Serangan berhenti -> amati asymmetric hysteresis kembali ke NORMAL & heatmap tenang"
if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "  [DRY-RUN] sleep 30"
else
  sleep 30
fi

# ------------------------------------------------------------------------------
# FASE 6 (04:15 -> 05:15, 60s):
#   Multi-Vector NON-SPOOFED / Shared-Subnet (CGNAT) + Evasion
# ------------------------------------------------------------------------------
banner "FASE 6 (60s)" "Multi-Vector NON-SPOOFED / Shared-Subnet (CGNAT)" \
  "shared24 subnet (tanpa spoofing acak) | Two-Tier Macro + Micro memisahkan sumber jahat vs benign"
run_node1 "cd /home/fxz/lapis && sudo -n env LAPIS_PROTECTED_IP=$VIP_V4 LAPIS_GATEWAY_IP=$GW_IP \
  python3 experiments/testbed/node1/multi_attack_gen.py \
  --dst-ip $VIP_V4 --ip-mode shared24 --pps 15000 --seconds 60 \
  --morph-min-s 5 --morph-max-s 10 --dns-direct --include-evasion \
  --seed $((SEED_BASE + 6)) --isolated-confirmed"

# ------------------------------------------------------------------------------
# FASE 7 (05:15 -> 06:15, 60s):
#   WIRE-MAX NON-SPOOFED SYN Flood
# ------------------------------------------------------------------------------
banner "FASE 7 (60s)" "WIRE-MAX NON-SPOOFED SYN Flood" \
  "pps=0 (unthrottled wire-max) | shared24 non-spoofed SYN | Micro probation/block + SYN gate"
run_node1 "cd /home/fxz/lapis && sudo -n env LAPIS_PROTECTED_IP=$VIP_V4 LAPIS_GATEWAY_IP=$GW_IP \
  python3 experiments/testbed/node1/burst_sender.py \
  --profile syn --ip-mode shared24 --pps 0 --seconds 60 \
  --seed $((SEED_BASE + 7)) --isolated-confirmed"

# ------------------------------------------------------------------------------
# FASE 8 (06:15 -> 07:15, 60s):
#   Evasive Attacks: Low-and-Slow Ramp (30s) + Pulsing On-Off Evasion (30s)
# ------------------------------------------------------------------------------
banner "FASE 8A (30s)" "Low-and-Slow Ramp Attack" \
  "Kenaikan laju bertahap 500 -> 1500 pps untuk menguji CUSUM slow-drift detection"
run_node1 "cd /home/fxz/lapis && sudo -n env LAPIS_PROTECTED_IP=$VIP_V4 LAPIS_GATEWAY_IP=$GW_IP \
  python3 experiments/testbed/node1/paced_gen.py \
  --regime low_and_slow_ramp --pps 500 --peak-pps 1500 --l3-rate 1000 \
  --warmup-s 5 --sustain-s 25 --recovery-s 0 \
  --dst-ip $VIP_V4 --seed $((SEED_BASE + 8)) --isolated-confirmed"

banner "FASE 8B (30s)" "Pulsing On-Off Evasion Attack" \
  "Serangan berdenyut on/off untuk menguji ketahanan terhadap evasion reset"
run_node1 "cd /home/fxz/lapis && sudo -n env LAPIS_PROTECTED_IP=$VIP_V4 LAPIS_GATEWAY_IP=$GW_IP \
  python3 experiments/testbed/node1/paced_gen.py \
  --regime pulsing_on_off_evasion --pps 500 --peak-pps 1500 --l3-rate 1000 \
  --warmup-s 5 --sustain-s 25 --recovery-s 0 \
  --dst-ip $VIP_V4 --seed $((SEED_BASE + 9)) --isolated-confirmed"

# ------------------------------------------------------------------------------
# FASE 9 (07:15 -> 08:45, 90s):
#   GRAND FINALE — Full 5-Vector WIRE-MAX Spoofed + Morphing (90s)
# ------------------------------------------------------------------------------
banner "FASE 9 (90s)" "GRAND FINALE — Full 5-Vector WIRE-MAX Spoofed + Morphing" \
  "pps=0 (unthrottled wire-max) | ARP+ICMP+TCP/SYN/Evasion+UDP+DNS Amp gonta-ganti tiap 5-10s"
run_node1 "cd /home/fxz/lapis && sudo -n env LAPIS_PROTECTED_IP=$VIP_V4 LAPIS_GATEWAY_IP=$GW_IP \
  python3 experiments/testbed/node1/multi_attack_gen.py \
  --dst-ip $VIP_V4 --ip-mode disjoint --pps 0 --seconds 90 \
  --morph-min-s 5 --morph-max-s 10 --dns-direct --include-evasion \
  --seed $((SEED_BASE + 10)) --isolated-confirmed"

# ------------------------------------------------------------------------------
# FASE 10 (08:45 -> 10:00, 75s):
#   Final Recovery + Benign Cron Size Shift (35s) + Cooldown (40s)
# ------------------------------------------------------------------------------
banner "FASE 10 (75s)" "Final Recovery + Benign Cron Size Shift (35s) + Cooldown (40s)" \
  "Pergeseran ukuran paket backup sah (Anti-FP) lalu kembali tenang 100% NORMAL"
run_node1 "cd /home/fxz/lapis && sudo -n env LAPIS_PROTECTED_IP=$VIP_V4 LAPIS_GATEWAY_IP=$GW_IP \
  python3 experiments/testbed/node1/paced_gen.py \
  --regime legitimate_cron_size_shift --pps 500 --peak-pps 500 --l3-rate 4000 \
  --warmup-s 10 --sustain-s 25 --recovery-s 0 \
  --dst-ip $VIP_V4 --seed $((SEED_BASE + 11)) --isolated-confirmed"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "  [DRY-RUN] sleep 40 (wait for 600s probe-loop finish)"
else
  echo "  [Cooldown] Benign-only recovery (40s)..."
  sleep 40
  if [[ -n "$PROBE_PID" ]]; then
    wait "$PROBE_PID" 2>/dev/null || true
    PROBE_PID=""
  fi
  echo ""
  echo "=== Benign Probe Summary (node1) ==="
  ssh -o BatchMode=yes "$NODE1_SSH" "python3 -c 'import json; d=json.load(open(\"/tmp/lapis_demo_10m_probe.json\")); print({k: v for k, v in d.items() if k != \"samples\"})' 2>/dev/null || tail -n 10 /tmp/lapis_demo_10m_probe.json" || true
  echo "=== Final LAPIS Status ==="
  sudo -n lapisctl inspect status || true
fi

echo ""
echo "[$(elapsed_mmss) / 10:00] DEMO 10 MENIT SELESAI!"

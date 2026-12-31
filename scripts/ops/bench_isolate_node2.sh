#!/usr/bin/env bash
# Isolate node2 (DUT) for deterministic benchmark execution (Audit-B B09).
# Usage:
#   scripts/ops/bench_isolate_node2.sh enter  [--max-cpu-busy 10] [--wait-sec 20]
#   scripts/ops/bench_isolate_node2.sh exit
#   scripts/ops/bench_isolate_node2.sh status [--max-cpu-busy 10]
set -euo pipefail

STATE_FILE="${LAPIS_ISOLATE_STATE_FILE:-/run/lapis-bench-isolate.state}"
MAX_CPU_BUSY_DEFAULT="${LAPIS_ISOLATE_MAX_CPU_BUSY:-10.0}"
WAIT_SEC_DEFAULT="${LAPIS_ISOLATE_WAIT_SEC:-20}"

# Non-benchmark background services on node2 that consume CPU, disk I/O, or RAM.
# Never includes ssh, tailscaled, systemd-networkd/resolved/timesyncd, chrony, dbus, or qemu-guest-agent.
CANDIDATE_SERVICES=(
  clickhouse-server.service
  grafana-server.service
  prometheus.service
  prometheus-node-exporter.service
  mongod.service
  fastnetmon.service
  fastnetmon_web_api.service
  gobgp.service
  traffic_db.service
  lapis-exporter.service
  lapis-webui.service
  lapis-browser-ssh.service
  lapis-browser-ssh-embed.service
  cloudflared.service
  unattended-upgrades.service
  fwupd.service
  cron.service
)

usage() {
  cat <<'EOF'
Usage: bench_isolate_node2.sh <enter|exit|status> [options]

Commands:
  enter   Stop active non-benchmark background services on node2, record them in
          /run/lapis-bench-isolate.state, and verify idle CPU busy <= threshold
          and zero swap thrashing (si=0, so=0).
  exit    Restore services previously stopped by 'enter' and remove state file.
  status  Show isolation state, running candidate services, CPU busy/idle, and swap activity.

Options:
  --max-cpu-busy PCT   Maximum allowed background CPU busy % (default: 10.0)
  --wait-sec SEC       Max seconds to wait for CPU/IO to settle on enter (default: 20)
EOF
}

sample_metrics() {
  # Sample /proc/stat over 2 seconds and vmstat over 1 second (2 samples, take 2nd).
  local u1 n1 s1 i1 w1 ir1 si1 st1 u2 n2 s2 i2 w2 ir2 si2 st2
  read -r _ u1 n1 s1 i1 w1 ir1 si1 st1 _ < /proc/stat
  local vm_line
  vm_line=$(vmstat 1 2 | tail -n 1)
  sleep 1
  read -r _ u2 n2 s2 i2 w2 ir2 si2 st2 _ < /proc/stat

  local t1=$((u1 + n1 + s1 + i1 + w1 + ir1 + si1 + st1))
  local t2=$((u2 + n2 + s2 + i2 + w2 + ir2 + si2 + st2))
  local dt=$((t2 - t1))
  local di=$((i2 - i1))
  local dw=$((w2 - w1))
  local dst=$((st2 - st1))

  local cpu_busy cpu_idle iowait steal
  read -r cpu_busy cpu_idle iowait steal < <(
    awk -v dt="$dt" -v di="$di" -v dw="$dw" -v dst="$dst" 'BEGIN {
      if (dt > 0) {
        printf "%.2f %.2f %.2f %.2f\n", 100*(dt-di)/dt, 100*di/dt, 100*dw/dt, 100*dst/dt
      } else {
        printf "0.00 100.00 0.00 0.00\n"
      }
    }'
  )

  local vm_si vm_so vm_wa
  read -r vm_si vm_so vm_wa < <(awk '{print $7, $8, $16}' <<<"$vm_line")
  local swap_used_mb mem_avail_mb
  swap_used_mb=$(free -m | awk '/^Swap:/{print $3}')
  mem_avail_mb=$(free -m | awk '/^Mem:/{print $7}')

  printf '%s %s %s %s %s %s %s %s %s\n' \
    "$cpu_busy" "$cpu_idle" "$iowait" "$steal" "$vm_si" "$vm_so" "$vm_wa" "$swap_used_mb" "$mem_avail_mb"
}

check_threshold() {
  local cpu_busy="$1"
  local max_busy="$2"
  local vm_si="$3"
  local vm_so="$4"
  awk -v b="$cpu_busy" -v m="$max_busy" -v si="$vm_si" -v so="$vm_so" 'BEGIN {
    exit !((b + 0.0) <= (m + 0.0) && (si + 0) == 0 && (so + 0) == 0)
  }'
}

cmd_status() {
  local max_busy="$1"
  local isolated="false"
  local saved_count=0
  if [[ -f "$STATE_FILE" ]]; then
    isolated="true"
    saved_count=$(grep -c '\.service$' "$STATE_FILE" || true)
  fi

  local still_active=()
  for svc in "${CANDIDATE_SERVICES[@]}"; do
    if systemctl is-active --quiet "$svc" 2>/dev/null; then
      still_active+=("$svc")
    fi
  done

  local cpu_busy cpu_idle iowait steal vm_si vm_so vm_wa swap_used_mb mem_avail_mb
  read -r cpu_busy cpu_idle iowait steal vm_si vm_so vm_wa swap_used_mb mem_avail_mb < <(sample_metrics)

  local ok="false"
  if check_threshold "$cpu_busy" "$max_busy" "$vm_si" "$vm_so"; then
    ok="true"
  fi

  echo "isolated=${isolated} saved_services=${saved_count} active_candidates=${#still_active[@]}"
  if (( ${#still_active[@]} > 0 )); then
    echo "running_candidates=${still_active[*]}"
  fi
  echo "cpu_busy_pct=${cpu_busy} cpu_idle_pct=${cpu_idle} iowait_pct=${iowait} steal_pct=${steal}"
  echo "swap_si=${vm_si} swap_so=${vm_so} vmstat_wa=${vm_wa} swap_used_mb=${swap_used_mb} mem_avail_mb=${mem_avail_mb}"
  echo "threshold_max_cpu_busy_pct=${max_busy} quiescence_ready=${ok}"
}

cmd_enter() {
  local max_busy="$1"
  local wait_sec="$2"

  sudo -n true || { echo "ERROR: passwordless sudo (-n) is required" >&2; exit 1; }

  local to_stop=()
  for svc in "${CANDIDATE_SERVICES[@]}"; do
    if systemctl is-active --quiet "$svc" 2>/dev/null; then
      to_stop+=("$svc")
    fi
  done

  if (( ${#to_stop[@]} > 0 )); then
    # Append newly stopped services to state file (idempotent across repeated enters).
    local tmp_state
    tmp_state=$(mktemp)
    if [[ -f "$STATE_FILE" ]]; then
      cat "$STATE_FILE" > "$tmp_state"
    fi
    printf '%s\n' "${to_stop[@]}" >> "$tmp_state"
    sort -u "$tmp_state" | sudo -n tee "$STATE_FILE" >/dev/null
    rm -f "$tmp_state"

    echo "Stopping ${#to_stop[@]} non-benchmark services: ${to_stop[*]}"
    sudo -n systemctl stop "${to_stop[@]}"
  else
    if [[ ! -f "$STATE_FILE" ]]; then
      sudo -n touch "$STATE_FILE"
    fi
    echo "No active non-benchmark candidate services to stop."
  fi

  # Wait for disk flush and background CPU/IO to settle.
  local deadline=$((SECONDS + wait_sec))
  local cpu_busy cpu_idle iowait steal vm_si vm_so vm_wa swap_used_mb mem_avail_mb
  while true; do
    read -r cpu_busy cpu_idle iowait steal vm_si vm_so vm_wa swap_used_mb mem_avail_mb < <(sample_metrics)
    if check_threshold "$cpu_busy" "$max_busy" "$vm_si" "$vm_so"; then
      echo "ISOLATION_OK cpu_busy_pct=${cpu_busy} (<= ${max_busy}%) cpu_idle_pct=${cpu_idle} iowait_pct=${iowait} steal_pct=${steal} swap_si=${vm_si} swap_so=${vm_so} swap_used_mb=${swap_used_mb} mem_avail_mb=${mem_avail_mb}"
      return 0
    fi
    if (( SECONDS >= deadline )); then
      echo "ISOLATION_WARN cpu_busy_pct=${cpu_busy} (target <= ${max_busy}%) cpu_idle_pct=${cpu_idle} iowait_pct=${iowait} steal_pct=${steal} swap_si=${vm_si} swap_so=${vm_so} swap_used_mb=${swap_used_mb} mem_avail_mb=${mem_avail_mb}" >&2
      ps -eo pid,pcpu,pmem,comm --sort=-pcpu | head -n 10 >&2
      return 1
    fi
    sleep 2
  done
}

cmd_exit() {
  sudo -n true || { echo "ERROR: passwordless sudo (-n) is required" >&2; exit 1; }

  if [[ ! -f "$STATE_FILE" ]]; then
    echo "Isolation state file not found (${STATE_FILE}); nothing to restore."
    return 0
  fi

  local to_start=()
  while IFS= read -r svc; do
    [[ -n "$svc" ]] && to_start+=("$svc")
  done < "$STATE_FILE"

  if (( ${#to_start[@]} > 0 )); then
    echo "Restoring ${#to_start[@]} services: ${to_start[*]}"
    sudo -n systemctl start "${to_start[@]}"
  else
    echo "No services recorded in state file."
  fi

  sudo -n rm -f "$STATE_FILE"
  echo "ISOLATION_EXITED"
}

main() {
  if (( $# < 1 )); then
    usage >&2
    exit 2
  fi
  local cmd="$1"
  shift

  local max_busy="$MAX_CPU_BUSY_DEFAULT"
  local wait_sec="$WAIT_SEC_DEFAULT"
  while (( $# > 0 )); do
    case "$1" in
      --max-cpu-busy)
        max_busy="${2:?missing value for --max-cpu-busy}"
        shift 2
        ;;
      --wait-sec)
        wait_sec="${2:?missing value for --wait-sec}"
        shift 2
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        echo "Unknown option: $1" >&2
        usage >&2
        exit 2
        ;;
    esac
  done

  case "$cmd" in
    enter)  cmd_enter "$max_busy" "$wait_sec" ;;
    exit)   cmd_exit ;;
    status) cmd_status "$max_busy" ;;
    -h|--help) usage ;;
    *)
      echo "Unknown command: $cmd" >&2
      usage >&2
      exit 2
      ;;
  esac
}

main "$@"

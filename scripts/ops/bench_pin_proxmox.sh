#!/usr/bin/env bash
# Safely pin KVM hypervisor vCPU threads vs vhost/IO/host daemons (WP-0A / R4-D1).
# Strictly scoped ONLY to the 3 benchmark QEMU VMs (/proc/$pid/task/* + vhost-$pid)
# and hypervisor web/stat daemons — never touches systemd, sshd, shells, or generic kworkers.
#
# Usage on hypervisor host (e.g., root@192.0.2.1, RFC 5737 documentation address):
#   bash bench_pin_proxmox.sh apply
#   bash bench_pin_proxmox.sh status
#   bash bench_pin_proxmox.sh reset
#
# Example 4-core hypervisor allocation (RFC 9411 §5):
#   pCPU 0 : PVE management daemons + benchmark VM vhost/QEMU-IO threads
#   pCPU 1 : VM 101 (node1-attacker) CPU 0/KVM
#   pCPU 2 : VM 102 (node2-nips / DUT) CPU 0/KVM
#   pCPU 3 : VM 103 (node3-server / Target) CPU 0/KVM
set -euo pipefail

VM_N1="${LAPIS_PVE_VM_N1:-101}"
VM_N2="${LAPIS_PVE_VM_N2:-102}"
VM_N3="${LAPIS_PVE_VM_N3:-103}"
ALL_CPUS="0-$(($(nproc) - 1))"

vm_pid() {
  local vmid="$1"
  local pid
  pid=$(cat "/run/qemu-server/${vmid}.pid" 2>/dev/null || true)
  if [[ -n "$pid" && -d "/proc/$pid" && "$(cat "/proc/${pid}/comm" 2>/dev/null || true)" == "kvm" ]]; then
    echo "$pid"
  fi
}

set_vm_cgroup_cpus() {
  local pid="$1"
  local cpus="$2"
  local rel
  rel=$(awk -F: '$1 == "0" {print $3}' "/proc/${pid}/cgroup" 2>/dev/null || true)
  if [[ -n "$rel" && -w "/sys/fs/cgroup${rel}/cpuset.cpus" ]]; then
    echo "$cpus" > "/sys/fs/cgroup${rel}/cpuset.cpus" 2>/dev/null || true
  fi
}

pin_vm_threads() {
  local vmid="$1"
  local vcpu_pcpu="$2"
  local pid
  pid=$(vm_pid "$vmid")
  if [[ -z "$pid" ]]; then
    echo "WARN: VM ${vmid} not running"
    return 0
  fi

  set_vm_cgroup_cpus "$pid" "0,${vcpu_pcpu}"

  local vcpu_pinned=0
  local io_pinned=0
  local vhost_pinned=0

  # Strictly iterate ONLY this VM's /proc/$pid/task/* (never `ps -e`!).
  for tdir in "/proc/${pid}/task"/*; do
    [[ -d "$tdir" ]] || continue
    local tid="${tdir##*/}"
    local comm
    comm=$(cat "${tdir}/comm" 2>/dev/null || true)
    if [[ "$comm" == CPU* ]]; then
      taskset -pc "$vcpu_pcpu" "$tid" >/dev/null 2>&1 && vcpu_pinned=$((vcpu_pinned + 1)) || true
    else
      taskset -pc 0 "$tid" >/dev/null 2>&1 && io_pinned=$((io_pinned + 1)) || true
    fi
  done

  # Pin ONLY this VM's kernel vhost-<pid> and kvm-pit/<pid> threads to pCPU 0.
  for ktid in $(pgrep -x "vhost-${pid}" 2>/dev/null || true) $(pgrep -x "kvm-pit/${pid}" 2>/dev/null || true); do
    taskset -pc 0 "$ktid" >/dev/null 2>&1 && vhost_pinned=$((vhost_pinned + 1)) || true
  done

  echo "VM ${vmid} (pid=${pid}): vCPU->pCPU ${vcpu_pcpu} (${vcpu_pinned}), qemu-io->pCPU 0 (${io_pinned}), vhost/pit->pCPU 0 (${vhost_pinned})"
}

pin_pve_daemons() {
  local target_cpus="$1"
  local count=0
  for proc in pveproxy pvedaemon pvestatd spiceproxy pve-firewall pve-ha-lrm pve-ha-crm; do
    for pid in $(pgrep -x "$proc" 2>/dev/null || true); do
      taskset -apc "$target_cpus" "$pid" >/dev/null 2>&1 && count=$((count + 1)) || true
    done
  done
  echo "Set affinity=${target_cpus} on ${count} PVE daemon PIDs"
}

cmd_apply() {
  sysctl -qw vm.swappiness=1
  pin_pve_daemons "0"
  pin_vm_threads "$VM_N1" 1
  pin_vm_threads "$VM_N2" 2
  pin_vm_threads "$VM_N3" 3
  echo "=== HOST MEM/SWAP ==="
  free -m
}

cmd_reset() {
  pin_pve_daemons "$ALL_CPUS"
  for vmid in "$VM_N1" "$VM_N2" "$VM_N3"; do
    local pid
    pid=$(vm_pid "$vmid")
    [[ -n "$pid" ]] || continue
    set_vm_cgroup_cpus "$pid" "$ALL_CPUS"
    taskset -apc "$ALL_CPUS" "$pid" >/dev/null 2>&1 || true
    for ktid in $(pgrep -x "vhost-${pid}" 2>/dev/null || true) $(pgrep -x "kvm-pit/${pid}" 2>/dev/null || true); do
      taskset -pc "$ALL_CPUS" "$ktid" >/dev/null 2>&1 || true
    done
  done
  echo "Reset affinity=${ALL_CPUS} for VMs ${VM_N1},${VM_N2},${VM_N3} and PVE daemons"
}

cmd_status() {
  echo "=== HOST MEM/SWAP & SWAPPINESS ==="
  free -m
  echo "vm.swappiness=$(sysctl -n vm.swappiness)"
  echo "=== VM THREAD PLACEMENT ==="
  for pair in "${VM_N1}:1" "${VM_N2}:2" "${VM_N3}:3"; do
    local vmid="${pair%%:*}"
    local pid
    pid=$(vm_pid "$vmid")
    if [[ -n "$pid" ]]; then
      local rel cg_val
      rel=$(awk -F: '$1 == "0" {print $3}' "/proc/${pid}/cgroup" 2>/dev/null || true)
      cg_val=$(cat "/sys/fs/cgroup${rel}/cpuset.cpus" 2>/dev/null || echo "n/a")
      echo "--- VM ${vmid} (pid=${pid}, cgroup_cpuset=${cg_val}) ---"
      for tdir in "/proc/${pid}/task"/*; do
        [[ -d "$tdir" ]] || continue
        local tid="${tdir##*/}"
        local comm
        comm=$(cat "${tdir}/comm" 2>/dev/null || true)
        if [[ "$comm" == CPU* || "$tid" == "$pid" ]]; then
          printf "  tid=%-6s psr=%-2s comm=%-16s %s\n" \
            "$tid" "$(ps -o psr= -p "$tid" | tr -d ' ')" "$comm" "$(taskset -pc "$tid" 2>/dev/null | sed 's/.*: /mask=/')"
        fi
      done
      for ktid in $(pgrep -x "vhost-${pid}" 2>/dev/null || true); do
        printf "  tid=%-6s psr=%-2s comm=%-16s %s\n" \
          "$ktid" "$(ps -o psr= -p "$ktid" | tr -d ' ')" "$(cat "/proc/${ktid}/comm" 2>/dev/null)" "$(taskset -pc "$ktid" 2>/dev/null | sed 's/.*: /mask=/')"
      done
    fi
  done
}

case "${1:-status}" in
  apply)  cmd_apply ;;
  reset)  cmd_reset ;;
  status) cmd_status ;;
  *) echo "Usage: $0 <apply|status|reset>" >&2; exit 2 ;;
esac

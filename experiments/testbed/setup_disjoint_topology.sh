#!/usr/bin/env bash
# Idempotent setup & health-check for the LAPIS 3-VM Disjoint-/24 (RFC 6890 / RFC 2544) topology
# and 4 controlled DNS reflectors (ddr0h..ddr3h, 198.18.0.{2,6,10,14}) on Node 1.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
export LAPIS_REPO_ROOT="${LAPIS_REPO_ROOT:-$REPO_ROOT}"
# shellcheck source=/dev/null
source "${SCRIPT_DIR}/config.env"

CHECK_ONLY=0
SYNC_NODE3_SERVICE=1
for arg in "$@"; do
    case "$arg" in
        --check-only) CHECK_ONLY=1 ;;
        --no-sync-node3) SYNC_NODE3_SERVICE=0 ;;
        -h|--help)
            echo "Usage: $0 [--check-only] [--no-sync-node3]"
            exit 0
            ;;
        *)
            echo "Unknown argument: $arg" >&2
            exit 2
            ;;
    esac
done

SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=5)
DISJOINT_CIDR="198.18.0.0/15"
REF_IPS=(198.18.0.2 198.18.0.6 198.18.0.10 198.18.0.14)

echo "== [1/4] Node 2 (local): route ${DISJOINT_CIDR}, ip_forward=1, rp_filter=0 =="
if [ "$CHECK_ONLY" -eq 0 ]; then
    sudo -n ip route replace "${DISJOINT_CIDR}" via "${LAPIS_NODE1_OUTBOUND_IP}" dev "${LAPIS_NODE2_OUTSIDE_IF}"
    sudo -n sysctl -qw net.ipv4.ip_forward=1
    sudo -n sysctl -qw net.ipv4.conf.all.rp_filter=0
    sudo -n sysctl -qw "net.ipv4.conf.${LAPIS_NODE2_OUTSIDE_IF}.rp_filter=0"
    sudo -n sysctl -qw "net.ipv4.conf.${LAPIS_NODE2_INSIDE_IF}.rp_filter=0"
fi
ip route show "${DISJOINT_CIDR}" | grep -q "via ${LAPIS_NODE1_OUTBOUND_IP} dev ${LAPIS_NODE2_OUTSIDE_IF}" || {
    echo "FAIL: Node 2 missing route ${DISJOINT_CIDR} via ${LAPIS_NODE1_OUTBOUND_IP} dev ${LAPIS_NODE2_OUTSIDE_IF}" >&2
    exit 1
}
for k in net.ipv4.ip_forward net.ipv4.conf.all.rp_filter "net.ipv4.conf.${LAPIS_NODE2_OUTSIDE_IF}.rp_filter" "net.ipv4.conf.${LAPIS_NODE2_INSIDE_IF}.rp_filter"; do
    val="$(sysctl -n "$k")"
    if [ "$k" = "net.ipv4.ip_forward" ] && [ "$val" != "1" ]; then
        echo "FAIL: Node 2 $k=$val (expected 1)" >&2; exit 1
    fi
    if [ "$k" != "net.ipv4.ip_forward" ] && [ "$val" != "0" ]; then
        echo "FAIL: Node 2 $k=$val (expected 0)" >&2; exit 1
    fi
done
echo "OK: Node 2 route & sysctls verified."

echo "== [2/4] Node 3 (${LAPIS_NODE3_SSH}): route ${DISJOINT_CIDR}, rp_filter & node3_service =="
N3_ROUTE_OK="$(ssh "${SSH_OPTS[@]}" "${LAPIS_NODE3_SSH}" "ip route show ${DISJOINT_CIDR}" 2>/dev/null || true)"
if ! echo "$N3_ROUTE_OK" | grep -q "via ${LAPIS_NODE2_INSIDE_IP} dev ${LAPIS_NODE3_IFACE}"; then
    if [ "$CHECK_ONLY" -eq 0 ]; then
        if ssh "${SSH_OPTS[@]}" "${LAPIS_NODE3_SSH}" "sudo -n ip route replace ${DISJOINT_CIDR} via ${LAPIS_NODE2_INSIDE_IP} dev ${LAPIS_NODE3_IFACE}" 2>/dev/null; then
            N3_ROUTE_OK="$(ssh "${SSH_OPTS[@]}" "${LAPIS_NODE3_SSH}" "ip route show ${DISJOINT_CIDR}")"
        else
            echo "FAIL: Node 3 missing route ${DISJOINT_CIDR} via ${LAPIS_NODE2_INSIDE_IP} dev ${LAPIS_NODE3_IFACE} and sudo -n ip route unavailable" >&2
            exit 1
        fi
    else
        echo "FAIL: Node 3 missing route ${DISJOINT_CIDR}" >&2
        exit 1
    fi
fi
N3_RPF_ALL="$(ssh "${SSH_OPTS[@]}" "${LAPIS_NODE3_SSH}" "sysctl -n net.ipv4.conf.all.rp_filter")"
N3_RPF_IF="$(ssh "${SSH_OPTS[@]}" "${LAPIS_NODE3_SSH}" "sysctl -n net.ipv4.conf.${LAPIS_NODE3_IFACE}.rp_filter")"
if [ "$CHECK_ONLY" -eq 0 ] && { [ "$N3_RPF_ALL" != "0" ] || [ "$N3_RPF_IF" != "0" ]; }; then
    ssh "${SSH_OPTS[@]}" "${LAPIS_NODE3_SSH}" "sudo -n sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.${LAPIS_NODE3_IFACE}.rp_filter=0" 2>/dev/null || true
    N3_RPF_ALL="$(ssh "${SSH_OPTS[@]}" "${LAPIS_NODE3_SSH}" "sysctl -n net.ipv4.conf.all.rp_filter")"
    N3_RPF_IF="$(ssh "${SSH_OPTS[@]}" "${LAPIS_NODE3_SSH}" "sysctl -n net.ipv4.conf.${LAPIS_NODE3_IFACE}.rp_filter")"
fi
# Strict rp_filter=1 breaks asymmetric RFC 2544 paths; 0 (off) or 2 (loose RFC 3704 with 198.18.0.0/15 route) is safe.
if [ "$N3_RPF_ALL" = "1" ] || [ "$N3_RPF_IF" = "1" ]; then
    echo "FAIL: Node 3 has strict rp_filter=1 (all=${N3_RPF_ALL}, ${LAPIS_NODE3_IFACE}=${N3_RPF_IF})" >&2
    exit 1
fi
if [ "$CHECK_ONLY" -eq 0 ] && [ "$SYNC_NODE3_SERVICE" -eq 1 ]; then
    scp -q "${SSH_OPTS[@]}" "${REPO_ROOT}/experiments/testbed/node3/node3_service.py" "${LAPIS_NODE3_SSH}:${REPO_ROOT}/experiments/testbed/node3/node3_service.py"
    # Restart node3_service.py if state file is not world-readable (0644) or daemon is absent/outdated
    N3_STATE_MODE="$(ssh "${SSH_OPTS[@]}" "${LAPIS_NODE3_SSH}" "stat -c %a ${LAPIS_NODE3_STATE} 2>/dev/null || echo missing")"
    N3_CMDLINE="$(ssh "${SSH_OPTS[@]}" "${LAPIS_NODE3_SSH}" "pgrep -af 'node3_service.py.*--bind' | head -n 1 || true")"
    if [ -z "$N3_CMDLINE" ] || [ "$N3_STATE_MODE" != "644" ]; then
        N3_CERT_ARGS=""
        N3_LEGACY_CERT_DIR="${LAPIS_NODE3_LEGACY_CERT_DIR:-\$HOME/benign-lab-v2}"
        if ssh "${SSH_OPTS[@]}" "${LAPIS_NODE3_SSH}" "test -f ${N3_LEGACY_CERT_DIR}/cert.pem && test -f ${N3_LEGACY_CERT_DIR}/key.pem"; then
            N3_CERT_ARGS="--cert ${N3_LEGACY_CERT_DIR}/cert.pem --key ${N3_LEGACY_CERT_DIR}/key.pem"
        elif ssh "${SSH_OPTS[@]}" "${LAPIS_NODE3_SSH}" "test -f ${LAPIS_NODE3_CERT} && test -f ${LAPIS_NODE3_KEY}"; then
            N3_CERT_ARGS="--cert ${LAPIS_NODE3_CERT} --key ${LAPIS_NODE3_KEY}"
        fi
        ssh "${SSH_OPTS[@]}" "${LAPIS_NODE3_SSH}" \
            "sudo -n /usr/bin/python3 ${REPO_ROOT}/experiments/testbed/node3/node3_service.py --bind ${LAPIS_PROTECTED_IP} --state ${LAPIS_NODE3_STATE} ${N3_CERT_ARGS} --daemon"
        sleep 1.2
    fi
fi
N3_STATE_MODE="$(ssh "${SSH_OPTS[@]}" "${LAPIS_NODE3_SSH}" "stat -c %a ${LAPIS_NODE3_STATE} 2>/dev/null || echo missing")"
echo "OK: Node 3 route=${DISJOINT_CIDR}, rp_filter=(all=${N3_RPF_ALL}, ${LAPIS_NODE3_IFACE}=${N3_RPF_IF}), state=${LAPIS_NODE3_STATE} (mode=${N3_STATE_MODE})."

echo "== [3/4] Node 1 (${LAPIS_NODE1_SSH}): sysctls & 4 DNS reflectors (ddr0h..ddr3h) =="
if [ "$CHECK_ONLY" -eq 0 ]; then
    scp -q "${SSH_OPTS[@]}" "${REPO_ROOT}/experiments/testbed/node1/reflector.py" "${REPO_ROOT}/experiments/testbed/node1/reflector_lifecycle.py" "${LAPIS_NODE1_SSH}:${LAPIS_REMOTE_DIR}/"
    ssh "${SSH_OPTS[@]}" "${LAPIS_NODE1_SSH}" \
        "sudo -n sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.${LAPIS_NODE1_IFACE}.rp_filter=0"
fi
N1_REFS_UP="$(ssh "${SSH_OPTS[@]}" "${LAPIS_NODE1_SSH}" \
    "c=0; for i in 0 1 2 3; do ip link show dev ddr\${i}h >/dev/null 2>&1 && sudo -n ip netns pids lapis-ref-\${i} 2>/dev/null | grep -q '[0-9]' && c=\$((c+1)); done; echo \$c")"
if [ "$N1_REFS_UP" -ne 4 ]; then
    if [ "$CHECK_ONLY" -eq 1 ]; then
        echo "FAIL: Node 1 only ${N1_REFS_UP}/4 DNS reflectors active" >&2
        exit 1
    fi
    echo "Bringing up 4 DNS reflectors on Node 1 (currently ${N1_REFS_UP}/4)..."
    ssh "${SSH_OPTS[@]}" "${LAPIS_NODE1_SSH}" bash -s -- "${LAPIS_REMOTE_DIR}" "${LAPIS_LAB_ROOT}" <<'EOF'
set -euo pipefail
REMOTE_DIR="$1"
LAB_ROOT="$2"
# Clean up via owned lifecycle remove if journal exists for current boot, else archive stale-boot journal
if [ -f "${LAB_ROOT}/reflector-state/setup.json" ]; then
    sudo -n python3 "${REMOTE_DIR}/reflector.py" remove || {
        ts="$(date -u +%Y%m%dT%H%M%SZ)"
        sudo -n mv "${LAB_ROOT}/reflector-state/setup.json" "${LAB_ROOT}/reflector-state/setup.stale-${ts}.json"
    }
fi
# Ensure no leftover veth/netns/table-122 from stale boot before clean setup
for i in 0 1 2 3; do
    if ip netns list | awk '{print $1}' | grep -qx "lapis-ref-${i}"; then
        sudo -n ip netns pids "lapis-ref-${i}" 2>/dev/null | xargs -r sudo -n kill -TERM || true
        sleep 0.2
        sudo -n ip netns del "lapis-ref-${i}" || true
    fi
    sudo -n ip link del "ddr${i}h" 2>/dev/null || true
done
sudo -n ip -4 rule del pref 1122 2>/dev/null || true
sudo -n ip -4 route flush table 122 2>/dev/null || true
sudo -n python3 "${REMOTE_DIR}/reflector.py" setup
EOF
    sleep 1.0
fi
N1_REFS_UP="$(ssh "${SSH_OPTS[@]}" "${LAPIS_NODE1_SSH}" \
    "c=0; for i in 0 1 2 3; do ip link show dev ddr\${i}h >/dev/null 2>&1 && sudo -n ip netns pids lapis-ref-\${i} 2>/dev/null | grep -q '[0-9]' && c=\$((c+1)); done; echo \$c")"
if [ "$N1_REFS_UP" -ne 4 ]; then
    echo "FAIL: Expected 4/4 DNS reflectors on Node 1, found ${N1_REFS_UP}/4" >&2
    exit 1
fi
echo "OK: Node 1 4/4 DNS reflectors active (ddr0h..ddr3h)."

echo "== [4/4] End-to-End DNS Reflector Health Check (Node 3 -> Node 2 -> Node 1 reflectors) =="
ssh "${SSH_OPTS[@]}" "${LAPIS_NODE3_SSH}" python3 - <<PY
import socket, struct, sys

victim = "${LAPIS_PROTECTED_IP}"
refs = ["198.18.0.2", "198.18.0.6", "198.18.0.10", "198.18.0.14"]
zone = b"\x03web\x03amp\x03lab\x04test\x00"
ok = 0
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(2.0)
    s.bind((victim, 0))
    for i, rip in enumerate(refs):
        q = struct.pack("!6H", 0x4200 + i, 0x0100, 1, 0, 0, 1) + zone + struct.pack("!HH", 1, 1) + b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0)
        s.sendto(q, (rip, 53))
        data, peer = s.recvfrom(2048)
        if peer[0] == rip and len(data) >= 12 and struct.unpack_from("!H", data, 0)[0] == 0x4200 + i:
            ok += 1
            print(f"  reflector {rip}: OK ({len(data)}B reply)")
        else:
            print(f"  reflector {rip}: UNEXPECTED reply from {peer}", file=sys.stderr)
if ok != len(refs):
    sys.exit(f"FAIL: only {ok}/{len(refs)} DNS reflectors responded")
print(f"OK: {ok}/{len(refs)} DNS reflectors verified end-to-end.")
PY

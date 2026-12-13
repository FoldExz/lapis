#!/usr/bin/env bash
# ==============================================================================
# LAPIS Clean-Slate Dual-Stack Testbed Provisioner & Preflight (Blueprint §§3–4)
#
# Modes:
#   --mode inline-3vm   Provision 3-VM inline topology (node1 -> node2 -> node3)
#                       with VIP-bound dual-stack target services on node3 and
#                       OOB telemetry on 10.0.0.103. Runs full preflight check.
#   --mode host-2vm     Provision 2-VM host-shield topology (node1 -> node2:ens18)
#                       with ens20 DOWN, VIPs bound directly on node2:ens18 (NOT lo),
#                       target services local on node2 with OOB telemetry on 10.0.0.102.
#   --mode check        Read-only preflight verification of the active topology.
#   --mode teardown     Stop benchmark target services on both target hosts.
#
# Safety Invariants:
#   - NEVER touches OOB management interface ens19 (10.0.0.101..103) or sshd :22.
#   - NEVER binds target services on wildcards (0.0.0.0 / ::); binds strictly on
#     VIPs (198.18.20.10 & 2001:2:0:20::10) and mode-scoped OOB telemetry IP.
#   - Executes DUT (node2) operations locally without SSHing to 10.0.0.102.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
export LAPIS_REPO_ROOT="${LAPIS_REPO_ROOT:-${REPO_ROOT}}"

MODE="inline-3vm"
EXPECT_MODE=""
CONFIG_FILE="${SCRIPT_DIR}/config.env"
SKIP_INSTALL=0
ALIGN_LAPIS=1
COREDNS_VERSION="${COREDNS_VERSION:-1.11.3}"

usage() {
	cat <<'EOF'
Usage: setup_testbed_v2.sh [options]

Options:
  --mode <inline-3vm|host-2vm|check|teardown>   Execution mode (default: inline-3vm)
  --expect-mode <inline-3vm|host-2vm>  Expected topology during --mode check
  --config <path>                      Path to config.env (default: experiments/testbed/config.env)
  --skip-install                       Skip package/binary installation if already present
  --no-lapis-config                    Do not align running lapisd config via lapisctl
  -h, --help                           Show this help
EOF
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--mode)
			[ "$#" -ge 2 ] || { echo "ERR: --mode requires an argument" >&2; exit 2; }
			MODE="$2"
			shift 2
			;;
		--mode=*)
			MODE="${1#*=}"
			shift
			;;
		--expect-mode)
			[ "$#" -ge 2 ] || { echo "ERR: --expect-mode requires an argument" >&2; exit 2; }
			EXPECT_MODE="$2"
			shift 2
			;;
		--config)
			[ "$#" -ge 2 ] || { echo "ERR: --config requires an argument" >&2; exit 2; }
			CONFIG_FILE="$2"
			shift 2
			;;
		--skip-install)
			SKIP_INSTALL=1
			shift
			;;
		--no-lapis-config)
			ALIGN_LAPIS=0
			shift
			;;
		-h|--help)
			usage
			exit 0
			;;
		*)
			echo "ERR: unknown argument: $1" >&2
			usage >&2
			exit 2
			;;
	esac
done

case "${MODE}" in
	inline-3vm|host-2vm|check|teardown) ;;
	*) echo "ERR: unsupported --mode '${MODE}'" >&2; exit 2 ;;
esac
case "${EXPECT_MODE}" in
	""|inline-3vm|host-2vm) ;;
	*) echo "ERR: unsupported --expect-mode '${EXPECT_MODE}'" >&2; exit 2 ;;
esac

if [ ! -f "${CONFIG_FILE}" ]; then
	echo "ERR: config file not found: ${CONFIG_FILE}" >&2
	exit 1
fi

# shellcheck source=/dev/null
source "${CONFIG_FILE}"

SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=6 -o StrictHostKeyChecking=accept-new)

# Required Blueprint §3 dual-stack parameters (with safe defaults matching config.env)
NODE1_SSH="${LAPIS_NODE1_SSH:?}"
NODE3_SSH="${LAPIS_NODE3_SSH:?}"
MGMT_NODE2_IP="${LAPIS_MGMT_NODE2_IP:-10.0.0.102}"
MGMT_NODE3_IP="${LAPIS_MGMT_NODE3_IP:-10.0.0.103}"

NODE1_IF="${LAPIS_NODE1_IFACE:-ens21}"
NODE1_DOWN_IF="${LAPIS_NODE1_DISABLED_IFACE:-ens18}"
NODE2_OUT_IF="${LAPIS_NODE2_OUTSIDE_IF:-ens18}"
NODE2_IN_IF="${LAPIS_NODE2_INSIDE_IF:-ens20}"
NODE3_IF="${LAPIS_NODE3_IFACE:-ens18}"

TRANSIT_OUT_V4_N1="${LAPIS_NODE1_OUTBOUND_IP:-192.168.10.100}"
TRANSIT_OUT_V4_N2="${LAPIS_GATEWAY_IP:-192.168.10.2}"
TRANSIT_IN_V4_N2="${LAPIS_NODE2_INSIDE_IP:-192.168.20.2}"
TRANSIT_IN_V4_N3="${LAPIS_NODE3_TRANSIT_IP:-192.168.20.3}"

TRANSIT_OUT_V6_N1="${LAPIS_TRANSIT_OUT_V6_NODE1:-2001:2:0:1::1}"
TRANSIT_OUT_V6_N2="${LAPIS_TRANSIT_OUT_V6_NODE2:-2001:2:0:1::2}"
TRANSIT_IN_V6_N2="${LAPIS_TRANSIT_IN_V6_NODE2:-2001:2:0:2::2}"
TRANSIT_IN_V6_N3="${LAPIS_TRANSIT_IN_V6_NODE3:-2001:2:0:2::3}"

VIP_V4="${LAPIS_VIP_V4:-198.18.20.10}"
VIP_V4_PREFIX="${LAPIS_VIP_V4_PREFIX:-198.18.20.0/24}"
VIP_V6="${LAPIS_VIP_V6:-2001:2:0:20::10}"
VIP_V6_PREFIX="${LAPIS_VIP_V6_PREFIX:-2001:2:0:20::/64}"

BENIGN_V4_PREFIX="${LAPIS_BENIGN_V4_PREFIX:-198.18.10.0/24}"
BENIGN_V6_PREFIX="${LAPIS_BENIGN_V6_PREFIX:-2001:2:0:10::/64}"
BENIGN_PRI_V4="${LAPIS_BENIGN_PRIMARY_V4:-198.18.10.10}"
BENIGN_PRI_V6="${LAPIS_BENIGN_PRIMARY_V6:-2001:2:0:10::10}"

CGNAT_V4_PREFIX="${LAPIS_CGNAT_V4_PREFIX:-100.64.24.0/24}"
CGNAT_V6_PREFIX="${LAPIS_CGNAT_V6_PREFIX:-2001:2:0:64::/64}"
BOTNET_V4_PREFIX="${LAPIS_BOTNET_V4_PREFIX:-198.19.0.0/16}"
BOTNET_V6_PREFIX="${LAPIS_BOTNET_V6_PREFIX:-2001:2:0:a000::/52}"
REFL_V4_PREFIX="${LAPIS_REFLECTOR_V4_PREFIX:-198.18.200.0/24}"
REFL_V6_PREFIX="${LAPIS_REFLECTOR_V6_PREFIX:-2001:2:0:c800::/64}"

HTTP_PORT="${LAPIS_HTTP_PORT:-8080}"
HTTPS_PORT="${LAPIS_HTTPS_PORT:-8443}"
NGINX_STATUS_PORT="${LAPIS_NGINX_STATUS_PORT:-8081}"
DNS_PORT="${LAPIS_DNS_PORT:-53}"
DNS_METRICS_PORT="${LAPIS_DNS_METRICS_PORT:-9153}"
DNS_ZONE="${LAPIS_DNS_ZONE:-lab.lapis.internal}"
UDP_ECHO_PORTS="${LAPIS_UDP_ECHO_PORTS:-9000,9001,9002}"
UDP_ECHO_STATUS_PORT="${LAPIS_UDP_ECHO_STATUS_PORT:-9190}"
BENCH_SSH_PORT="${LAPIS_BENCH_SSH_PORT:-2222}"
IPERF3_PORT="${LAPIS_IPERF3_PORT:-5201}"
CTL_SOCKET="${LAPIS_CTL_SOCKET:-/run/lapis/lapisd.sock}"

log_step() { printf '\n==> %s\n' "$*"; }
log_ok()   { printf '  [OK] %s\n' "$*"; }
log_fail() { printf '  [FAIL] %s\n' "$*" >&2; }

resolve_lapisctl() {
	if [ -x /usr/local/sbin/lapisctl ]; then
		echo /usr/local/sbin/lapisctl
	elif [ -x "${REPO_ROOT}/build/lapisctl" ]; then
		echo "${REPO_ROOT}/build/lapisctl"
	else
		echo ""
	fi
}

disable_offloads() {
	local iface="$1"
	sudo -n ethtool -K "${iface}" tso off gso off gro off lro off rxvlan off >/dev/null 2>&1 || true
	sudo -n ethtool -K "${iface}" rx-gro-hw off 2>/dev/null || true
}

check_offloads() {
	local iface="$1" eth_out feature
	eth_out="$(ethtool -k "${iface}")" || return 1
	for feature in generic-receive-offload generic-segmentation-offload tcp-segmentation-offload \
		large-receive-offload rx-vlan-offload; do
		if ! grep -Eq "^${feature}: off([[:space:]]|$)" <<< "${eth_out}"; then
			echo "FAIL: ${iface} ${feature} is not off" >&2
			return 1
		fi
	done
}

cgnat_rule_present() {
	local rules="$1" direction="$2" prefix="$3"
	local selector="from ${prefix}"
	if [ "${direction}" = "to" ]; then
		selector="from all to ${prefix}"
	fi
	awk -v want="5000: ${selector} lookup main" '
		{$1=$1; if ($0 == want) found=1}
		END {exit !found}
	' <<< "${rules}"
}

ensure_cgnat_rules() {
	local prefix="$1" iface="${2:-}" rules direction
	rules="$(ip -4 rule show pref 5000)"
	for direction in to from; do
		if ! cgnat_rule_present "${rules}" "${direction}" "${prefix}"; then
			sudo -n ip -4 rule add "${direction}" "${prefix}" lookup main pref 5000
		fi
	done
	# Tailscale installs `ts-input -s 100.64.0.0/10 ! -i tailscale0 -j DROP`, which drops
	# RFC 6598 CGNAT lab traffic (100.64.24.0/24) arriving on the data-plane NIC.
	if [ -n "${iface}" ] && command -v iptables >/dev/null 2>&1 && sudo -n iptables -S ts-input >/dev/null 2>&1; then
		if ! sudo -n iptables -C ts-input -s "${prefix}" -i "${iface}" -j RETURN >/dev/null 2>&1; then
			sudo -n iptables -I ts-input 1 -s "${prefix}" -i "${iface}" -j RETURN
		fi
	fi
}

check_cgnat_routing() {
	local iface="$1" prefix="$2" role="$3" rules route
	rules="$(ip -4 rule show pref 5000)"
	if ! cgnat_rule_present "${rules}" to "${prefix}" || ! cgnat_rule_present "${rules}" from "${prefix}"; then
		echo "FAIL: ${role} missing CGNAT policy rules at pref 5000" >&2
		return 1
	fi
	route="$(ip -4 route get 100.64.24.10)" || return 1
	if [ "${role}" = "node1" ] && [[ "${route}" == "local "* && " ${route} " == *" dev lo "* ]]; then
		# This client address is local to node1. Check its owning NIC and an on-link peer.
		ip -4 -o addr show dev "${iface}" | grep -F " 100.64.24.10/32 " >/dev/null || return 1
		route="$(ip -4 route get 100.64.24.100)" || return 1
	fi
	if [[ " ${route} " != *" dev ${iface} "* ]]; then
		echo "FAIL: ${role} CGNAT route must use ${iface}: ${route}" >&2
		return 1
	fi
	if command -v iptables >/dev/null 2>&1 && sudo -n iptables -S ts-input >/dev/null 2>&1; then
		if ! sudo -n iptables -C ts-input -s "${prefix}" -i "${iface}" -j RETURN >/dev/null 2>&1; then
			echo "FAIL: ${role} missing Tailscale ts-input bypass for ${prefix} on ${iface}" >&2
			return 1
		fi
	fi
	printf '  [OK] %s CGNAT rules pref 5000 and data-plane route via %s\n' "${role}" "${iface}"
}

run_on() {
	local target="$1"
	shift
	if [ "${target}" = "local" ]; then
		bash -s -- "$@"
	else
		local remote_args=""
		if [ "$#" -gt 0 ]; then
			printf -v remote_args ' %q' "$@"
		fi
		ssh "${SSH_OPTS[@]}" "${target}" "bash -s --${remote_args}"
	fi
}

wait_ipv6_dad_local() {
	local iface="$1"
	for _ in $(seq 1 30); do
		if ! ip -6 addr show dev "${iface}" tentative 2>/dev/null | grep -q tentative; then
			return 0
		fi
		sleep 0.2
	done
	log_fail "IPv6 DAD did not complete on local ${iface}"
	return 1
}

stop_bench_services() {
	local unit state
	for unit in lapis-bench-{nginx,coredns,udp-echo,sshd,iperf3-v4,iperf3-v6}.service; do
		state="$(systemctl show --property=LoadState --value "${unit}")" || return 1
		if [ "${state}" != "not-found" ]; then
			sudo -n systemctl stop "${unit}" || return 1
		fi
	done
}

stop_node3_bench_services() {
	local rc
	if run_on "${NODE3_SSH}" <<< "$(declare -f stop_bench_services); stop_bench_services"; then
		return 0
	else
		rc=$?
	fi
	if [ "${rc}" -eq 255 ] && ! ip -4 route show "${VIP_V4_PREFIX}" dev "${NODE2_IN_IF}" | grep . >/dev/null; then
		printf '  [INFO] node3 unreachable in the two-VM topology\n'
		return 0
	fi
	return "${rc}"
}

# Install and configure the VIP-bound dual-stack target services.
# Runs either locally (host-2vm on node2) or via SSH (inline-3vm on node3).
provision_target_services_on() {
	local target_where="$1" # "local" or SSH target
	local oob_ip="$2"
	local skip_inst="$3"

	local udp_src="${SCRIPT_DIR}/node3/udp_echo_srv.c"
	[ -f "${udp_src}" ] || { log_fail "Missing ${udp_src}"; exit 1; }

	local n1_pub_key=""
	n1_pub_key="$(ssh "${SSH_OPTS[@]}" "${NODE1_SSH}" 'cat "$HOME/.ssh/xdp_lab_ed25519.pub" 2>/dev/null || true' || true)"

	if [ "${target_where}" != "local" ]; then
		scp -q "${SSH_OPTS[@]}" "${udp_src}" "${target_where}:/tmp/lapis_udp_echo_srv.c"
	else
		cp -f "${udp_src}" /tmp/lapis_udp_echo_srv.c
	fi

	local runner_script
	runner_script="$(cat <<'EOS'
set -euo pipefail
VIP_V4="$1"
VIP_V6="$2"
OOB_IP="$3"
HTTP_PORT="$4"
HTTPS_PORT="$5"
NGINX_STATUS_PORT="$6"
DNS_PORT="$7"
DNS_METRICS_PORT="$8"
DNS_ZONE="$9"
UDP_ECHO_PORTS="${10}"
UDP_ECHO_STATUS_PORT="${11}"
BENCH_SSH_PORT="${12}"
SKIP_INSTALL="${13}"
COREDNS_VERSION="${14}"
N1_PUB_KEY="${15}"
IPERF3_PORT="${16}"

# Stop legacy Python node3_service.py if running on data-plane ports
sudo -n pkill -TERM -f 'node3_service\.py' 2>/dev/null || true

# 1. Install nginx if missing; disable stock wildcard nginx.service
if ! command -v nginx >/dev/null 2>&1; then
	if [ "${SKIP_INSTALL}" -eq 1 ]; then
		echo "ERR: nginx missing and --skip-install set" >&2
		exit 1
	fi
	sudo -n env DEBIAN_FRONTEND=noninteractive apt-get update -qq
	sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nginx openssl gcc
fi
sudo -n systemctl disable --now nginx.service >/dev/null 2>&1 || true

if ! command -v iperf3 >/dev/null 2>&1; then
	if [ "${SKIP_INSTALL}" -eq 1 ]; then
		echo "ERR: iperf3 missing and --skip-install set" >&2
		exit 1
	fi
	sudo -n env DEBIAN_FRONTEND=noninteractive apt-get update -qq
	sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq iperf3
fi
# Distro packages may automatically start their wildcard listener.
if [ "$(systemctl show --property=LoadState --value iperf3.service)" != "not-found" ]; then
	sudo -n systemctl disable --now iperf3.service
fi

# 2. Install CoreDNS binary if missing
if [ ! -x /usr/local/bin/coredns ]; then
	if [ "${SKIP_INSTALL}" -eq 1 ]; then
		echo "ERR: /usr/local/bin/coredns missing and --skip-install set" >&2
		exit 1
	fi
	arch="$(uname -m)"
	case "${arch}" in
		x86_64)  cdns_arch="amd64" ;;
		aarch64) cdns_arch="arm64" ;;
		*) echo "ERR: unsupported arch ${arch} for CoreDNS" >&2; exit 1 ;;
	esac
	tmpd="$(mktemp -d)"
	trap 'rm -rf -- "${tmpd}"' EXIT
	url="https://github.com/coredns/coredns/releases/download/v${COREDNS_VERSION}/coredns_${COREDNS_VERSION}_linux_${cdns_arch}.tgz"
	curl -fsSL --retry 3 --max-time 60 "${url}" -o "${tmpd}/coredns.tgz"
	tar -xzf "${tmpd}/coredns.tgz" -C "${tmpd}" coredns
	sudo -n install -m 0755 "${tmpd}/coredns" /usr/local/bin/coredns
	rm -rf -- "${tmpd}"
	trap - EXIT
fi

# 3. Compile C dual-stack udp_echo_srv (-std=c11 -O2 -Wall -Wextra -Werror)
sudo -n gcc -std=c11 -O2 -Wall -Wextra -Werror -o /usr/local/bin/lapis-udp-echo-srv.new /tmp/lapis_udp_echo_srv.c
sudo -n mv -f /usr/local/bin/lapis-udp-echo-srv.new /usr/local/bin/lapis-udp-echo-srv
rm -f /tmp/lapis_udp_echo_srv.c

# 4. Prepare directories, static payloads (1 KiB + 16 KiB), and dual-stack VIP TLS cert
sudo -n install -d -m 0755 /etc/lapis-bench /etc/lapis-bench/tls /var/www/lapis-bench /var/log/lapis-bench
printf 'LAPIS-BENCH-OK\n' | sudo -n tee /var/www/lapis-bench/index.html >/dev/null
if [ ! -f /var/www/lapis-bench/1k.bin ] || [ "$(stat -c %s /var/www/lapis-bench/1k.bin)" -ne 1024 ]; then
	python3 -c 'import sys; sys.stdout.buffer.write(b"A" * 1024)' | sudo -n tee /var/www/lapis-bench/1k.bin >/dev/null
fi
if [ ! -f /var/www/lapis-bench/16k.bin ] || [ "$(stat -c %s /var/www/lapis-bench/16k.bin)" -ne 16384 ]; then
	python3 -c 'import sys; sys.stdout.buffer.write(b"B" * 16384)' | sudo -n tee /var/www/lapis-bench/16k.bin >/dev/null
fi

if [ ! -f /etc/lapis-bench/tls/cert.pem ] || [ ! -f /etc/lapis-bench/tls/key.pem ]; then
	sudo -n openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
		-nodes -days 3650 \
		-keyout /etc/lapis-bench/tls/key.pem \
		-out /etc/lapis-bench/tls/cert.pem \
		-subj "/CN=${DNS_ZONE}" \
		-addext "subjectAltName=IP:${VIP_V4},IP:${VIP_V6},DNS:${DNS_ZONE}" >/dev/null 2>&1
	sudo -n chmod 0600 /etc/lapis-bench/tls/key.pem
	sudo -n chmod 0644 /etc/lapis-bench/tls/cert.pem
fi

# 5. Write strict VIP-bound nginx config (zero wildcard binds)
sudo -n tee /etc/lapis-bench/nginx.conf >/dev/null <<NGINX_EOF
worker_processes auto;
pid /run/lapis-bench-nginx.pid;
error_log /var/log/lapis-bench/nginx-error.log warn;

events {
    worker_connections 4096;
    multi_accept on;
}

http {
    access_log off;
    sendfile on;
    tcp_nopush on;
    tcp_nodelay on;
    keepalive_timeout 65;
    keepalive_requests 10000;
    server_tokens off;
    default_type application/octet-stream;

    # Plaintext HTTP/1.1 on VIP (IPv4 + IPv6)
    server {
        listen ${VIP_V4}:${HTTP_PORT};
        listen [${VIP_V6}]:${HTTP_PORT} ipv6only=on;
        server_name _;
        root /var/www/lapis-bench;
        location = / { try_files /index.html =404; }
        location = /healthz { return 200 "ok\n"; }
        location = /1k.bin { try_files /1k.bin =404; }
        location = /16k.bin { try_files /16k.bin =404; }
    }

    # HTTPS HTTP/2 + TLS 1.3 on VIP (IPv4 + IPv6)
    server {
        listen ${VIP_V4}:${HTTPS_PORT} ssl http2;
        listen [${VIP_V6}]:${HTTPS_PORT} ssl http2 ipv6only=on;
        server_name _;
        ssl_certificate /etc/lapis-bench/tls/cert.pem;
        ssl_certificate_key /etc/lapis-bench/tls/key.pem;
        ssl_protocols TLSv1.3 TLSv1.2;
        ssl_prefer_server_ciphers off;
        ssl_session_cache shared:LAPIS_SSL:10m;
        ssl_session_timeout 10m;
        root /var/www/lapis-bench;
        location = / { try_files /index.html =404; }
        location = /healthz { return 200 "ok\n"; }
        location = /1k.bin { try_files /1k.bin =404; }
        location = /16k.bin { try_files /16k.bin =404; }
    }

    # OOB stub_status strictly on mode OOB telemetry IP
    server {
        listen ${OOB_IP}:${NGINX_STATUS_PORT};
        server_name _;
        location = /nginx_status {
            stub_status on;
        }
        location / {
            return 404;
        }
    }
}
NGINX_EOF
sudo -n nginx -t -c /etc/lapis-bench/nginx.conf >/dev/null

# 6. Write strict VIP-bound CoreDNS Corefile + authoritative zone (zero upstream recursion)
sudo -n tee "/etc/lapis-bench/db.${DNS_ZONE}" >/dev/null <<ZONE_EOF
\$ORIGIN ${DNS_ZONE}.
\$TTL 300
@       IN SOA  ns1.${DNS_ZONE}. hostmaster.example.com. 2026121301 3600 600 86400 60
@       IN NS   ns1.${DNS_ZONE}.
@       IN A    ${VIP_V4}
@       IN AAAA ${VIP_V6}
@       IN TXT  "lapis-bench-ok"
ns1     IN A    ${VIP_V4}
ns1     IN AAAA ${VIP_V6}
vip     IN A    ${VIP_V4}
vip     IN AAAA ${VIP_V6}
ZONE_EOF

sudo -n tee /etc/lapis-bench/Corefile >/dev/null <<CORE_EOF
${DNS_ZONE}:${DNS_PORT} {
    bind ${VIP_V4} ${VIP_V6}
    file /etc/lapis-bench/db.${DNS_ZONE} ${DNS_ZONE}
    prometheus ${OOB_IP}:${DNS_METRICS_PORT}
}
CORE_EOF

# 7. Write isolated benchmark sshd config (port 2222 on VIPs only; never touches ssh.service :22)
if [ ! -f /etc/lapis-bench/ssh_host_ed25519_key ]; then
	sudo -n ssh-keygen -q -t ed25519 -N "" -f /etc/lapis-bench/ssh_host_ed25519_key
	sudo -n chmod 0600 /etc/lapis-bench/ssh_host_ed25519_key
fi
sudo -n install -d -m 0755 /run/sshd
sudo -n tee /etc/lapis-bench/sshd_bench_config >/dev/null <<SSHD_EOF
Port ${BENCH_SSH_PORT}
ListenAddress ${VIP_V4}:${BENCH_SSH_PORT}
ListenAddress [${VIP_V6}]:${BENCH_SSH_PORT}
HostKey /etc/lapis-bench/ssh_host_ed25519_key
PidFile /run/lapis-bench-sshd.pid
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
UsePAM yes
X11Forwarding no
AllowTcpForwarding no
MaxStartups 100:30:200
LoginGraceTime 15
ClientAliveInterval 30
SSHD_EOF
sudo -n /usr/sbin/sshd -t -f /etc/lapis-bench/sshd_bench_config

if [ -n "${N1_PUB_KEY}" ]; then
	mkdir -p "$HOME/.ssh"
	chmod 700 "$HOME/.ssh"
	touch "$HOME/.ssh/authorized_keys"
	chmod 600 "$HOME/.ssh/authorized_keys"
	if ! grep -Fqx "${N1_PUB_KEY}" "$HOME/.ssh/authorized_keys"; then
		printf '%s\n' "${N1_PUB_KEY}" >> "$HOME/.ssh/authorized_keys"
	fi
fi

# 8. Install & start dedicated systemd units for the 4 target daemons
sudo -n tee /etc/systemd/system/lapis-bench-nginx.service >/dev/null <<'UNIT_EOF'
[Unit]
Description=LAPIS Benchmark Target nginx (VIP-bound dual-stack)
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/sbin/nginx -c /etc/lapis-bench/nginx.conf -g "daemon off;"
ExecReload=/usr/sbin/nginx -c /etc/lapis-bench/nginx.conf -s reload
Restart=on-failure
RestartSec=2
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNIT_EOF

sudo -n tee /etc/systemd/system/lapis-bench-coredns.service >/dev/null <<'UNIT_EOF'
[Unit]
Description=LAPIS Benchmark Target CoreDNS (VIP-bound dual-stack)
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/coredns -conf /etc/lapis-bench/Corefile
Restart=on-failure
RestartSec=2
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNIT_EOF

sudo -n tee /etc/systemd/system/lapis-bench-udp-echo.service >/dev/null <<UNIT_EOF
[Unit]
Description=LAPIS Benchmark Target C UDP Echo Daemon (VIP-bound dual-stack)
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/lapis-udp-echo-srv --bind-v4 ${VIP_V4} --bind-v6 ${VIP_V6} --ports ${UDP_ECHO_PORTS} --status-bind ${OOB_IP}:${UDP_ECHO_STATUS_PORT} --max-pkt 1472
Restart=on-failure
RestartSec=2
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNIT_EOF

sudo -n tee /etc/systemd/system/lapis-bench-sshd.service >/dev/null <<'UNIT_EOF'
[Unit]
Description=LAPIS Benchmark Target Isolated sshd (VIP-bound dual-stack)
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/sbin/sshd -D -f /etc/lapis-bench/sshd_bench_config
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
UNIT_EOF

for family in v4 v6; do
	vip="${VIP_V4}"
	if [ "${family}" = "v6" ]; then
		vip="${VIP_V6}"
	fi
	sudo -n tee "/etc/systemd/system/lapis-bench-iperf3-${family}.service" >/dev/null <<UNIT_EOF
[Unit]
Description=LAPIS Benchmark Target iperf3 (${family} VIP)
After=network-online.target

[Service]
Type=simple
ExecStart=$(command -v iperf3) -s -B ${vip} -p ${IPERF3_PORT}
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
UNIT_EOF
done

sudo -n systemctl daemon-reload
for u in lapis-bench-{nginx,coredns,udp-echo,sshd,iperf3-v4,iperf3-v6}.service; do
	sudo -n systemctl restart "${u}"
done
sleep 0.6
for u in lapis-bench-{nginx,coredns,udp-echo,sshd,iperf3-v4,iperf3-v6}.service; do
	sudo -n systemctl is-active --quiet "${u}" || {
		echo "ERR: ${u} failed to start" >&2
		sudo -n journalctl -u "${u}" -n 20 --no-pager >&2 || true
		exit 1
	}
done
EOS
)"

	run_on "${target_where}" "${VIP_V4}" "${VIP_V6}" "${oob_ip}" \
		"${HTTP_PORT}" "${HTTPS_PORT}" "${NGINX_STATUS_PORT}" \
		"${DNS_PORT}" "${DNS_METRICS_PORT}" "${DNS_ZONE}" \
		"${UDP_ECHO_PORTS}" "${UDP_ECHO_STATUS_PORT}" "${BENCH_SSH_PORT}" \
		"${skip_inst}" "${COREDNS_VERSION}" "${n1_pub_key}" "${IPERF3_PORT}" <<< "${runner_script}"
}

provision_node1() {
	log_step "Provisioning node1 (${NODE1_SSH}): ens18 DOWN, dual-stack transit, benign+CGNAT pools, wrk"
	{
		declare -f disable_offloads cgnat_rule_present ensure_cgnat_rules
		cat <<'EOS'
set -euo pipefail
N1_IF="$1"
N1_DOWN_IF="$2"
T_V4_N1="$3"
T_V4_N2="$4"
T_V6_N1="$5"
T_V6_N2="$6"
VIP_V4_PFX="$7"
VIP_V6_PFX="$8"
SKIP_INST="$9"
C_V4="${10}"
# 1. Disable ens18 and clear duplicate routes via ens18 (NEVER touch ens19!)
if ip link show dev "${N1_DOWN_IF}" >/dev/null 2>&1; then
	sudo -n ip link set dev "${N1_DOWN_IF}" down
	sudo -n ip -4 route flush dev "${N1_DOWN_IF}" 2>/dev/null || true
	sudo -n ip -6 route flush dev "${N1_DOWN_IF}" 2>/dev/null || true
fi

# 2. Configure outside transit interface ens21 (IPv4 + IPv6)
sudo -n ip link set dev "${N1_IF}" up
sudo -n sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 \
	"net.ipv4.conf.${N1_IF}.rp_filter=0" "net.ipv6.conf.${N1_IF}.disable_ipv6=0"
sudo -n ip -4 addr replace "${T_V4_N1}/24" dev "${N1_IF}"
sudo -n ip -6 addr replace "${T_V6_N1}/64" dev "${N1_IF}"

# 3. Disable NIC offloads (RFC 2544 / 9411 deterministic baseline)
disable_offloads "${N1_IF}"

# 4. Install benign IPv4/IPv6 pool (64 IPs) and CGNAT benign pool (32 IPs) via ip -batch
{
	for i in $(seq 10 73); do
		printf 'addr replace 198.18.10.%d/32 dev %s\n' "${i}" "${N1_IF}"
		printf 'addr replace 2001:2:0:10::%x/128 dev %s nodad\n' "${i}" "${N1_IF}"
	done
	for i in $(seq 10 41); do
		printf 'addr replace 100.64.24.%d/32 dev %s\n' "${i}" "${N1_IF}"
		printf 'addr replace 2001:2:0:64::%x/128 dev %s nodad\n' "${i}" "${N1_IF}"
	done
} | sudo -n ip -batch -

# Wait for IPv6 DAD on transit address
for _ in $(seq 1 30); do
	if ! ip -6 addr show dev "${N1_IF}" tentative 2>/dev/null | grep -q tentative; then
		break
	fi
	sleep 0.2
done

# 5. Forward routes to VIP and inside transit via node2, plus lab containment routes on ens21
#    so no RFC 2544 / RFC 6598 / RFC 5180 lab prefix can ever leak onto ens19 or tailscale0.
sudo -n ip -4 route replace 198.18.0.0/15 dev "${N1_IF}"
sudo -n ip -4 route replace "${C_V4}" dev "${N1_IF}"
ensure_cgnat_rules "${C_V4}" "${N1_IF}"
sudo -n ip -4 route replace "${VIP_V4_PFX}" via "${T_V4_N2}" dev "${N1_IF}"
sudo -n ip -4 route replace 192.168.20.0/24 via "${T_V4_N2}" dev "${N1_IF}"
sudo -n ip -6 route replace 2001:2::/48 dev "${N1_IF}"
sudo -n ip -6 route replace "${VIP_V6_PFX}" via "${T_V6_N2}" dev "${N1_IF}"
sudo -n ip -6 route replace 2001:2:0:2::/64 via "${T_V6_N2}" dev "${N1_IF}"

# 6. Ensure wrk is installed (and note k6 availability)
if ! command -v wrk >/dev/null 2>&1; then
	if [ "${SKIP_INST}" -eq 1 ]; then
		echo "ERR: wrk missing on node1 and --skip-install set" >&2
		exit 1
	fi
	sudo -n env DEBIAN_FRONTEND=noninteractive apt-get update -qq
	sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq wrk
fi
EOS
	} | run_on "${NODE1_SSH}" "${NODE1_IF}" "${NODE1_DOWN_IF}" \
		"${TRANSIT_OUT_V4_N1}" "${TRANSIT_OUT_V4_N2}" "${TRANSIT_OUT_V6_N1}" "${TRANSIT_OUT_V6_N2}" \
		"${VIP_V4_PREFIX}" "${VIP_V6_PREFIX}" "${SKIP_INSTALL}" "${CGNAT_V4_PREFIX}"
	log_ok "node1 configured (ens18 DOWN, dual-stack transit + benign/CGNAT pools + wrk)"
}

gateway_for_mode() {
	if [ "$1" = "host-2vm" ]; then
		printf '%s\n' "${TRANSIT_OUT_V4_N1}"
	else
		printf '%s\n' "${TRANSIT_OUT_V4_N2}"
	fi
}

align_lapis_config_local() {
	local gateway
	gateway="$(gateway_for_mode "$1")"
	local ctl
	ctl="$(resolve_lapisctl)"
	if [ -z "${ctl}" ] || ! sudo -n test -S "${CTL_SOCKET}"; then
		log_ok "lapisd socket ${CTL_SOCKET} not active; skipping running config alignment"
		return 0
	fi
	log_step "Aligning running LAPIS config on local node2 (protected=${VIP_V4}, bogon exemptions, VIP UDP services)"
	local cur_cfg cur_svcs need_commit=0 p
	cur_cfg="$(sudo -n "${ctl}" --socket "${CTL_SOCKET}" GET running-config)"
	cur_svcs="$(sudo -n "${ctl}" --socket "${CTL_SOCKET}" GET services | cat)"
	if ! grep -Fxq "protected=${VIP_V4}" <<< "${cur_cfg}" ||
	   ! grep -Fxq "gateway=${gateway}" <<< "${cur_cfg}" ||
	   ! grep -Fq "198.18.10.0,255.255.255.0" <<< "${cur_cfg}" ||
	   ! grep -Fq "100.64.24.0,255.255.255.0" <<< "${cur_cfg}" ||
	   ! grep -Fq "198.19.0.0,255.255.0.0" <<< "${cur_cfg}" ||
	   ! grep -Fq "198.18.200.0,255.255.255.0" <<< "${cur_cfg}"; then
		need_commit=1
	fi
	for p in "${DNS_PORT}" ${UDP_ECHO_PORTS//,/ }; do
		if ! grep -Fq "ip=${VIP_V4} port=${p} proto=udp" <<< "${cur_svcs}"; then
			need_commit=1
		fi
	done
	if [ "${need_commit}" -eq 0 ]; then
		log_ok "LAPIS running config already aligned (protected=${VIP_V4}, gateway=${gateway}, 4 bogon exemptions, VIP UDP services)"
		return 0
	fi

	sudo -n "${ctl}" --socket "${CTL_SOCKET}" tx discard >/dev/null 2>&1 || true
	sudo -n "${ctl}" --socket "${CTL_SOCKET}" ddos ip protected "${VIP_V4}" >/dev/null
	sudo -n "${ctl}" --socket "${CTL_SOCKET}" ddos ip gateway "${gateway}" >/dev/null
	# Exempt the 4 lab source pools without overlapping protected VIP 198.18.20.10:
	#   allow_0: pure benign 198.18.10.0/24
	#   allow_1: CGNAT shared-/24 100.64.24.0/24
	#   allow_2: botnet & spoofed 198.19.0.0/16
	#   allow_3: controlled reflectors 198.18.200.0/24
	sudo -n "${ctl}" --socket "${CTL_SOCKET}" ddos allow 0 198.18.10.0 255.255.255.0 >/dev/null
	sudo -n "${ctl}" --socket "${CTL_SOCKET}" ddos allow 1 100.64.24.0 255.255.255.0 >/dev/null
	sudo -n "${ctl}" --socket "${CTL_SOCKET}" ddos allow 2 198.19.0.0 255.255.0.0 >/dev/null
	sudo -n "${ctl}" --socket "${CTL_SOCKET}" ddos allow 3 198.18.200.0 255.255.255.0 >/dev/null

	for p in "${DNS_PORT}" ${UDP_ECHO_PORTS//,/ }; do
		if ! grep -Fq "ip=${VIP_V4} port=${p} proto=udp" <<< "${cur_svcs}"; then
			sudo -n "${ctl}" --socket "${CTL_SOCKET}" net service add "${VIP_V4}" "${p}" udp server >/dev/null
		fi
	done

	local persist_id="setup-v2-$$" st=""
	sudo -n "${ctl}" --socket "${CTL_SOCKET}" tx validate >/dev/null
	sudo -n "${ctl}" --socket "${CTL_SOCKET}" tx commit --persist "${persist_id}" >/dev/null
	for _ in $(seq 1 50); do
		st="$(sudo -n "${ctl}" --socket "${CTL_SOCKET}" GET running | cat)"
		if grep -Fq "commit_preparing=0" <<< "${st}"; then
			break
		fi
		sleep 0.1
	done
	if grep -Fq "pending_confirm=1" <<< "${st}"; then
		sudo -n "${ctl}" --socket "${CTL_SOCKET}" tx confirm --persist-id "${persist_id}" >/dev/null
	fi
	log_ok "LAPIS running config aligned (protected=${VIP_V4}, gateway=${gateway}, allow 198.18.10.0/24 + 100.64.24.0/24 + 198.19.0.0/16 + 198.18.200.0/24)"
}

provision_node2_inline() {
	log_step "Provisioning node2 (local DUT — inline-3vm): forwarding, rp_filter=0, dual-stack routes, offloads off"
	stop_bench_services

	# Remove any host-2vm VIPs bound on ens18
	sudo -n ip -4 addr del "${VIP_V4}/32" dev "${NODE2_OUT_IF}" 2>/dev/null || true
	sudo -n ip -6 addr del "${VIP_V6}/128" dev "${NODE2_OUT_IF}" 2>/dev/null || true

	sudo -n ip link set dev "${NODE2_OUT_IF}" up
	sudo -n ip link set dev "${NODE2_IN_IF}" up

	sudo -n sysctl -qw \
		net.ipv4.ip_forward=1 \
		net.ipv6.conf.all.forwarding=1 \
		net.ipv4.conf.all.rp_filter=0 \
		net.ipv4.conf.default.rp_filter=0 \
		"net.ipv4.conf.${NODE2_OUT_IF}.rp_filter=0" \
		"net.ipv4.conf.${NODE2_IN_IF}.rp_filter=0" \
		"net.ipv6.conf.${NODE2_OUT_IF}.disable_ipv6=0" \
		"net.ipv6.conf.${NODE2_IN_IF}.disable_ipv6=0"

	sudo -n ip -4 addr replace "${TRANSIT_OUT_V4_N2}/24" dev "${NODE2_OUT_IF}"
	sudo -n ip -6 addr replace "${TRANSIT_OUT_V6_N2}/64" dev "${NODE2_OUT_IF}"
	sudo -n ip -4 addr replace "${TRANSIT_IN_V4_N2}/24" dev "${NODE2_IN_IF}"
	sudo -n ip -6 addr replace "${TRANSIT_IN_V6_N2}/64" dev "${NODE2_IN_IF}"

	disable_offloads "${NODE2_OUT_IF}"
	disable_offloads "${NODE2_IN_IF}"
	wait_ipv6_dad_local "${NODE2_OUT_IF}"
	wait_ipv6_dad_local "${NODE2_IN_IF}"

	# Explicit return routes to node1 via ens18
	for pfx in "${BENIGN_V4_PREFIX}" "${CGNAT_V4_PREFIX}" "${BOTNET_V4_PREFIX}" "${REFL_V4_PREFIX}"; do
		sudo -n ip -4 route replace "${pfx}" via "${TRANSIT_OUT_V4_N1}" dev "${NODE2_OUT_IF}"
	done
	ensure_cgnat_rules "${CGNAT_V4_PREFIX}" "${NODE2_OUT_IF}"
	for pfx in "${BENIGN_V6_PREFIX}" "${CGNAT_V6_PREFIX}" "${BOTNET_V6_PREFIX}" "${REFL_V6_PREFIX}"; do
		sudo -n ip -6 route replace "${pfx}" via "${TRANSIT_OUT_V6_N1}" dev "${NODE2_OUT_IF}"
	done

	# Explicit forward routes to node3 VIP via ens20
	sudo -n ip -4 route replace "${VIP_V4_PREFIX}" via "${TRANSIT_IN_V4_N3}" dev "${NODE2_IN_IF}"
	sudo -n ip -6 route replace "${VIP_V6_PREFIX}" via "${TRANSIT_IN_V6_N3}" dev "${NODE2_IN_IF}"
	log_ok "node2 inline-3vm network & sysctls configured"
}

provision_node2_host2vm() {
	log_step "Provisioning node2 (local DUT — host-2vm): ens20 DOWN, VIPs on ens18, local VIP-bound services"
	# Bring ens20 DOWN and drop inline forward routes
	sudo -n ip -4 route del "${VIP_V4_PREFIX}" dev "${NODE2_IN_IF}" 2>/dev/null || true
	sudo -n ip -6 route del "${VIP_V6_PREFIX}" dev "${NODE2_IN_IF}" 2>/dev/null || true
	sudo -n ip link set dev "${NODE2_IN_IF}" down

	sudo -n ip link set dev "${NODE2_OUT_IF}" up
	sudo -n sysctl -qw \
		net.ipv4.ip_forward=0 \
		net.ipv6.conf.all.forwarding=0 \
		net.ipv4.conf.all.rp_filter=0 \
		net.ipv4.conf.default.rp_filter=0 \
		"net.ipv4.conf.${NODE2_OUT_IF}.rp_filter=0" \
		"net.ipv6.conf.${NODE2_OUT_IF}.disable_ipv6=0"

	# Bind VIPs directly on node2:ens18 (NOT lo) so netlink local_scope discovers them
	sudo -n ip -4 addr replace "${TRANSIT_OUT_V4_N2}/24" dev "${NODE2_OUT_IF}"
	sudo -n ip -6 addr replace "${TRANSIT_OUT_V6_N2}/64" dev "${NODE2_OUT_IF}"
	sudo -n ip -4 addr replace "${VIP_V4}/32" dev "${NODE2_OUT_IF}"
	sudo -n ip -6 addr replace "${VIP_V6}/128" dev "${NODE2_OUT_IF}" nodad

	disable_offloads "${NODE2_OUT_IF}"
	wait_ipv6_dad_local "${NODE2_OUT_IF}"

	# Return routes to node1 via ens18
	for pfx in "${BENIGN_V4_PREFIX}" "${CGNAT_V4_PREFIX}" "${BOTNET_V4_PREFIX}" "${REFL_V4_PREFIX}"; do
		sudo -n ip -4 route replace "${pfx}" via "${TRANSIT_OUT_V4_N1}" dev "${NODE2_OUT_IF}"
	done
	ensure_cgnat_rules "${CGNAT_V4_PREFIX}" "${NODE2_OUT_IF}"
	for pfx in "${BENIGN_V6_PREFIX}" "${CGNAT_V6_PREFIX}" "${BOTNET_V6_PREFIX}" "${REFL_V6_PREFIX}"; do
		sudo -n ip -6 route replace "${pfx}" via "${TRANSIT_OUT_V6_N1}" dev "${NODE2_OUT_IF}"
	done

	provision_target_services_on "local" "${MGMT_NODE2_IP}" "${SKIP_INSTALL}"
	log_ok "node2 host-2vm network & local VIP-bound target services configured"
}

provision_node3() {
	log_step "Provisioning node3 (${NODE3_SSH}): VIPs, dual-stack return routes, offloads off, target stack"
	{
		declare -f disable_offloads cgnat_rule_present ensure_cgnat_rules
		cat <<'EOS'
set -euo pipefail
N3_IF="$1"
T_V4_N3="$2"
T_V4_N2="$3"
T_V6_N3="$4"
T_V6_N2="$5"
VIP_V4="$6"
VIP_V6="$7"
B_V4="$8"; C_V4="$9"; A_V4="${10}"; R_V4="${11}"
B_V6="${12}"; C_V6="${13}"; A_V6="${14}"; R_V6="${15}"

sudo -n ip link set dev "${N3_IF}" up
sudo -n sysctl -qw \
	net.ipv4.conf.all.rp_filter=0 \
	net.ipv4.conf.default.rp_filter=0 \
	"net.ipv4.conf.${N3_IF}.rp_filter=0" \
	"net.ipv6.conf.${N3_IF}.disable_ipv6=0"

sudo -n ip -4 addr replace "${T_V4_N3}/24" dev "${N3_IF}"
sudo -n ip -6 addr replace "${T_V6_N3}/64" dev "${N3_IF}"
sudo -n ip -4 addr del "${VIP_V4}/32" dev "${N3_IF}" 2>/dev/null || true
sudo -n ip -6 addr del "${VIP_V6}/128" dev "${N3_IF}" 2>/dev/null || true
sudo -n ip -4 addr replace "${VIP_V4}/32" dev lo
sudo -n ip -6 addr replace "${VIP_V6}/128" dev lo nodad

disable_offloads "${N3_IF}"

for _ in $(seq 1 30); do
	if ! ip -6 addr show dev "${N3_IF}" tentative 2>/dev/null | grep -q tentative; then
		break
	fi
	sleep 0.2
done

for pfx in "${B_V4}" "${C_V4}" "${A_V4}" "${R_V4}"; do
	sudo -n ip -4 route replace "${pfx}" via "${T_V4_N2}" dev "${N3_IF}"
done
ensure_cgnat_rules "${C_V4}" "${N3_IF}"
for pfx in "${B_V6}" "${C_V6}" "${A_V6}" "${R_V6}"; do
	sudo -n ip -6 route replace "${pfx}" via "${T_V6_N2}" dev "${N3_IF}"
done
EOS
	} | run_on "${NODE3_SSH}" "${NODE3_IF}" \
		"${TRANSIT_IN_V4_N3}" "${TRANSIT_IN_V4_N2}" "${TRANSIT_IN_V6_N3}" "${TRANSIT_IN_V6_N2}" \
		"${VIP_V4}" "${VIP_V6}" \
		"${BENIGN_V4_PREFIX}" "${CGNAT_V4_PREFIX}" "${BOTNET_V4_PREFIX}" "${REFL_V4_PREFIX}" \
		"${BENIGN_V6_PREFIX}" "${CGNAT_V6_PREFIX}" "${BOTNET_V6_PREFIX}" "${REFL_V6_PREFIX}"

	provision_target_services_on "${NODE3_SSH}" "${MGMT_NODE3_IP}" "${SKIP_INSTALL}"
	log_ok "node3 dual-stack network & VIP-bound target stack configured"
}

detect_active_mode() {
	if [ -n "${EXPECT_MODE}" ]; then
		echo "${EXPECT_MODE}"
		return
	fi
	if ip -4 addr show dev "${NODE2_OUT_IF}" 2>/dev/null | grep -F "${VIP_V4}/32" >/dev/null; then
		echo "host-2vm"
	else
		echo "inline-3vm"
	fi
}

check_no_prefix_leak_script() {
	cat <<'EOS'
set -euo pipefail
ROLE="$1"
for ip4 in 198.18.10.10 198.18.20.10 100.64.24.10 100.64.24.100 198.19.1.1 198.19.128.1 198.18.200.1; do
	out="$(ip -4 route get "${ip4}")"
	if grep -Eq '\bdev (ens19|tailscale0)\b' <<< "${out}"; then
		echo "LEAK(${ROLE}): IPv4 ${ip4} routed via OOB/Tailscale: ${out}" >&2
		exit 1
	fi
done
for ip6 in 2001:2:0:10::10 2001:2:0:20::10 2001:2:0:64::10 2001:2:0:a000::1 2001:2:0:a100::1 2001:2:0:c800::1; do
	out="$(ip -6 route get "${ip6}")"
	if grep -Eq '\bdev (ens19|tailscale0)\b' <<< "${out}"; then
		echo "LEAK(${ROLE}): IPv6 ${ip6} routed via OOB/Tailscale: ${out}" >&2
		exit 1
	fi
done
EOS
}

check_no_wildcard_binds_script() {
	cat <<'EOS'
set -euo pipefail
PORTS_RE=":(53|${1}|${2}|${3}|${4}|${5}|${6}|${7}|9000|9001|9002)\b"
# Check ss -tuln for wildcard (0.0.0.0, *, [::]) on benchmark service ports
listeners="$(ss -tulnH)"
BAD="$(awk '{print $1, $5}' <<< "${listeners}" | grep -E "${PORTS_RE}" | grep -E ' (0\.0\.0\.0|\*|\[::\]):' || true)"
if [ -n "${BAD}" ]; then
	echo "WILDCARD_BIND_DETECTED:" >&2
	echo "${BAD}" >&2
	exit 1
fi
systemctl is-active --quiet lapis-bench-iperf3-v4.service
systemctl is-active --quiet lapis-bench-iperf3-v6.service
iperf_listeners="$(ss -H -ltn "sport = :$7" | awk '{print $4}' | sort)"
expected="$(printf '%s\n' "$8:$7" "[$9]:$7" | sort)"
if [ "${iperf_listeners}" != "${expected}" ]; then
	echo "FAIL: expected only iperf3 listeners $8:$7 and [$9]:$7" >&2
	printf '%s\n' "${iperf_listeners}" >&2
	exit 1
fi
printf '  [OK] lapis-bench-iperf3-v4 and v6 active on %s:%s and [%s]:%s\n' "$8" "$7" "$9" "$7"
EOS
}

require_local_dut() {
	ip -4 addr show dev ens19 | grep -F "${MGMT_NODE2_IP}/" >/dev/null ||
		{ log_fail "node2:ens19 missing ${MGMT_NODE2_IP}"; return 1; }
}

run_preflight_check() {
	local active_mode
	active_mode="$(detect_active_mode)"
	local oob_target_ip target_ssh
	if [ "${active_mode}" = "host-2vm" ]; then
		oob_target_ip="${MGMT_NODE2_IP}"
		target_ssh="local"
	else
		oob_target_ip="${MGMT_NODE3_IP}"
		target_ssh="${NODE3_SSH}"
	fi

	log_step "Running dual-stack preflight check (active_mode=${active_mode}, oob_telemetry=${oob_target_ip})"

	# 1. Verify OOB ens19 untouched & zero lab-prefix leakage on node1, node2, (node3)
	check_cgnat_routing "${NODE2_OUT_IF}" "${CGNAT_V4_PREFIX}" node2
	bash -s -- "node2" <<< "$(check_no_prefix_leak_script)"
	ssh "${SSH_OPTS[@]}" "${NODE1_SSH}" bash -s -- "node1" <<< "$(check_no_prefix_leak_script)"
	if [ "${active_mode}" = "inline-3vm" ]; then
		ssh "${SSH_OPTS[@]}" "${NODE3_SSH}" bash -s -- "node3" <<< "$(check_no_prefix_leak_script)"
	fi
	log_ok "OOB ens19 intact & zero lab-prefix leakage onto default/Tailscale routes"

	# 2. Verify node1 state (ens18 DOWN, offloads OFF, benign+CGNAT pools, wrk)
	{
		declare -f check_offloads cgnat_rule_present check_cgnat_routing
		cat <<'EOS'
set -euo pipefail
N1_IF="$1"; N1_DOWN="$2"; B4="$3"; B6="$4"
if ip link show dev "${N1_DOWN}" 2>/dev/null | grep -F "state UP" >/dev/null; then
	echo "FAIL: node1:${N1_DOWN} is still UP" >&2; exit 1
fi
if ip -4 route show dev "${N1_DOWN}" 2>/dev/null | grep . >/dev/null; then
	echo "FAIL: node1:${N1_DOWN} still has IPv4 routes" >&2; exit 1
fi
addr4="$(ip -4 addr show dev "${N1_IF}")"
addr6="$(ip -6 addr show dev "${N1_IF}")"
grep -Fq "${B4}/32" <<< "${addr4}" || { echo "FAIL: missing ${B4} on ${N1_IF}" >&2; exit 1; }
grep -Fq "${B6}/128" <<< "${addr6}" || { echo "FAIL: missing ${B6} on ${N1_IF}" >&2; exit 1; }
grep -Fq "100.64.24.10/32" <<< "${addr4}" || { echo "FAIL: missing CGNAT pool on ${N1_IF}" >&2; exit 1; }
check_offloads "${N1_IF}"
check_cgnat_routing "${N1_IF}" "$5" node1
command -v wrk >/dev/null 2>&1 || { echo "FAIL: wrk not installed on node1" >&2; exit 1; }
EOS
	} | run_on "${NODE1_SSH}" "${NODE1_IF}" "${NODE1_DOWN_IF}" "${BENIGN_PRI_V4}" "${BENIGN_PRI_V6}" "${CGNAT_V4_PREFIX}"
	log_ok "node1 state verified (ens18 DOWN, offloads OFF, dual-stack benign+CGNAT pools, wrk present)"

	# 3. Verify node2 sysctls, offloads, and VIP placement
	check_offloads "${NODE2_OUT_IF}"
	if [ "${active_mode}" = "inline-3vm" ]; then
		[ "$(sysctl -n net.ipv4.ip_forward)" = "1" ] || { log_fail "node2 ip_forward != 1"; exit 1; }
		[ "$(sysctl -n net.ipv6.conf.all.forwarding)" = "1" ] || { log_fail "node2 ipv6.forwarding != 1"; exit 1; }
		for k in net.ipv4.conf.all.rp_filter net.ipv4.conf.default.rp_filter "net.ipv4.conf.${NODE2_OUT_IF}.rp_filter" "net.ipv4.conf.${NODE2_IN_IF}.rp_filter"; do
			[ "$(sysctl -n "${k}")" = "0" ] || { log_fail "node2 ${k} != 0"; exit 1; }
		done
		check_offloads "${NODE2_IN_IF}"
		{
			declare -f check_offloads cgnat_rule_present check_cgnat_routing
			cat <<'EOS'
set -euo pipefail
check_offloads "$1"
check_cgnat_routing "$1" "$2" node3
ip -4 addr show dev lo | grep -F " $3/32 " >/dev/null
ip -6 addr show dev lo | grep -F " $4/128 " >/dev/null
EOS
		} | run_on "${NODE3_SSH}" "${NODE3_IF}" "${CGNAT_V4_PREFIX}" "${VIP_V4}" "${VIP_V6}"
	else
		local n2_v4 n2_v6
		n2_v4="$(ip -4 addr show dev "${NODE2_OUT_IF}")"
		n2_v6="$(ip -6 addr show dev "${NODE2_OUT_IF}")"
		grep -Fq "${VIP_V4}/32" <<< "${n2_v4}" || { log_fail "host-2vm missing VIP ${VIP_V4} on ${NODE2_OUT_IF}"; exit 1; }
		grep -F "${VIP_V6}/128" <<< "${n2_v6}" | grep -F 'nodad' >/dev/null ||
			{ log_fail "host-2vm missing VIP ${VIP_V6} with nodad on ${NODE2_OUT_IF}"; exit 1; }
		wait_ipv6_dad_local "${NODE2_OUT_IF}"
	fi
	log_ok "node2 sysctls, offloads, and interface state verified (${active_mode})"

	# 4. Verify zero wildcard binds on target host & OOB telemetry endpoints
	run_on "${target_ssh}" "${HTTP_PORT}" "${HTTPS_PORT}" "${NGINX_STATUS_PORT}" "${DNS_METRICS_PORT}" \
		"${UDP_ECHO_STATUS_PORT}" "${BENCH_SSH_PORT}" "${IPERF3_PORT}" "${VIP_V4}" "${VIP_V6}" \
		<<< "$(check_no_wildcard_binds_script)"
	local nginx_st coredns_st udp_st
	nginx_st="$(curl -fsS --max-time 4 "http://${oob_target_ip}:${NGINX_STATUS_PORT}/nginx_status")" || {
		log_fail "nginx stub_status unreachable on ${oob_target_ip}:${NGINX_STATUS_PORT}"; exit 1;
	}
	grep -q "Active connections" <<< "${nginx_st}" || {
		log_fail "nginx stub_status unexpected payload on ${oob_target_ip}:${NGINX_STATUS_PORT}"; exit 1;
	}
	coredns_st="$(curl -fsS --max-time 4 "http://${oob_target_ip}:${DNS_METRICS_PORT}/metrics")" || {
		log_fail "coredns metrics unreachable on ${oob_target_ip}:${DNS_METRICS_PORT}"; exit 1;
	}
	grep -q "coredns_" <<< "${coredns_st}" || {
		log_fail "coredns metrics missing coredns_ series on ${oob_target_ip}:${DNS_METRICS_PORT}"; exit 1;
	}
	udp_st="$(curl -fsS --max-time 4 "http://${oob_target_ip}:${UDP_ECHO_STATUS_PORT}/status")" || {
		log_fail "udp_echo_srv status unreachable on ${oob_target_ip}:${UDP_ECHO_STATUS_PORT}"; exit 1;
	}
	python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("service") == "lapis_udp_echo_srv", d
for p in ("9000", "9001", "9002"):
    assert p in d.get("ports", {}), p
' <<< "${udp_st}" || { log_fail "udp_echo_srv JSON status invalid on ${oob_target_ip}:${UDP_ECHO_STATUS_PORT}"; exit 1; }
	log_ok "Target services strict VIP-bound (0 wildcards) & OOB telemetry healthy on ${oob_target_ip}"

	# 5. End-to-end dual-stack reachability from node1 benign IPs (198.18.10.10 & 2001:2:0:10::10) -> VIP
	ssh "${SSH_OPTS[@]}" "${NODE1_SSH}" bash -s -- \
		"${BENIGN_PRI_V4}" "${BENIGN_PRI_V6}" "${VIP_V4}" "${VIP_V6}" \
		"${HTTP_PORT}" "${HTTPS_PORT}" "${DNS_PORT}" "${DNS_ZONE}" \
		"${UDP_ECHO_PORTS}" "${BENCH_SSH_PORT}" "${IPERF3_PORT}" <<'EOS'
set -euo pipefail
SRC4="$1"; SRC6="$2"; VIP4="$3"; VIP6="$4"
HTTP_P="$5"; HTTPS_P="$6"; DNS_P="$7"; ZONE="$8"
UDP_PORTS="$9"; SSH_P="${10}"; IPERF_P="${11}"

# Ping IPv4 + IPv6
ping -c 2 -W 2 -I "${SRC4}" "${VIP4}" >/dev/null
ping -6 -c 2 -W 2 -I "${SRC6}" "${VIP6}" >/dev/null
echo "  [OK] ICMPv4 + ICMPv6 ping (${SRC4}/${SRC6} -> ${VIP4}/${VIP6})"

# HTTP :8080 (IPv4 + IPv6)
body="$(curl -fsS --max-time 4 --interface "${SRC4}" "http://${VIP4}:${HTTP_P}/")"
grep -q "LAPIS-BENCH-OK" <<< "${body}"
body="$(curl -fsS -g --max-time 4 --interface "${SRC6}" "http://[${VIP6}]:${HTTP_P}/")"
grep -q "LAPIS-BENCH-OK" <<< "${body}"
echo "  [OK] HTTP :${HTTP_P} dual-stack verified"

# HTTPS :8443 TLS 1.3 + HTTP/2 (IPv4 + IPv6)
body="$(curl -fsSk --http2 --tlsv1.3 --max-time 4 --interface "${SRC4}" "https://${VIP4}:${HTTPS_P}/")"
grep -q "LAPIS-BENCH-OK" <<< "${body}"
body="$(curl -fsSk -g --http2 --tlsv1.3 --max-time 4 --interface "${SRC6}" "https://[${VIP6}]:${HTTPS_P}/")"
grep -q "LAPIS-BENCH-OK" <<< "${body}"
echo "  [OK] HTTPS :${HTTPS_P} (HTTP/2 + TLS 1.3) dual-stack verified"

# DNS :53 UDP + TCP (IPv4 + IPv6)
ans="$(dig +short +time=2 +tries=2 -b "${SRC4}" "@${VIP4}" -p "${DNS_P}" "${ZONE}" A)"
grep -Fxq "${VIP4}" <<< "${ans}"
ans="$(dig +short +tcp +time=2 +tries=2 -b "${SRC4}" "@${VIP4}" -p "${DNS_P}" "${ZONE}" A)"
grep -Fxq "${VIP4}" <<< "${ans}"
ans="$(dig +short +time=2 +tries=2 -b "${SRC6}" "@${VIP6}" -p "${DNS_P}" "${ZONE}" AAAA)"
grep -Fxq "${VIP6}" <<< "${ans}"
ans="$(dig +short +tcp +time=2 +tries=2 -b "${SRC6}" "@${VIP6}" -p "${DNS_P}" "${ZONE}" AAAA)"
grep -Fxq "${VIP6}" <<< "${ans}"
echo "  [OK] DNS :${DNS_P} (UDP+TCP, A/AAAA) dual-stack verified"

# UDP Echo :9000,9001,9002 (IPv4 + IPv6) + SSH :2222 banner (IPv4 + IPv6)
python3 - "${SRC4}" "${SRC6}" "${VIP4}" "${VIP6}" "${UDP_PORTS}" "${SSH_P}" "${IPERF_P}" <<'PY'
import socket, sys
src4, src6, vip4, vip6, ports_csv, ssh_port, iperf_port = sys.argv[1:]
ports = [int(p) for p in ports_csv.split(",") if p.strip()]
ssh_p = int(ssh_port)

for p in ports:
    msg = f"lapis-v4-{p}".encode()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s4:
        s4.settimeout(2.0)
        s4.bind((src4, 0))
        s4.sendto(msg, (vip4, p))
        data, _ = s4.recvfrom(512)
        assert data == msg, f"v4 udp {p}: {data!r}"
    msg6 = f"lapis-v6-{p}".encode()
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s6:
        s6.settimeout(2.0)
        s6.bind((src6, 0))
        s6.sendto(msg6, (vip6, p))
        data, _ = s6.recvfrom(512)
        assert data == msg6, f"v6 udp {p}: {data!r}"

for fam, src, dst in ((socket.AF_INET, src4, vip4), (socket.AF_INET6, src6, vip6)):
    with socket.socket(fam, socket.SOCK_STREAM) as st:
        st.settimeout(3.0)
        st.bind((src, 0))
        st.connect((dst, ssh_p))
        banner = st.recv(128)
        assert banner.startswith(b"SSH-2.0-"), f"bad ssh banner from {dst}:{ssh_p}: {banner!r}"
    with socket.socket(fam, socket.SOCK_STREAM) as st:
        st.settimeout(3.0)
        st.bind((src, 0))
        st.connect((dst, int(iperf_port)))

print(f"  [OK] UDP Echo {ports}, SSH :{ssh_p} and iperf3 TCP :{iperf_port} dual-stack verified")
PY
EOS

	# 6. Verify LAPIS running config readiness (protected_ip & bogon exemptions)
	local ctl
	ctl="$(resolve_lapisctl)"
	if [ -n "${ctl}" ] && sudo -n test -S "${CTL_SOCKET}"; then
		local cfg svcs gateway
		gateway="$(gateway_for_mode "${active_mode}")"
		cfg="$(sudo -n "${ctl}" --socket "${CTL_SOCKET}" GET running-config)"
		svcs="$(sudo -n "${ctl}" --socket "${CTL_SOCKET}" GET services)"
		grep -Fxq "protected=${VIP_V4}" <<< "${cfg}" || {
			log_fail "LAPIS running config protected_ip != ${VIP_V4}"; exit 1;
		}
		grep -Fxq "gateway=${gateway}" <<< "${cfg}" || {
			log_fail "LAPIS running config gateway_ip != ${gateway}"; exit 1;
		}
		grep -Fq "198.18.10.0,255.255.255.0" <<< "${cfg}" || {
			log_fail "LAPIS running config missing bogon exemption 198.18.10.0/24"; exit 1;
		}
		grep -Fq "100.64.24.0,255.255.255.0" <<< "${cfg}" || {
			log_fail "LAPIS running config missing bogon exemption 100.64.24.0/24"; exit 1;
		}
		grep -Fq "198.19.0.0,255.255.0.0" <<< "${cfg}" || {
			log_fail "LAPIS running config missing bogon exemption 198.19.0.0/16"; exit 1;
		}
		grep -Fq "198.18.200.0,255.255.255.0" <<< "${cfg}" || {
			log_fail "LAPIS running config missing bogon exemption 198.18.200.0/24"; exit 1;
		}
		for p in "${DNS_PORT}" ${UDP_ECHO_PORTS//,/ }; do
			grep -Fq "ip=${VIP_V4} port=${p} proto=udp" <<< "${svcs}" || {
				log_fail "LAPIS running config missing UDP service ${VIP_V4}:${p}"; exit 1;
			}
		done
		log_ok "LAPIS running config verified (protected=${VIP_V4}, gateway=${gateway}, bogon exemptions, VIP UDP services)"
	else
		log_ok "LAPIS daemon socket not active during check (network + target services verified)"
	fi

	printf '\nPREFLIGHT PASS (%s): dual-stack IPv4+IPv6 transit, VIP target services, OOB isolation, and LAPIS config verified.\n' "${active_mode}"
}

require_local_dut
case "${MODE}" in
	inline-3vm)
		provision_node1
		provision_node2_inline
		provision_node3
		if [ "${ALIGN_LAPIS}" -eq 1 ]; then
			align_lapis_config_local "${MODE}"
		fi
		run_preflight_check
		;;
	host-2vm)
		stop_node3_bench_services
		provision_node1
		provision_node2_host2vm
		if [ "${ALIGN_LAPIS}" -eq 1 ]; then
			align_lapis_config_local "${MODE}"
		fi
		run_preflight_check
		;;
	check)
		run_preflight_check
		;;
	teardown)
		stop_bench_services
		stop_node3_bench_services
		;;
esac

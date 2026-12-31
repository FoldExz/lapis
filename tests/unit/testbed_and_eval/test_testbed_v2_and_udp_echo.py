#!/usr/bin/env python3
"""Unit tests for LAPIS v2 dual-stack testbed config, setup_testbed_v2.sh, udp_echo_srv.c, and active helpers."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import urllib.request

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "common"))

import bpf_metrics  # noqa: E402
import env as testbed_env  # noqa: E402
import node1_util  # noqa: E402
import runner_util  # noqa: E402
from experiments.benchmarks import baselines, engine_names  # noqa: E402


class TestConfigEnvDualStack(unittest.TestCase):
    def test_config_env_and_example_are_set_u_safe_and_consistent(self):
        for rel in ("experiments/testbed/config.env", "experiments/testbed/config.env.example"):
            cfg_path = ROOT / rel
            if rel.endswith("config.env") and not cfg_path.is_file():
                continue
            with self.subTest(config=rel):
                proc = subprocess.run(
                    [
                        "bash",
                        "-uc",
                        f'source "{cfg_path}" && printf "%s|%s|%s|%s|%s|%s|%s\\n" '
                        '"$LAPIS_VIP_V4" "$LAPIS_VIP_V6" "$LAPIS_BENCH_V4_PREFIX" '
                        '"$LAPIS_CGNAT_V4_PREFIX" "$LAPIS_BENCH_V6_PREFIX" "$LAPIS_RUN_BIN" "$LAPIS_IPERF3_PORT"',
                    ],
                    env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
                    capture_output=True,
                    text=True,
                    check=True,
                )
                fields = proc.stdout.strip().split("|")
                self.assertEqual(fields[0], "198.18.20.10")
                self.assertEqual(fields[1], "2001:2:0:20::10")
                self.assertEqual(fields[2], "198.18.0.0/15")
                self.assertEqual(fields[3], "100.64.24.0/24")
                self.assertEqual(fields[4], "2001:2::/48")
                self.assertTrue(fields[5].endswith("/build/lapis_run"), fields[5])
                self.assertEqual(fields[6], "5201")

    def test_python_env_loader_expands_shell_defaults(self):
        loaded = testbed_env.load_env(ROOT / "experiments/testbed/config.env.example", override=False)
        self.assertEqual(loaded["LAPIS_VIP_V4"], "198.18.20.10")
        self.assertEqual(loaded["LAPIS_VIP_V6"], "2001:2:0:20::10")
        self.assertEqual(loaded["LAPIS_IPERF3_PORT"], "5201")
        self.assertNotIn("${", loaded["LAPIS_RUN_BIN"])
        self.assertTrue(loaded["LAPIS_RUN_BIN"].endswith("/build/lapis_run"))
        self.assertNotIn("${", loaded["LAPIS_REMOTE_DIR"])


class TestSetupTestbedV2Script(unittest.TestCase):
    SCRIPT = ROOT / "experiments/testbed/setup_testbed_v2.sh"

    def test_bash_syntax_help_and_mode_validation(self):
        subprocess.run(["bash", "-n", str(self.SCRIPT)], check=True)
        help_res = subprocess.run(["bash", str(self.SCRIPT), "--help"], capture_output=True, text=True, check=True)
        self.assertIn("inline-3vm", help_res.stdout)
        self.assertIn("host-2vm", help_res.stdout)
        self.assertIn("check", help_res.stdout)

        bad_res = subprocess.run(["bash", str(self.SCRIPT), "--mode", "invalid-mode"], capture_output=True, text=True)
        self.assertEqual(bad_res.returncode, 2)

    def test_strict_vip_binding_and_oob_safety_invariants(self):
        text = self.SCRIPT.read_text(encoding="utf-8")
        # Target daemons must never bind wildcards
        self.assertNotIn("listen 0.0.0.0", text)
        self.assertNotIn("listen [::]", text)
        self.assertNotIn("ListenAddress 0.0.0.0", text)
        self.assertNotIn("ListenAddress ::", text)
        # Strict VIP-bound listeners and OOB telemetry addresses must be present
        self.assertIn("listen ${VIP_V4}:${HTTP_PORT} backlog=65535;", text)
        self.assertIn("listen [${VIP_V6}]:${HTTPS_PORT} ssl http2 ipv6only=on backlog=65535;", text)
        self.assertIn("bind ${VIP_V4} ${VIP_V6}", text)
        self.assertIn("ListenAddress ${VIP_V4}:${BENCH_SSH_PORT}", text)
        self.assertIn("ListenAddress [${VIP_V6}]:${BENCH_SSH_PORT}", text)
        self.assertIn("--bind-v4 ${VIP_V4} --bind-v6 ${VIP_V6}", text)
        self.assertIn("MGMT_NODE2_IP", text)
        self.assertIn("MGMT_NODE3_IP", text)
        # Node 3 Target Plane hardening (RFC 9411 §4.2): raw (-300) notrack, 10GbE sysctls, iperf3 pool
        self.assertIn("table inet lapis_node3_raw", text)
        self.assertIn("ct state untracked accept", text)
        self.assertIn("net.core.somaxconn=65535", text)
        self.assertIn("net.core.rmem_max=67108864", text)
        self.assertIn("net.core.netdev_budget=600", text)
        self.assertIn("lapis-bench-iperf3-${family}@.service", text)
        self.assertIn("--pin-cpus", text)
        self.assertIn("lapis_txgen.c", text)

    def run_function_fixture(self, commands):
        definitions, dispatch, _ = self.SCRIPT.read_text().partition("\nrequire_local_dut\n")
        self.assertTrue(dispatch, "expected the provisioner to guard its main dispatch")
        with tempfile.TemporaryDirectory(prefix="lapis-setup-test-") as tmp:
            fixture = Path(tmp) / "fixture.sh"
            fixture.write_text(f"{definitions}\n{commands}")
            return subprocess.run(
                ["bash", str(fixture), "--config", str(ROOT / "experiments/testbed/config.env.example")],
                text=True, capture_output=True, timeout=5,
            )

    def test_cgnat_rules_are_idempotent_and_reject_tailscale_route(self):
        result = self.run_function_fixture(r"""
fixture_rules=$'5000:\tfrom all to 100.64.24.0/24 lookup main'
ip() {
    case "$*" in
        "-4 rule show pref 5000") printf '%s\n' "$fixture_rules" ;;
        "-4 route get 100.64.24.10") printf '100.64.24.10 dev %s src 192.168.10.2\n' "$route_dev" ;;
        *) return 99 ;;
    esac
}
sudo() {
    [ "$*" = "-n ip -4 rule add from 100.64.24.0/24 lookup main pref 5000" ] || return 99
    fixture_rules+=$'\n5000:\tfrom 100.64.24.0/24 lookup main'
    echo added
}
ensure_cgnat_rules "$CGNAT_V4_PREFIX"
ensure_cgnat_rules "$CGNAT_V4_PREFIX"
route_dev=ens18
check_cgnat_routing ens18 "$CGNAT_V4_PREFIX" node2
route_dev=tailscale0
if check_cgnat_routing ens18 "$CGNAT_V4_PREFIX" node2; then exit 1; fi
""")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines().count("added"), 1)
        self.assertIn("data-plane route via ens18", result.stdout)
        self.assertIn("dev tailscale0", result.stderr)

    def test_offload_preflight_reads_effective_state(self):
        result = self.run_function_fixture(r"""
ethtool() {
    [ "$*" = "-k ens18" ] || return 99
    printf '%s\n' "generic-receive-offload: off" "generic-segmentation-offload: off" \
        "tcp-segmentation-offload: off" "large-receive-offload: off [fixed]" "rx-vlan-offload: $vlan"
}
vlan=off
check_offloads ens18
vlan=on
if check_offloads ens18; then exit 1; fi
""")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("rx-vlan-offload is not off", result.stderr)

    def test_configure_nic_10g_ixgbe_uses_sdfn_and_rejects_flag_t(self):
        result = self.run_function_fixture(r"""
nproc() { echo 8; }
ethtool() {
    case "$1" in
        -i) echo "driver: ixgbe" ;;
        -l) printf 'Channel parameters for eth0:\nPre-set maximums:\nCombined:\t16\n' ;;
        -A|-G|-L) printf 'ethtool %s\n' "$*" ;;
        -N)
            case "$5" in
                *t*) echo "ERR: ixgbe rejects RXH_L3_PROTO flag 't' with -EINVAL" >&2; return 95 ;;
            esac
            printf 'ethtool %s\n' "$*"
            ;;
        *) return 99 ;;
    esac
}
ip() { printf 'ip %s\n' "$*"; }
systemctl() { return 1; }
sudo() { shift; "$@"; }
configure_nic_10g_ixgbe eth0 4tuple
configure_nic_10g_ixgbe eth0 2tuple
""")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ethtool -N eth0 rx-flow-hash tcp4 sdfn", result.stdout)
        self.assertIn("ethtool -N eth0 rx-flow-hash tcp6 sdfn", result.stdout)
        self.assertIn("ethtool -N eth0 rx-flow-hash udp4 sdfn", result.stdout)
        self.assertIn("ethtool -N eth0 rx-flow-hash udp6 sdfn", result.stdout)
        self.assertIn("ethtool -N eth0 rx-flow-hash udp4 sd", result.stdout)
        self.assertNotIn("sdft", result.stdout)

    def test_configure_and_check_nic_virtio_mq_dut_and_endpoint_irq_pinning(self):
        result = self.run_function_fixture(r"""
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export SYSFS_NET_ROOT="$tmp/sys_net"
export PROC_ROOT="$tmp/proc"
mkdir -p "$PROC_ROOT" "$tmp/pci/virtio1" "$tmp/pci/virtio0"
mkdir -p "$SYSFS_NET_ROOT/enp2s0/queues/rx-0" "$SYSFS_NET_ROOT/enp2s0/queues/rx-1" \
         "$SYSFS_NET_ROOT/enp2s0/queues/rx-2" "$SYSFS_NET_ROOT/enp2s0/queues/rx-3"
ln -s "$tmp/pci/virtio1" "$SYSFS_NET_ROOT/enp2s0/device"
for q in 0 1 2 3; do echo "f" > "$SYSFS_NET_ROOT/enp2s0/queues/rx-$q/rps_cpus"; done

cat > "$PROC_ROOT/interrupts" <<'INT'
           CPU0       CPU1       CPU2       CPU3
 48:          0          0          0          0 PCI-MSIX-0000:01:00.0   1-edge      virtio0-input.0
 49:          0          0          0          0 PCI-MSIX-0000:01:00.0   2-edge      virtio0-output.0
 51:          0          0          0          0 PCI-MSIX-0000:02:00.0   1-edge      virtio1-input.0
 52:          0          0          0          0 PCI-MSIX-0000:02:00.0   2-edge      virtio1-output.0
 53:          0          0          0          0 PCI-MSIX-0000:02:00.0   3-edge      virtio1-input.1
 54:          0          0          0          0 PCI-MSIX-0000:02:00.0   4-edge      virtio1-output.1
 55:          0          0          0          0 PCI-MSIX-0000:02:00.0   5-edge      virtio1-input.2
 56:          0          0          0          0 PCI-MSIX-0000:02:00.0   6-edge      virtio1-output.2
 57:          0          0          0          0 PCI-MSIX-0000:02:00.0   7-edge      virtio1-input.3
 58:          0          0          0          0 PCI-MSIX-0000:02:00.0   8-edge      virtio1-output.3
 59:          0          0          0          0 PCI-MSIX-0000:02:00.0   9-edge      virtio1-input.4
 60:          0          0          0          0 PCI-MSIX-0000:02:00.0  10-edge      virtio1-output.4
INT
for irq in 48 49 51 52 53 54 55 56 57 58 59 60; do
    mkdir -p "$PROC_ROOT/irq/$irq"
    echo "0-3" > "$PROC_ROOT/irq/$irq/smp_affinity_list"
done

MAX_Q=8
CUR_Q=8
IRQBAL_ACTIVE=1
nproc() { echo 4; }
systemctl() {
    case "$*" in
        "is-active --quiet irqbalance.service") [ "$IRQBAL_ACTIVE" -eq 1 ] ;;
        "stop irqbalance.service") IRQBAL_ACTIVE=0; echo "stopped_irqbalance" ;;
        *) return 1 ;;
    esac
}
ethtool() {
    case "$1" in
        -i) echo "driver: virtio_net" ;;
        -l) printf 'Channel parameters for %s:\nPre-set maximums:\nCombined:\t%s\nCurrent hardware settings:\nCombined:\t%s\n' "$2" "$MAX_Q" "$CUR_Q" ;;
        -L) CUR_Q="$4"; printf 'ethtool %s\n' "$*" ;;
        *) return 99 ;;
    esac
}
sudo() { shift; "$@"; }

# 1. DUT mode (max=8 -> combined=4, spare_tx=4, irqbalance stopped, rps cleared, IRQs 51..60 pinned round-robin, mgmt 48/49 untouched)
configure_nic_virtio_mq enp2s0 dut
[ "$CUR_Q" = "4" ]
[ "$IRQBAL_ACTIVE" -eq 0 ]
[ "$(cat "$PROC_ROOT/irq/48/smp_affinity_list")" = "0-3" ]
[ "$(cat "$PROC_ROOT/irq/51/smp_affinity_list")" = "0" ]
[ "$(cat "$PROC_ROOT/irq/52/smp_affinity_list")" = "0" ]
[ "$(cat "$PROC_ROOT/irq/57/smp_affinity_list")" = "3" ]
[ "$(cat "$PROC_ROOT/irq/58/smp_affinity_list")" = "3" ]
# Spare XDP queue pair 4 (IRQs 59/60) is activated by Linux virtnet_xdp_set() and must be pinned to 4%4=0.
[ "$(cat "$PROC_ROOT/irq/59/smp_affinity_list")" = "0" ]
[ "$(cat "$PROC_ROOT/irq/60/smp_affinity_list")" = "0" ]
check_nic_virtio_mq enp2s0 dut

# 2. Negative checks: DUT combined > max/2, non-zero RPS, mispinned active or spare IRQ, active irqbalance
CUR_Q=8
if check_nic_virtio_mq enp2s0 dut 2>/dev/null; then echo "ERR_COMBINED"; exit 1; fi
CUR_Q=4
echo "f" > "$SYSFS_NET_ROOT/enp2s0/queues/rx-0/rps_cpus"
if check_nic_virtio_mq enp2s0 dut 2>/dev/null; then echo "ERR_RPS"; exit 1; fi
echo "0" > "$SYSFS_NET_ROOT/enp2s0/queues/rx-0/rps_cpus"
echo "0-3" > "$PROC_ROOT/irq/53/smp_affinity_list"
if check_nic_virtio_mq enp2s0 dut 2>/dev/null; then echo "ERR_AFF"; exit 1; fi
echo "1" > "$PROC_ROOT/irq/53/smp_affinity_list"
echo "0-3" > "$PROC_ROOT/irq/59/smp_affinity_list"
if check_nic_virtio_mq enp2s0 dut 2>/dev/null; then echo "ERR_SPARE_AFF"; exit 1; fi
echo "0" > "$PROC_ROOT/irq/59/smp_affinity_list"
mv "$PROC_ROOT/irq/51/smp_affinity_list" "$PROC_ROOT/irq/51/smp_affinity_list.bak"
if check_nic_virtio_mq enp2s0 dut 2>/dev/null; then echo "ERR_MISSING_ACTIVE_AFF"; exit 1; fi
mv "$PROC_ROOT/irq/51/smp_affinity_list.bak" "$PROC_ROOT/irq/51/smp_affinity_list"
IRQBAL_ACTIVE=1
if check_nic_virtio_mq enp2s0 dut 2>/dev/null; then echo "ERR_IRQBAL"; exit 1; fi
IRQBAL_ACTIVE=0

# 3. Endpoint mode (max=4, cur=4 -> idempotent no ethtool -L call, check passes)
MAX_Q=4
CUR_Q=4
configure_nic_virtio_mq enp2s0 endpoint
check_nic_virtio_mq enp2s0 endpoint

# 4. Single-queue guest (max=1 -> backward-compat no-op)
MAX_Q=1
CUR_Q=1
configure_nic_virtio_mq enp2s0 dut
check_nic_virtio_mq enp2s0 dut
echo "ALL_VIRTIO_MQ_OK"
""")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ethtool -L enp2s0 combined 4", result.stdout)
        self.assertIn("virtio_net enp2s0 (dut) combined=4/8 spare_tx=4 irq_pin=q0..7->cpu0..3 rps=0", result.stdout)
        self.assertIn("virtio_net enp2s0 (endpoint) combined=4/4 spare_tx=0 irq_pin=q0..3->cpu0..3 rps=0", result.stdout)
        self.assertIn("ALL_VIRTIO_MQ_OK", result.stdout)

    def test_assert_non_management_and_dynamic_iperf_pool_stop(self):
        result = self.run_function_fixture(r"""
ip() {
    case "$*" in
        "-4 route show default dev eth_lab"|"-6 route show default dev eth_lab") ;;
        "-o -4 addr show dev eth_lab") echo "2: eth_lab inet 192.168.10.1/24" ;;
        "-o -6 addr show dev eth_lab") echo "2: eth_lab inet6 2001:2:0:1::1/64" ;;
        "-4 route show default dev eth_v6mgmt"|"-6 route show default dev eth_v6mgmt") ;;
        "-o -4 addr show dev eth_v6mgmt") ;;
        "-o -6 addr show dev eth_v6mgmt") echo "3: eth_v6mgmt inet6 fd00:10::101/64" ;;
        *) return 99 ;;
    esac
}
LAPIS_MGMT_IFACE=ens19
assert_non_management eth_lab 10.0.0.101
if assert_non_management ens19 10.0.0.101; then exit 1; fi
if assert_non_management eth_v6mgmt 10.0.0.101; then exit 1; fi
systemctl() { echo loaded; }
sudo() { printf '%s\n' "$*"; }
stop_bench_services 5301
""")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("lapis-bench-iperf3-v4@5302.service", result.stdout)
        self.assertIn("lapis-bench-iperf3-v6@5304.service", result.stdout)
        self.assertIn("configured as management interface", result.stderr)
        self.assertIn("IPv6 management address", result.stderr)

    def test_gateway_per_mode_and_iperf_units_stop(self):
        result = self.run_function_fixture(r"""
gateway_for_mode inline-3vm
gateway_for_mode host-2vm
systemctl() { echo loaded; }
sudo() { printf '%s\n' "$*"; }
stop_bench_services
""")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines()[:2], ["192.168.10.2", "192.168.10.1"])
        for family in ("v4", "v6"):
            self.assertIn(f"systemctl stop lapis-bench-iperf3-{family}.service", result.stdout)
        text = self.SCRIPT.read_text()
        self.assertIn('addr replace "${VIP_V6}/128" dev "${NODE2_OUT_IF}" nodad', text)
        self.assertIn('ExecStart=$(command -v iperf3) -s -B ${vip} -p ${IPERF3_PORT}', text)

    def test_iperf_preflight_requires_two_vip_listeners_and_detects_wildcards(self):
        result = self.run_function_fixture(r"""
check_listeners() {
    {
        cat <<'MOCK'
systemctl() {
    case "$*" in
        "is-active --quiet lapis-bench-iperf3-v4.service"|"is-active --quiet lapis-bench-iperf3-v6.service") ;;
        *) return 99 ;;
    esac
}
ss() {
    case "$*" in
        "-tulnH")
            if [ "$fixture" = wildcard ]; then echo 'tcp LISTEN 0 4096 *:5201 *:*'; fi ;;
        "-H -ltn sport = :5201")
            echo 'LISTEN 0 4096 198.18.20.10:5201 0.0.0.0:*'
            if [ "$fixture" = dual ]; then echo 'LISTEN 0 4096 [2001:2:0:20::10]:5201 [::]:*'; fi ;;
        *) return 99 ;;
    esac
}
MOCK
        check_no_wildcard_binds_script
    } | fixture="$1" bash -s -- 8080 8443 8081 9153 9190 2222 5201 "$VIP_V4" "$VIP_V6"
}
check_listeners dual
if check_listeners missing; then exit 1; fi
if check_listeners wildcard; then exit 1; fi
""")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("[2001:2:0:20::10]:5201", result.stdout)
        self.assertIn("expected only iperf3 listeners", result.stderr)
        self.assertIn("WILDCARD_BIND_DETECTED", result.stderr)


class TestBenchmarkEngineContracts(unittest.TestCase):
    def test_lapis_selectors_tracks_and_aliases(self):
        expected = {
            f"lapis-{mode}-{model}": (mode, model)
            for mode in ("macro-only", "two-tier")
            for model in ("rule", "hst", "loda", "dt", "rf", "mlp")
        }
        expected["lapis-shadow-rule"] = ("shadow", "rule")
        self.assertEqual(engine_names.LAPIS_ENGINE_SPECS, expected)
        self.assertIsInstance(engine_names.SUPERVISED_LAPIS_ENGINES, frozenset)
        supervised = {selector for selector, (_, model) in expected.items() if model in {"dt", "rf", "mlp"}}
        self.assertEqual(engine_names.SUPERVISED_LAPIS_ENGINES, supervised)
        tracks = engine_names.LAPIS_ENGINE_TRACKS
        self.assertEqual(tracks.keys(), expected.keys())
        self.assertEqual({name for name, track in tracks.items() if track == "supervised_reference_ml"}, supervised)
        self.assertEqual({name for name, track in tracks.items() if track == "deterministic"},
                         {"lapis-macro-only-rule", "lapis-shadow-rule"})
        self.assertEqual({name for name, track in tracks.items() if track == "adaptive_inline_ml"},
                         expected.keys() - supervised - {"lapis-macro-only-rule", "lapis-shadow-rule"})
        self.assertEqual(len(engine_names.LEGACY_LAPIS_ENGINE_ALIASES), 7)
        for alias, canonical in engine_names.LEGACY_LAPIS_ENGINE_ALIASES.items():
            self.assertEqual(engine_names.canonical_lapis_engine_name(alias), canonical)
            self.assertEqual(engine_names.LAPIS_ENGINE_SPECS_WITH_ALIASES[alias], expected[canonical])

    def test_comparator_capabilities(self):
        names = {
            "none", "nftables", "nftables-tuned", "xdpfw", "xdp-filter", "ebpf-firewall",
            "suricata", "suricata-tuned", "snort3", "snort3-tuned",
        }
        self.assertEqual(baselines.BASELINE_CAPABILITIES.keys(), names)
        for engine, caps in baselines.BASELINE_CAPABILITIES.items():
            with self.subTest(engine=engine):
                self.assertEqual(caps.keys(), {"inline", "host", "ipv4", "ipv6"})
                self.assertIs(caps["inline"], True)
                self.assertIs(caps["host"], True)
                self.assertIs(caps["ipv4"], True)
                self.assertIs(caps["ipv6"], engine != "ebpf-firewall")

    def test_tuned_nftables_synproxy_and_counter_parsing(self):
        rules = baselines.render_nftables_tuned_ruleset("ens18", "ens20", hook="forward")
        self.assertIn("synproxy mss 1460 wscale 7 sack-perm", rules)
        self.assertIn("synproxy mss 1440 wscale 7 sack-perm", rules)
        self.assertNotIn("timestamp sack-perm", rules)
        self.assertIn('tcp flags & (fin|syn|rst|ack) == syn notrack', rules)
        self.assertIn('comment "drop_udp_agg"', rules)
        parsed = baselines.parse_nftables_table_counters({
            "nftables": [
                {"rule": {"comment": "synproxy_challenge", "expr": [
                    {"counter": {"packets": 500, "bytes": 30000}},
                    {"synproxy": {"mss": 1460}},
                ]}},
                {"rule": {"comment": "drop_synproxy_invalid", "expr": [
                    {"counter": {"packets": 12, "bytes": 720}},
                    {"drop": None},
                ]}},
            ]
        })
        self.assertEqual(parsed["synproxy_packets"], 500)
        self.assertEqual(parsed["drop_packets"], 12)

    def test_dual_stack_nftables_raw_hook(self):
        for hook in ("forward", "input"):
            with self.subTest(hook=hook):
                rules = baselines.render_nftables_ruleset("ens18", "ens20", hook=hook)
                self.assertIn("table inet lapis_bench", rules)
                self.assertIn("type filter hook prerouting priority raw", rules)
                self.assertIn("ip daddr 198.18.20.10 jump", rules)
                self.assertIn("ip6 daddr 2001:2:0:20::10 jump", rules)
                self.assertIn("set flood_syn { type ipv4_addr;", rules)
                self.assertIn("set flood_syn_v6 { type ipv6_addr;", rules)
                self.assertIn("icmpv6 type echo-request", rules)
                self.assertIn("packet-too-big", rules)
                reply = 'iifname "ens20"' if hook == "forward" else 'oifname "ens18"'
                self.assertIn(f"{reply} ip saddr 198.18.20.10 notrack", rules)
                self.assertIn(f"{reply} ip6 saddr 2001:2:0:20::10 notrack", rules)

    def test_dual_stack_xdpfw_and_ips_configs(self):
        with tempfile.TemporaryDirectory(prefix="lapis-baselines-") as tmp:
            cfg = baselines.write_baseline_configs("xdpfw", Path(tmp) / "xdpfw", "ens18")
            rules = cfg["config"].read_text()
            self.assertEqual(rules.count('dst_ip = "198.18.20.10"'), 12)
            self.assertEqual(rules.count('dst_ip6 = "2001:2:0:20::10"'), 12)
            self.assertEqual(rules.count("ip_pps = 300L, tcp_syn = true, tcp_ack = false"), 2)
            self.assertEqual(rules.count("ip_pps = 300L, tcp_rst = true"), 2)
            self.assertEqual(rules.count("ip_pps = 300L"), 6)
            self.assertEqual(rules.count("udp_sport = 53, flow_pps = 40L"), 2)
            self.assertEqual(rules.count("udp_dport = 53, flow_pps = 60L"), 2)
            self.assertEqual(rules.count("udp_sport = 123, flow_pps = 40L"), 2)
            self.assertIn("icmp_type = 8, flow_pps = 20L", rules)
            self.assertIn("icmp_type = 128, flow_pps = 20L", rules)
            self.assertEqual(rules.count("flow_pps = 300L"), 2)
            for engine in ("suricata", "snort3"):
                for hook in ("forward", "input"):
                    with self.subTest(engine=engine, hook=hook):
                        cfg = baselines.write_baseline_configs(
                            engine, Path(tmp) / engine / hook, "ens18", "ens20", hook=hook,
                        )
                        rules = cfg["rules"].read_text()
                        queue = cfg["nfq_nft"].read_text()
                        self.assertIn("drop tcp any any -> [198.18.20.10,2001:2:0:20::10]", rules)
                        self.assertIn("drop udp any !53 -> [198.18.20.10,2001:2:0:20::10] !53", rules)
                        self.assertIn("drop udp any any -> [198.18.20.10,2001:2:0:20::10] 53", rules)
                        if engine == "snort3":
                            self.assertIn("fragoffset:>0;", rules)
                        else:
                            self.assertIn("ip_proto:44;", rules)
                        icmp = "icmpv6" if engine == "suricata" else "icmp"
                        self.assertRegex(rules, rf"(?m)^drop {icmp} .*2001:2:0:20::10 .*itype:128;")
                        self.assertIn(f"hook {hook}", queue)
                        self.assertIn('iifname "ens18" ip daddr 198.18.20.10 counter queue to symhash mod 2 comment', queue)
                        self.assertIn('iifname "ens18" ip6 daddr 2001:2:0:20::10 counter queue to symhash mod 2 comment', queue)
                        self.assertNotIn("bypass", queue)
                        if engine == "suricata":
                            self.assertIn("fail-open: no", cfg["yaml"].read_text())
                        else:
                            self.assertNotIn("fail_open", cfg["lua"].read_text())

    def test_nfq_counters_include_both_families(self):
        data = {"nftables": [
            {"rule": {"comment": "nfq_enqueue", "expr": [{"counter": {"packets": n, "bytes": n * 64}}]}}
            for n in (3, 7)
        ]}
        stats = baselines.parse_nftables_table_counters(data)
        self.assertEqual(stats["by_comment"]["nfq_enqueue"], {"packets": 10, "bytes": 640, "drop": False})

    def test_xdp_filter_uses_only_exact_source_ips(self):
        calls = []
        runner = runner_util.DryRunner(out=calls.append)
        with tempfile.TemporaryDirectory(prefix="lapis-xdp-filter-") as tmp, patch.object(
            baselines, "detect_tools", return_value={"xdp-filter": {"path": None}},
        ):
            with baselines.activate_baseline(
                "xdp-filter", tmp, "ens18", "ens20", runner, dry_run=True,
                attacker_source_ips=["198.19.1.1", "100.64.24.100", "2001:2:0:a000::1", "100.64.24.100"],
            ):
                pass
            self.assertIn("-p allow", calls[0])
            self.assertIn("-f ipv4,ipv6", calls[0])
            self.assertEqual(sum('ip -m src "$ip"' in call for call in calls), 1)
            self.assertTrue(calls[1].endswith("198.19.1.1 100.64.24.100 2001:2:0:a000::1"), calls[1])
            self.assertFalse(any("port -m" in call for call in calls))

            for invalid in ("198.19.0.0/16", "198.18.20.10", "2001:2:0:20::10", "::ffff:198.18.20.10"):
                calls.clear()
                with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                    with baselines.activate_baseline(
                        "xdp-filter", tmp, "ens18", "ens20", runner, dry_run=True,
                        attacker_source_ips=[invalid],
                    ):
                        self.fail("invalid address reached activation")
                self.assertEqual(calls, [])


class TestUdpEchoSrvC(unittest.TestCase):
    SRC = ROOT / "experiments/testbed/node3/udp_echo_srv.c"

    def test_compile_wildcard_rejection_dualstack_echo_truncation_and_sigterm(self):
        gcc = shutil.which("gcc")
        if not gcc:
            self.skipTest("gcc unavailable")

        with tempfile.TemporaryDirectory(prefix="lapis-udp-echo-test-") as tmp:
            bin_path = Path(tmp) / "udp_echo_srv"
            subprocess.run(
                [gcc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o", str(bin_path), str(self.SRC)],
                check=True,
                capture_output=True,
                text=True,
            )

            # Wildcard binds must be rejected
            for bad_args in (
                ["--bind-v4", "0.0.0.0"],
                ["--bind-v6", "::"],
                ["--bind-v4", "127.0.0.1", "--status-bind", "0.0.0.0:19190"],
                ["--bind-v6", "::1", "--status-bind", "[::]:19190"],
            ):
                r = subprocess.run([str(bin_path), *bad_args], capture_output=True, text=True)
                self.assertEqual(r.returncode, 2, f"expected rc=2 for {bad_args}, got {r.returncode}")

            # Pick free ephemeral ports on loopback so parallel tests never collide
            def _free_port(sock_type):
                with socket.socket(socket.AF_INET, sock_type) as s:
                    s.bind(("127.0.0.1", 0))
                    return s.getsockname()[1]

            p1 = _free_port(socket.SOCK_DGRAM)
            p2 = _free_port(socket.SOCK_DGRAM)
            p3 = _free_port(socket.SOCK_DGRAM)
            while len({p1, p2, p3}) < 3:
                p2 = _free_port(socket.SOCK_DGRAM)
                p3 = _free_port(socket.SOCK_DGRAM)
            status_port = _free_port(socket.SOCK_STREAM)

            proc = subprocess.Popen(
                [
                    str(bin_path),
                    "--bind-v4", "127.0.0.1",
                    "--bind-v6", "::1",
                    "--ports", f"{p1},{p2},{p3}",
                    "--status-bind", f"127.0.0.1:{status_port}",
                    "--max-pkt", "128",
                    "--workers", "2",
                    "--pin-cpus",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                # Wait briefly for status endpoint readiness
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    try:
                        with urllib.request.urlopen(f"http://127.0.0.1:{status_port}/status", timeout=0.5) as resp:
                            if resp.status == 200:
                                break
                    except OSError:
                        time.sleep(0.05)

                # IPv4 echo + MSG_TRUNC oversize packet
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s4:
                    s4.settimeout(1.0)
                    s4.sendto(b"ping-v4", ("127.0.0.1", p1))
                    self.assertEqual(s4.recvfrom(256)[0], b"ping-v4")
                    s4.sendto(b"Z" * 200, ("127.0.0.1", p1))
                    with self.assertRaises(TimeoutError):
                        s4.recvfrom(512)

                # IPv6 echo across remaining ports
                with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s6:
                    s6.settimeout(1.0)
                    s6.sendto(b"ping-v6-a", ("::1", p2))
                    self.assertEqual(s6.recvfrom(256)[0], b"ping-v6-a")
                    s6.sendto(b"ping-v6-b", ("::1", p3))
                    self.assertEqual(s6.recvfrom(256)[0], b"ping-v6-b")

                status = {}
                stat_deadline = time.monotonic() + 1.0
                while True:
                    with urllib.request.urlopen(f"http://127.0.0.1:{status_port}/status", timeout=2.0) as resp:
                        status = json.loads(resp.read().decode("utf-8"))
                    if status.get("totals", {}).get("tx_packets", 0) >= 3 or time.monotonic() >= stat_deadline:
                        break
                    time.sleep(0.01)

                self.assertEqual(status["service"], "lapis_udp_echo_srv")
                self.assertEqual(status["max_pkt"], 128)
                self.assertEqual(status["ports"][str(p1)]["rx_packets"], 2)
                self.assertEqual(status["ports"][str(p1)]["tx_packets"], 1)
                self.assertEqual(status["ports"][str(p1)]["truncated"], 1)
                self.assertEqual(status["ports"][str(p2)]["tx_packets"], 1)
                self.assertEqual(status["ports"][str(p3)]["tx_packets"], 1)
                self.assertEqual(status["totals"]["rx_packets"], 4)
                self.assertEqual(status["totals"]["tx_packets"], 3)
                self.assertEqual(status["totals"]["truncated"], 1)
            finally:
                proc.send_signal(signal.SIGTERM)
                rc = proc.wait(timeout=3)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()
                self.assertEqual(rc, 0)


class TestActiveRunnersAndHelpers(unittest.TestCase):
    def test_runner_util_and_node1_util(self):
        cfg = {
            "node1": "user@10.0.0.101",
            "node3": "user@10.0.0.103",
            "node1_iface": "ens21",
            "outside": "ens18",
            "inside": "ens20",
            "dst_mac": "bc:24:11:62:80:25",
            "remote_dir": "/opt/lapis/node1",
            "lapis_obj": "/opt/lapis/build/lapis.bpf.o",
            "lapis_run": "/opt/lapis/build/lapis_run",
            "node3_state": "/run/lapis-node3.json",
        }
        self.assertEqual(runner_util.validate_cfg(cfg), cfg)
        bad = dict(cfg, inside="ens18")
        with self.assertRaises(ValueError):
            runner_util.validate_cfg(bad)

        lines = []
        dr = runner_util.DryRunner(out=lines.append)
        res = dr.run(["echo", "ok"])
        self.assertEqual(res.returncode, 0)
        self.assertTrue(lines and lines[0].startswith("DRY: "))

        smac, sha = node1_util.mac_for_ip("198.18.10.10", spoof_sha=False)
        self.assertEqual(smac, sha)
        smac2, sha2 = node1_util.mac_for_ip("198.18.10.10", spoof_sha=True)
        self.assertNotEqual(smac2, sha2)

    def test_bpf_metrics_unpack_macro_cls_state(self):
        self.assertEqual(bpf_metrics.MACRO_CLS_STATE_SIZE, 712)
        raw_norm = struct.pack("<I5i5I8HB3x", 32, 1024, 512, 256, 0, 128, 512, 512, 512, 512, 512,
                               4096, 4096, 2048, 2048, 1024, 1024, 1024, 1024, 1)
        raw_hst = struct.pack("<128H128HHH", *([1] * 256), 16, 32)
        raw_head = struct.pack("<I4BI", 420, 1, 0, 1, 0, 0)
        raw_diag = struct.pack("<Q10I10I5I5B7x", 1500, *([100] * 10), *([200] * 10), 9000, 220, 480, 436, 420, 1, 0, 0, 1, 0)
        unpacked = bpf_metrics.unpack_macro_cls_state(raw_norm + raw_hst + raw_head + raw_diag)
        self.assertEqual(unpacked["cusum"], 420)
        self.assertEqual(unpacked["mode"], 1)
        self.assertEqual(unpacked["diag"]["r_pps"], 1500)

    def test_baselines_check_tools_and_box_black_dry_run(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "experiments/benchmarks/baselines.py"), "--check-tools"],
            capture_output=True,
            text=True,
            check=True,
        )
        tools = json.loads(proc.stdout)
        self.assertIn("nft", tools)
        self.assertIn("suricata", tools)

        cfg_file = ROOT / "experiments/testbed/config.env"
        if not cfg_file.is_file():
            cfg_file = ROOT / "experiments/testbed/config.env.example"
        bb = subprocess.run(
            [sys.executable, str(ROOT / "tests/live_netns/box_black_3vm.py"),
             "--config", str(cfg_file), "--dry-run"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("BB-1", bb.stdout)


class TestNode1SecurityGateAndTxgen(unittest.TestCase):
    def test_node1_util_dst_allowlist_and_pci_bdf_guard(self):
        # Allowed RFC 2544 / 5180 / 6598 / lab destinations pass
        node1_util.assert_lab_dst_ips([
            "198.18.20.10", "198.18.200.2", "198.19.1.5",
            "2001:2:0:20::10", "100.64.24.100", "192.168.10.2", "192.168.20.3",
        ])
        # Link-local multicast allowed only when explicitly opted in (S5.2)
        with self.assertRaises(ValueError):
            node1_util.assert_lab_dst_ips(["ff02::1"])
        node1_util.assert_lab_dst_ips(["ff02::1"], allow_link_local_multicast=True)
        # Non-lab / management / IPv4-mapped IPv6 MUST fail closed
        for bad in ("8.8.8.8", "10.0.0.101", "10.0.0.103", "fd00:10::1", "::ffff:198.18.20.10", "1.1.1.1"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                node1_util.assert_lab_dst_ips([bad])
        with self.assertRaises(ValueError):
            node1_util.assert_lab_tx_safe("lo", ["198.18.20.10"], isolated_confirmed=False)

        # PCIe BDF guard must refuse management NIC's PCIe address
        with tempfile.TemporaryDirectory(prefix="lapis-pci-guard-") as tmp:
            fake_sys = Path(tmp) / "net"
            pci_dev = Path(tmp) / "pci" / "0000:03:00.0"
            pci_dev.mkdir(parents=True)
            (fake_sys / "mgmt0").mkdir(parents=True)
            (fake_sys / "mgmt0" / "device").symlink_to(pci_dev)
            with self.assertRaisesRegex(ValueError, "management"):
                node1_util.assert_non_mgmt_pci_bdf(
                    "0000:03:00.0", mgmt_iface="mgmt0", sysfs_net=fake_sys, proc_route=Path(tmp) / "missing",
                )
            self.assertEqual(
                node1_util.assert_non_mgmt_pci_bdf(
                    "0000:04:00.1", mgmt_iface="mgmt0", sysfs_net=fake_sys, proc_route=Path(tmp) / "missing",
                ),
                "0000:04:00.1",
            )
            with self.assertRaises(ValueError):
                node1_util.assert_non_mgmt_pci_bdf("bad-bdf", mgmt_iface="mgmt0", sysfs_net=fake_sys)
            # IPv6 default-route interface must also be rejected by PCIe BDF guard
            v6_route = Path(tmp) / "ipv6_route"
            v6_route.write_text(
                "00000000000000000000000000000000 00 00000000000000000000000000000000 00 "
                "fe800000000000000000000000000001 00000100 00000001 00000000 00000003 v6def0\n",
                encoding="utf-8",
            )
            pci_v6 = Path(tmp) / "pci" / "0000:05:00.0"
            pci_v6.mkdir(parents=True)
            (fake_sys / "v6def0").mkdir(parents=True)
            (fake_sys / "v6def0" / "device").symlink_to(pci_v6)
            with self.assertRaisesRegex(ValueError, "default-route"):
                node1_util.assert_non_mgmt_pci_bdf(
                    "0000:05:00.0", mgmt_iface="mgmt0", sysfs_net=fake_sys,
                    proc_route=Path(tmp) / "missing", proc_ipv6_route=v6_route,
                )

        # assert_lab_iface must fail CLOSED when `ip -j` returns non-zero rc
        def _failing_ip(cmd):
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="ip failed")

        with self.assertRaisesRegex(ValueError, "failed"):
            node1_util.assert_lab_iface("lo", runner=_failing_ip)

    def test_lapis_txgen_self_test_and_fail_closed_guards(self):
        txgen_src = ROOT / "experiments/testbed/node1/lapis_txgen.c"
        gcc = shutil.which("gcc")
        if not gcc:
            self.skipTest("gcc unavailable")
        with tempfile.TemporaryDirectory(prefix="lapis-txgen-test-") as tmp:
            bin_path = Path(tmp) / "lapis_txgen"
            subprocess.run(
                [gcc, "-std=c11", "-O3", "-pthread", "-Wall", "-Wextra", "-Werror",
                 str(txgen_src), "-o", str(bin_path)],
                check=True, capture_output=True, text=True,
            )
            st = subprocess.run([str(bin_path), "--self-test"], check=True, capture_output=True, text=True)
            data = json.loads(st.stdout)
            self.assertEqual(data["self_test"], "ok")
            self.assertGreaterEqual(data["checked_frames"], 1000)

            # Reject non-lab dst IP
            bad_dst = subprocess.run(
                [str(bin_path), "--dst-ip", "8.8.8.8", "--dump-frames", "1"],
                capture_output=True, text=True,
            )
            self.assertEqual(bad_dst.returncode, 2)
            # Reject TX without --isolated-confirmed
            no_iso = subprocess.run(
                [str(bin_path), "--iface", "lo", "--dst-ip", "198.18.20.10"],
                capture_output=True, text=True,
            )
            self.assertEqual(no_iso.returncode, 2)
            # Reject pktgen for non-UDP (syn)
            bad_pktgen = subprocess.run(
                [str(bin_path), "--iface", "lo", "--dst-ip", "198.18.20.10",
                 "--profile", "syn", "--backend", "pktgen", "--isolated-confirmed"],
                capture_output=True, text=True,
            )
            self.assertEqual(bad_pktgen.returncode, 2)
            self.assertIn("UDP only", bad_pktgen.stderr)

            # Reject invalid numeric CLI arg (--pps abc must NOT silently become 0 / wire-max!)
            bad_pps = subprocess.run(
                [str(bin_path), "--pps", "abc", "--dump-frames", "1"],
                capture_output=True, text=True,
            )
            self.assertEqual(bad_pps.returncode, 2)

            # Reject loopback interface even with --isolated-confirmed (getifaddrs IFF_LOOPBACK guard)
            bad_lo = subprocess.run(
                [str(bin_path), "--iface", "lo", "--dst-ip", "198.18.20.10",
                 "--seconds", "0.1", "--isolated-confirmed"],
                capture_output=True, text=True,
            )
            self.assertEqual(bad_lo.returncode, 2)
            self.assertIn("loopback", bad_lo.stderr)

            # Verify IPv6 DNS emits real RFC 1035 DNS query (NOT 'VVVV...') and IPv4/IPv6 SYN has no excess L2 pad
            v6_dns = subprocess.run(
                [str(bin_path), "--family", "ipv6", "--profile", "dns", "--frame-size", "128", "--dump-frames", "1"],
                check=True, capture_output=True, text=True,
            )
            raw_v6_dns = bytes.fromhex(v6_dns.stdout.strip())
            self.assertIn(b"\x03lab\x05lapis\x08internal\x00", raw_v6_dns)
            self.assertNotIn(b"VVVV", raw_v6_dns)

            v4_syn = subprocess.run(
                [str(bin_path), "--family", "ipv4", "--profile", "syn", "--frame-size", "512", "--dump-frames", "1"],
                check=True, capture_output=True, text=True,
            )
            raw_v4_syn = bytes.fromhex(v4_syn.stdout.strip())
            self.assertEqual(len(raw_v4_syn), 508)
            ip_tot = struct.unpack_from("!H", raw_v4_syn, 16)[0]
            self.assertEqual(14 + ip_tot, len(raw_v4_syn))

            v6_syn = subprocess.run(
                [str(bin_path), "--family", "ipv6", "--profile", "syn", "--frame-size", "128", "--dump-frames", "1"],
                check=True, capture_output=True, text=True,
            )
            raw_v6_syn = bytes.fromhex(v6_syn.stdout.strip())
            self.assertEqual(len(raw_v6_syn), 124)
            v6_plen = struct.unpack_from("!H", raw_v6_syn, 18)[0]
            self.assertEqual(54 + v6_plen, len(raw_v6_syn))


if __name__ == "__main__":
    unittest.main()

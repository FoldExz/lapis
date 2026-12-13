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
import urllib.request

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "common"))

import bpf_metrics  # noqa: E402
import env as testbed_env  # noqa: E402
import node1_util  # noqa: E402
import runner_util  # noqa: E402


class TestConfigEnvDualStack(unittest.TestCase):
    def test_config_env_and_example_are_set_u_safe_and_consistent(self):
        for rel in ("experiments/testbed/config.env", "experiments/testbed/config.env.example"):
            with self.subTest(config=rel):
                cfg_path = ROOT / rel
                proc = subprocess.run(
                    [
                        "bash",
                        "-uc",
                        f'source "{cfg_path}" && printf "%s|%s|%s|%s|%s|%s\\n" '
                        '"$LAPIS_VIP_V4" "$LAPIS_VIP_V6" "$LAPIS_BENCH_V4_PREFIX" '
                        '"$LAPIS_CGNAT_V4_PREFIX" "$LAPIS_BENCH_V6_PREFIX" "$LAPIS_RUN_BIN"',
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

    def test_python_env_loader_expands_shell_defaults(self):
        loaded = testbed_env.load_env(ROOT / "experiments/testbed/config.env.example", override=False)
        self.assertEqual(loaded["LAPIS_VIP_V4"], "198.18.20.10")
        self.assertEqual(loaded["LAPIS_VIP_V6"], "2001:2:0:20::10")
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
        self.assertIn("listen ${VIP_V4}:${HTTP_PORT};", text)
        self.assertIn("listen [${VIP_V6}]:${HTTPS_PORT} ssl http2", text)
        self.assertIn("bind ${VIP_V4} ${VIP_V6}", text)
        self.assertIn("ListenAddress ${VIP_V4}:${BENCH_SSH_PORT}", text)
        self.assertIn("ListenAddress [${VIP_V6}]:${BENCH_SSH_PORT}", text)
        self.assertIn("--bind-v4 ${VIP_V4} --bind-v6 ${VIP_V6}", text)
        self.assertIn("MGMT_NODE2_IP", text)
        self.assertIn("MGMT_NODE3_IP", text)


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

                with urllib.request.urlopen(f"http://127.0.0.1:{status_port}/status", timeout=2.0) as resp:
                    status = json.loads(resp.read().decode("utf-8"))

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

    def test_bpf_metrics_unpack_v4_cls_state(self):
        self.assertEqual(bpf_metrics.V4_CLS_STATE_SIZE, 712)
        raw_norm = struct.pack("<I5i5I8HB3x", 32, 1024, 512, 256, 0, 128, 512, 512, 512, 512, 512,
                               4096, 4096, 2048, 2048, 1024, 1024, 1024, 1024, 1)
        raw_hst = struct.pack("<128H128HHH", *([1] * 256), 16, 32)
        raw_head = struct.pack("<I4BI", 420, 1, 0, 1, 0, 0)
        raw_diag = struct.pack("<Q10I10I5I5B7x", 1500, *([100] * 10), *([200] * 10), 9000, 220, 480, 436, 420, 1, 0, 0, 1, 0)
        unpacked = bpf_metrics.unpack_v4_cls_state(raw_norm + raw_hst + raw_head + raw_diag)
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

        bb = subprocess.run(
            [sys.executable, str(ROOT / "tests/live_netns/box_black_3vm.py"), "--dry-run"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("BB-1", bb.stdout)


if __name__ == "__main__":
    unittest.main()

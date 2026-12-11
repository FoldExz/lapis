#!/usr/bin/env python3
"""Host-Based 2-VM Full CLI & End-to-End Wire Verification for LAPIS.

Verifies both full CLI configuration coverage and real external dataplane
behavior across a 2-VM host-based topology (no node3 required):

    node1 (client / stimulus)  --->  node2 (LAPIS host-based XDP + local services)

Suites:
  PRE   Host-based preflight (topology=host, 1 NIC attached, host CLI/TUI views)
  HC-1  Host-only flags (ddos flag strict-sockets & host-dnat validate/commit/confirm)
  HC-2  Staged DDoS & local net service config lifecycle in host mode
  HC-3  Programmable ACL CRUD & inspect acl (policy/stats/analyze/logs) in host mode
  HC-4  All 16 inspect commands contract verification in host mode
  HB-1  2-VM Baseline Multi-Protocol (ICMP, UDP 19000/19002, HTTP 18080) + baseline p95/p99
  HB-2  Programmable ACL DROP & Delete Recovery on host NIC ingress
  HB-3  Live Operational Block & Unblock (lapisctl block add / del)
  HB-4  RFC 6241 Confirmed-Commit Deadman Switch Auto-Rollback on live traffic
  HB-5  Controlled Flood Burst vs Benign Survival on node2 local services + p95/p99 report

Run on node2 (where lapis_run and lapisctl reside). Use --dry-run to validate
arguments, config parsing, and scenario plan offline without SSH or root.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import math
import os
from pathlib import Path
import pwd
import re
import shlex
import socket
from string import Template
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_PATH = "experiments/testbed/config.env"
DEFAULT_CLI_PATH = "build/lapisctl"
DEFAULT_SOCKET_PATH = "/run/lapis/lapisd.sock"
DEFAULT_ACL_SEQ = 9102
DEFAULT_UDP_PRIMARY_PORT = 19000
DEFAULT_UDP_TEST_PORT = 19002
DEFAULT_HTTP_PORT = 18080
DEFAULT_BURST_PPS = 2000
DEFAULT_BURST_SECONDS = 5.0


@dataclass
class HostTestbedConfig:
    node1_ssh: str = "fxz@10.0.0.101"
    node1_ip: str = "192.168.10.1"
    node2_host_ip: str = "192.168.10.2"
    node2_out_if: str = "ens18"
    ssh_identity: str = ""
    ssh_port: int = 22
    cli_path: str = DEFAULT_CLI_PATH
    socket_path: str = DEFAULT_SOCKET_PATH


@dataclass
class StepResult:
    suite: str
    name: str
    status: str  # PASS | FAIL | SKIP
    duration_ms: int
    detail: str = ""


def parse_env_file(path: Path) -> Dict[str, str]:
    vals: Dict[str, str] = {}
    if not path.is_file():
        return vals
    expansion_env = os.environ.copy()
    expansion_env.setdefault("LAPIS_REPO_ROOT", str(REPO_ROOT))
    sudo_user = expansion_env.get("SUDO_USER")
    if sudo_user:
        try:
            expansion_env["HOME"] = pwd.getpwnam(sudo_user).pw_dir
        except KeyError:
            pass
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        v = Template(v).safe_substitute(expansion_env)
        vals[k] = v
        expansion_env[k] = v
    return vals


def load_config(args: argparse.Namespace) -> HostTestbedConfig:
    env = parse_env_file(Path(args.config))
    cfg = HostTestbedConfig(
        node1_ssh=(
            args.node1_ssh
            or env.get("NODE1_SSH")
            or env.get("LAPIS_NODE1_SSH")
            or f"{env.get('SSH_USER', 'fxz')}@{env.get('NODE1_MGMT', '10.0.0.101')}"
        ),
        node1_ip=args.node1_ip or env.get("NODE1_OUT_IP") or env.get("CLIENT_IP") or "192.168.10.1",
        node2_host_ip=args.host_ip or env.get("NODE2_OUT_IP") or env.get("LAPIS_GATEWAY_IP") or "192.168.10.2",
        node2_out_if=args.out_if or env.get("NODE2_OUT_IF") or env.get("LAPIS_NODE2_OUTSIDE_IF") or "ens18",
        ssh_identity=args.ssh_identity or env.get("SSH_IDENTITY") or "",
        ssh_port=int(args.ssh_port or env.get("SSH_PORT") or 22),
        cli_path=args.cli or DEFAULT_CLI_PATH,
        socket_path=args.socket or DEFAULT_SOCKET_PATH,
    )
    return cfg


def percentile(samples_ms: Sequence[float], pct: float) -> float:
    if not samples_ms:
        return 0.0
    xs = sorted(samples_ms)
    k = (len(xs) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return xs[int(k)]
    return xs[f] + (xs[c] - xs[f]) * (k - f)


class LapisCli:
    def __init__(self, cli_path: str, socket_path: str):
        self.cli_path = cli_path
        self.socket_path = socket_path

    def run(self, *args: str, timeout: float = 15.0) -> Tuple[int, str, str]:
        cmd = [self.cli_path, "--socket", self.socket_path, *args]
        env = {**os.environ, "NO_COLOR": "1"}
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
        return p.returncode, p.stdout, p.stderr

    def must(self, *args: str, timeout: float = 15.0) -> str:
        rc, out, err = self.run(*args, timeout=timeout)
        if rc != 0:
            raise RuntimeError(f"lapisctl {' '.join(args)} failed (rc={rc}): {(out + err).strip()[:300]}")
        return out

    def _parse_kv_line(self, text: str) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for tok in text.split():
            if "=" in tok:
                k, v = tok.split("=", 1)
                out[k] = v
        return out

    def wait_pending_confirm(self, timeout_s: float = 15.0) -> None:
        deadline = time.monotonic() + timeout_s
        last = ""
        while time.monotonic() < deadline:
            rc, out, err = self.run("inspect", "running")
            if rc == 0:
                last = out.strip()
                kv = self._parse_kv_line(out)
                if kv.get("pending_confirm") == "1":
                    return
                if kv.get("commit_preparing") == "0" and kv.get("commit_preparation") in ("failed", "cancelled", "timeout"):
                    raise RuntimeError(f"commit preparation failed: {last}")
            else:
                last = (out + " " + err).strip()
            time.sleep(0.1)
        raise RuntimeError(f"timed out waiting for pending_confirm=1 after tx commit: {last}")

    def commit_trial(self, timeout_s: int = 30) -> None:
        self.must("tx", "validate")
        self.must("tx", "commit", "--timeout", str(timeout_s))
        self.wait_pending_confirm(timeout_s=15.0)

    def commit_and_confirm(self, timeout_s: int = 30) -> None:
        self.commit_trial(timeout_s=timeout_s)
        self.must("tx", "confirm")
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            rc, out, _ = self.run("inspect", "running")
            if rc == 0 and self._parse_kv_line(out).get("pending_confirm") == "0":
                return
            time.sleep(0.1)
        raise RuntimeError("timed out waiting for pending_confirm=0 after tx confirm")


class SshRunner:
    def __init__(self, target: str, identity: str = "", port: int = 22):
        self.target = target
        self.identity = identity
        self.port = port

    def run(self, remote_cmd: str, timeout: float = 25.0) -> Tuple[int, str, str]:
        cmd = [
            "ssh",
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=no",
            "-o", "ConnectTimeout=5",
            "-p", str(self.port),
        ]
        if self.identity:
            cmd.extend(["-i", self.identity])
        cmd.extend([self.target, remote_cmd])
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr


# ---------------------------------------------------------------------------
# Ephemeral Local Services on node2 (HTTP + UDP Echo, no node3 needed)
# ---------------------------------------------------------------------------


class _HealthHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b"OK lapis-host-2vm\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: Any) -> None:
        return


class LocalHostServices:
    """Runs ephemeral HTTP + UDP echo listeners on node2's host IP."""

    def __init__(self, bind_ip: str, http_port: int, udp_ports: Sequence[int]):
        self.bind_ip = bind_ip
        self.http_port = http_port
        self.udp_ports = list(udp_ports)
        self._stop = threading.Event()
        self._http: Optional[ThreadingHTTPServer] = None
        self._threads: List[threading.Thread] = []
        self._udp_socks: List[socket.socket] = []

    def start(self) -> None:
        ThreadingHTTPServer.allow_reuse_address = True
        self._http = ThreadingHTTPServer((self.bind_ip, self.http_port), _HealthHandler)
        t_http = threading.Thread(target=self._http.serve_forever, daemon=True)
        t_http.start()
        self._threads.append(t_http)

        for port in self.udp_ports:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((self.bind_ip, port))
            s.settimeout(0.25)
            self._udp_socks.append(s)
            t = threading.Thread(target=self._udp_loop, args=(s,), daemon=True)
            t.start()
            self._threads.append(t)

    def _udp_loop(self, sock: socket.socket) -> None:
        while not self._stop.is_set():
            try:
                data, addr = sock.recvfrom(2048)
                sock.sendto(b"ECHO:" + data[:128], addr)
            except socket.timeout:
                continue
            except OSError:
                break

    def stop(self) -> None:
        self._stop.set()
        if self._http:
            try:
                self._http.shutdown()
                self._http.server_close()
            except OSError:
                pass
        for s in self._udp_socks:
            try:
                s.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Suite Runner
# ---------------------------------------------------------------------------


class Host2VmSuite:
    def __init__(self, cfg: HostTestbedConfig, auto_attach_host: bool = False):
        self.cfg = cfg
        self.auto_attach_host = auto_attach_host
        self.cli = LapisCli(cfg.cli_path, cfg.socket_path)
        self.ssh = SshRunner(cfg.node1_ssh, cfg.ssh_identity, cfg.ssh_port)
        self.results: List[StepResult] = []
        self._orig_topology: Optional[str] = None
        self._orig_env_text: Optional[str] = None
        self._orig_protected: Optional[str] = None
        self._orig_gateway: Optional[str] = None
        self._orig_ip_forward: Optional[str] = None
        self._env_path = Path("/etc/lapis/lapisd.env")
        self._ip_forward_path = Path("/proc/sys/net/ipv4/ip_forward")

    def run_step(self, suite: str, name: str, fn: Callable[[], str]) -> bool:
        t0 = time.monotonic()
        try:
            detail = fn()
            ms = int((time.monotonic() - t0) * 1000)
            self.results.append(StepResult(suite, name, "PASS", ms, detail))
            print(f"[PASS] {suite}::{name} ({ms} ms)" + (f" — {detail}" if detail else ""), flush=True)
            return True
        except Exception as exc:
            ms = int((time.monotonic() - t0) * 1000)
            self.results.append(StepResult(suite, name, "FAIL", ms, str(exc)))
            print(f"[FAIL] {suite}::{name} ({ms} ms) — {exc}", flush=True)
            return False

    def _parse_kv(self, text: str) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for tok in text.split():
            if "=" in tok:
                k, v = tok.split("=", 1)
                out[k] = v
        return out

    def _probe_from_node1(self, proto: str, port: int, count: int = 10) -> Tuple[int, List[float]]:
        """Run lightweight probes from node1 -> node2 host IP; returns (successes, latencies_ms)."""
        if proto == "icmp":
            cmd = f"ping -c {count} -i 0.15 -W 1 {shlex.quote(self.cfg.node2_host_ip)}"
            rc, out, _ = self.ssh.run(cmd, timeout=20.0)
            lats = [float(m) for m in re.findall(r"time=([0-9.]+)\s*ms", out)]
            return len(lats), lats
        if proto == "udp":
            py = (
                "import socket, time\n"
                "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
                "s.settimeout(0.8)\n"
                "lats = []\n"
                f"for i in range({count}):\n"
                "    t0 = time.perf_counter()\n"
                "    try:\n"
                f"        s.sendto(f'p{{i}}'.encode(), ('{self.cfg.node2_host_ip}', {port}))\n"
                "        d, _ = s.recvfrom(256)\n"
                "        if d.startswith(b'ECHO:'):\n"
                "            lats.append((time.perf_counter() - t0) * 1000.0)\n"
                "    except Exception:\n"
                "        pass\n"
                "print(','.join(f'{x:.2f}' for x in lats))\n"
            )
            rc, out, err = self.ssh.run(f"python3 -c {shlex.quote(py)}", timeout=20.0)
            if rc != 0:
                raise RuntimeError(f"UDP probe script failed on node1 (rc={rc}): {(out + err).strip()[:200]}")
            lats = [float(x) for x in out.strip().split(",") if x]
            return len(lats), lats
        if proto == "http":
            py = (
                "import time, urllib.request\n"
                "lats = []\n"
                f"for i in range({count}):\n"
                "    t0 = time.perf_counter()\n"
                "    try:\n"
                f"        with urllib.request.urlopen('http://{self.cfg.node2_host_ip}:{port}/', timeout=1.0) as r:\n"
                "            if r.status == 200:\n"
                "                lats.append((time.perf_counter() - t0) * 1000.0)\n"
                "    except Exception:\n"
                "        pass\n"
                "print(','.join(f'{x:.2f}' for x in lats))\n"
            )
            rc, out, err = self.ssh.run(f"python3 -c {shlex.quote(py)}", timeout=20.0)
            if rc != 0:
                raise RuntimeError(f"HTTP probe script failed on node1 (rc={rc}): {(out + err).strip()[:200]}")
            lats = [float(x) for x in out.strip().split(",") if x]
            return len(lats), lats
        raise ValueError(f"unsupported proto: {proto}")

    def _pick_temp_gateway(self, cfg_kv: Dict[str, str], protected_ip: str) -> str:
        """Pick a valid non-conflicting gateway IPv4 when protected_ip equals current gateway."""
        excluded = {protected_ip, self.cfg.node1_ip}
        if self._orig_protected:
            excluded.add(self._orig_protected)
        out_net = cfg_kv.get("outside-net", "")
        out_mask = cfg_kv.get("outside-mask", "")
        if out_net and out_mask:
            try:
                net = ipaddress.IPv4Network(f"{out_net}/{out_mask}", strict=False)
                excluded.add(str(net.network_address))
                excluded.add(str(net.broadcast_address))
                for host in reversed(list(net.hosts())):
                    cand = str(host)
                    if cand not in excluded:
                        return cand
            except ValueError:
                pass
        return "192.0.2.1"

    def preflight(self) -> str:
        st_raw = self.cli.must("inspect", "status")
        kv = self._parse_kv(st_raw)
        if kv.get("running") != "yes":
            raise RuntimeError(f"lapisd not running: {st_raw.strip()}")
        self._orig_topology = kv.get("topology", "inline")
        self._orig_protected = kv.get("protected")

        cur_fwd = self._ip_forward_path.read_text(encoding="utf-8").strip() if self._ip_forward_path.is_file() else "0"
        if cur_fwd != "0":
            if not self.auto_attach_host:
                raise RuntimeError(
                    f"Host mode requires net.ipv4.ip_forward=0 (current={cur_fwd}); "
                    f"disable IPv4 forwarding or re-run with --auto-attach-host"
                )
            self._orig_ip_forward = cur_fwd
            self._ip_forward_path.write_text("0\n", encoding="utf-8")

        if kv.get("topology") != "host" or kv.get("attached") != "yes":
            if not self.auto_attach_host:
                raise RuntimeError(
                    f"expected topology=host attached=yes, got topology={kv.get('topology')} "
                    f"attached={kv.get('attached')} (re-run with --auto-attach-host to switch via /etc/lapis/lapisd.env)"
                )
            if not self._env_path.is_file():
                raise RuntimeError(f"{self._env_path} not found; cannot switch topology to host")
            self._orig_env_text = self._env_path.read_text(encoding="utf-8")
            new_lines = []
            replaced = False
            for ln in self._orig_env_text.splitlines():
                if ln.strip().startswith("LAPIS_TOPOLOGY_ARGS="):
                    new_lines.append(f'LAPIS_TOPOLOGY_ARGS="--host {self.cfg.node2_out_if}"')
                    replaced = True
                else:
                    new_lines.append(ln)
            if not replaced:
                new_lines.append(f'LAPIS_TOPOLOGY_ARGS="--host {self.cfg.node2_out_if}"')
            self._env_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
            subprocess.run(["systemctl", "restart", "lapisd"], check=True, timeout=20)
            last_detail = ""
            for _ in range(30):
                rc, st_raw, st_err = self.cli.run("inspect", "status")
                last_detail = (st_raw + " " + st_err).strip()
                if rc == 0:
                    kv = self._parse_kv(st_raw)
                    if kv.get("running") == "yes" and kv.get("topology") == "host" and kv.get("attached") == "yes":
                        break
                time.sleep(0.5)
            else:
                svc = subprocess.run(["systemctl", "is-active", "lapisd"], capture_output=True, text=True)
                raise RuntimeError(
                    f"lapisd did not reach topology=host attached=yes after restart "
                    f"(service={svc.stdout.strip() or svc.stderr.strip()}): {last_detail}"
                )

        # Ensure protected IP matches node2 host IP during 2-VM host tests
        # (and avoid protected==gateway collision with cfg_validate.c).
        if kv.get("protected") != self.cfg.node2_host_ip:
            cfg_kv = self._parse_kv(self.cli.must("inspect", "config", "running"))
            self.cli.run("tx", "discard")
            if cfg_kv.get("gateway") == self.cfg.node2_host_ip:
                self._orig_gateway = cfg_kv["gateway"]
                temp_gw = self._pick_temp_gateway(cfg_kv, self.cfg.node2_host_ip)
                self.cli.must("ddos", "ip", "gateway", temp_gw)
            self.cli.must("ddos", "ip", "protected", self.cfg.node2_host_ip)
            self.cli.commit_and_confirm()

        rc, out, err = self.ssh.run("hostname", timeout=10.0)
        if rc != 0:
            raise RuntimeError(f"SSH to node1 ({self.cfg.node1_ssh}) failed: {(out + err).strip()}")
        return f"topology=host out={kv.get('out')} xdp={kv.get('xdp_out')} node1={out.strip()}"

    def restore_topology_if_switched(self) -> None:
        try:
            need_ip_restore = (
                (self._orig_protected and self._orig_protected != self.cfg.node2_host_ip)
                or self._orig_gateway is not None
            )
            if need_ip_restore:
                self.cli.run("tx", "discard")
                if self._orig_protected and self._orig_protected != self.cfg.node2_host_ip:
                    self.cli.run("ddos", "ip", "protected", self._orig_protected)
                if self._orig_gateway is not None:
                    self.cli.run("ddos", "ip", "gateway", self._orig_gateway)
                try:
                    self.cli.commit_and_confirm(timeout_s=15)
                except Exception:
                    self.cli.run("tx", "discard")
        finally:
            try:
                if self._orig_env_text is not None:
                    print(f"[CLEANUP] Restoring {self._env_path} and restarting lapisd...", flush=True)
                    self._env_path.write_text(self._orig_env_text, encoding="utf-8")
                    subprocess.run(["systemctl", "restart", "lapisd"], check=False, timeout=20)
            finally:
                if self._orig_ip_forward is not None:
                    print(f"[CLEANUP] Restoring net.ipv4.ip_forward={self._orig_ip_forward}...", flush=True)
                    self._ip_forward_path.write_text(f"{self._orig_ip_forward}\n", encoding="utf-8")

    def hc1_host_only_flags(self) -> str:
        self.cli.run("tx", "discard")
        try:
            for flag in ("strict-sockets", "host-dnat"):
                self.cli.must("ddos", "flag", flag, "1")
                self.cli.commit_and_confirm()
                self.cli.must("ddos", "flag", flag, "0")
                self.cli.commit_and_confirm()
            return "strict-sockets and host-dnat validated, committed, confirmed, and restored in host mode"
        finally:
            self.cli.run("tx", "discard")

    def hc2_ddos_and_service_config(self) -> str:
        self.cli.run("tx", "discard")
        try:
            # Exercise staged ddos config commands + local host service add/del
            self.cli.must("ddos", "window-ms", "1000")
            self.cli.must("ddos", "floor", "udp", "300")
            self.cli.must("ddos", "reserve", "tcp", "5000")
            self.cli.must("ddos", "ttl", "verified", "60")
            self.cli.must("ddos", "l3-scale", "normal", "1000")
            self.cli.must("ddos", "detection-mode", "macro-only")
            self.cli.must("ddos", "macro-engine", "hst")
            self.cli.must("net", "service", "add", self.cfg.node2_host_ip, str(DEFAULT_UDP_PRIMARY_PORT), "udp", "server")
            self.cli.must("net", "service", "add", self.cfg.node2_host_ip, str(DEFAULT_UDP_TEST_PORT), "udp", "server")
            self.cli.must("net", "service", "add", self.cfg.node2_host_ip, str(DEFAULT_HTTP_PORT), "tcp", "server")
            self.cli.commit_and_confirm()
            svcs = self.cli.must("inspect", "services")
            if str(DEFAULT_HTTP_PORT) not in svcs:
                raise RuntimeError(f"registered local service :{DEFAULT_HTTP_PORT} missing from inspect services")
            return f"staged ddos + local services ({self.cfg.node2_host_ip}:{DEFAULT_HTTP_PORT}/{DEFAULT_UDP_PRIMARY_PORT}/{DEFAULT_UDP_TEST_PORT}) committed"
        finally:
            self.cli.run("tx", "discard")

    def hc3_acl_crud_host(self) -> str:
        self.cli.run("tx", "discard")
        try:
            self.cli.must("acl", "rule", "add", f"seq={DEFAULT_ACL_SEQ}", "dir=ingress", "stage=pre", "if=outside", "act=drop", "proto=udp", f"dport={DEFAULT_UDP_TEST_PORT}")
            ana = self.cli.must("inspect", "acl", "analyze", "candidate")
            if "compile_ok" not in ana:
                raise RuntimeError(f"unexpected inspect acl analyze output: {ana[:160]}")
            self.cli.must("tx", "validate")
            self.cli.must("tx", "discard")
            self.cli.must("inspect", "acl", "policy")
            self.cli.must("inspect", "acl", "stats")
            self.cli.must("inspect", "acl", "logs")
            return "ACL rule add + analyze + validate + discard + policy/stats/logs verified in host mode"
        finally:
            self.cli.run("tx", "discard")

    def hc4_inspect_all_host_views(self) -> str:
        cmds = [
            ("inspect", "status"),
            ("inspect", "running"),
            ("inspect", "kernel"),
            ("inspect", "config"),
            ("inspect", "diff"),
            ("inspect", "services"),
            ("inspect", "interfaces"),
            ("inspect", "traffic"),
            ("inspect", "traffic", "directional"),
            ("inspect", "traffic", "detail", "--once"),
            ("inspect", "ddos", "status"),
            ("inspect", "ddos", "sources"),
            ("inspect", "ddos", "mode"),
            ("inspect", "blocks"),
            ("inspect", "blocks", "count"),
            ("inspect", "revisions"),
            ("inspect", "identity"),
            ("inspect", "tcp-observer"),
            ("inspect", "storage"),
        ]
        for c in cmds:
            self.cli.must(*c)
        return f"all {len(cmds)} inspect views succeeded in host mode"

    def hb1_baseline_2vm(self) -> str:
        ok_icmp, lat_icmp = self._probe_from_node1("icmp", 0, count=8)
        ok_u1, lat_u1 = self._probe_from_node1("udp", DEFAULT_UDP_PRIMARY_PORT, count=8)
        ok_u2, lat_u2 = self._probe_from_node1("udp", DEFAULT_UDP_TEST_PORT, count=8)
        ok_http, lat_http = self._probe_from_node1("http", DEFAULT_HTTP_PORT, count=10)
        if ok_icmp < 6 or ok_u1 < 6 or ok_u2 < 6 or ok_http < 8:
            raise RuntimeError(f"baseline incomplete: icmp={ok_icmp}/8 udp1={ok_u1}/8 udp2={ok_u2}/8 http={ok_http}/10")
        return (
            f"icmp={ok_icmp}/8 udp={ok_u1}/8,{ok_u2}/8 http={ok_http}/10 "
            f"(http p95={percentile(lat_http, 95):.2f}ms p99={percentile(lat_http, 99):.2f}ms)"
        )

    def hb2_acl_drop_recovery(self) -> str:
        self.cli.run("tx", "discard")
        try:
            self.cli.must("acl", "rule", "add", f"seq={DEFAULT_ACL_SEQ}", "dir=ingress", "stage=pre", "if=outside", "act=drop", "proto=udp", f"dport={DEFAULT_UDP_TEST_PORT}")
            self.cli.commit_and_confirm()
            ok_blocked, _ = self._probe_from_node1("udp", DEFAULT_UDP_TEST_PORT, count=5)
            if ok_blocked != 0:
                raise RuntimeError(f"expected 0/5 during ACL drop on UDP/{DEFAULT_UDP_TEST_PORT}, got {ok_blocked}/5")
            self.cli.must("acl", "rule", "del", f"seq={DEFAULT_ACL_SEQ}", "dir=ingress", "stage=pre", "if=outside")
            self.cli.commit_and_confirm()
            ok_rec, _ = self._probe_from_node1("udp", DEFAULT_UDP_TEST_PORT, count=5)
            if ok_rec < 4:
                raise RuntimeError(f"expected recovery >=4/5 after ACL del, got {ok_rec}/5")
            return f"dropped={ok_blocked}/5 -> recovered={ok_rec}/5"
        finally:
            rc, _, _ = self.cli.run("acl", "rule", "del", f"seq={DEFAULT_ACL_SEQ}", "dir=ingress", "stage=pre", "if=outside")
            if rc == 0:
                try:
                    self.cli.commit_and_confirm(timeout_s=15)
                except Exception:
                    self.cli.run("tx", "discard")
            else:
                self.cli.run("tx", "discard")

    def hb3_live_block_unblock(self) -> str:
        try:
            self.cli.must("block", "add", self.cfg.node1_ip, "udp", "--ttl", "30")
            ok_blk, _ = self._probe_from_node1("udp", DEFAULT_UDP_PRIMARY_PORT, count=5)
            if ok_blk != 0:
                raise RuntimeError(f"expected 0/5 while {self.cfg.node1_ip} udp blocked, got {ok_blk}/5")
            self.cli.must("block", "del", self.cfg.node1_ip, "udp")
            ok_rec, _ = self._probe_from_node1("udp", DEFAULT_UDP_PRIMARY_PORT, count=5)
            if ok_rec < 4:
                raise RuntimeError(f"expected >=4/5 after unblock, got {ok_rec}/5")
            return f"blocked={ok_blk}/5 -> unblocked={ok_rec}/5"
        finally:
            self.cli.run("block", "del", self.cfg.node1_ip, "udp")

    def hb4_deadman_rollback(self) -> str:
        self.cli.run("tx", "discard")
        self.cli.must("acl", "rule", "add", f"seq={DEFAULT_ACL_SEQ}", "dir=ingress", "stage=pre", "if=outside", "act=drop", "proto=udp", f"dport={DEFAULT_UDP_TEST_PORT}")
        self.cli.commit_trial(timeout_s=5)
        time.sleep(0.4)
        ok_during, _ = self._probe_from_node1("udp", DEFAULT_UDP_TEST_PORT, count=4)
        if ok_during != 0:
            self.cli.run("tx", "rollback")
            raise RuntimeError(f"expected 0/4 during unconfirmed trial, got {ok_during}/4")
        time.sleep(6.0)
        ok_after, _ = self._probe_from_node1("udp", DEFAULT_UDP_TEST_PORT, count=5)
        if ok_after < 4:
            raise RuntimeError(f"deadman rollback did not restore traffic: got {ok_after}/5")
        return f"trial_dropped={ok_during}/4 -> auto_rolled_back={ok_after}/5"

    def hb5_burst_vs_benign(self) -> str:
        # Launch short controlled UDP burst from node1 while measuring benign HTTP survival & p95/p99
        burst_py = (
            "import socket, time\n"
            "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
            f"end = time.time() + {DEFAULT_BURST_SECONDS:.1f}\n"
            "payload = b'X' * 256\n"
            "while time.time() < end:\n"
            f"    s.sendto(payload, ('{self.cfg.node2_host_ip}', {DEFAULT_UDP_TEST_PORT}))\n"
        )
        burst_cmd = (
            f"timeout {DEFAULT_BURST_SECONDS:.0f}s "
            f"python3 -c {shlex.quote(burst_py)} </dev/null >/dev/null 2>&1 &"
        )
        self.ssh.run(burst_cmd, timeout=10.0)
        time.sleep(0.5)
        ok_http, lat_http = self._probe_from_node1("http", DEFAULT_HTTP_PORT, count=20)
        time.sleep(DEFAULT_BURST_SECONDS)
        sr = 100.0 * ok_http / 20.0
        if sr < 85.0:
            raise RuntimeError(f"benign HTTP survival too low during burst: {ok_http}/20 ({sr:.1f}%)")
        return f"benign HTTP SR={sr:.1f}% ({ok_http}/20) p95={percentile(lat_http, 95):.2f}ms p99={percentile(lat_http, 99):.2f}ms"


def main() -> int:
    ap = argparse.ArgumentParser(description="LAPIS 2-VM Host-Based Mode CLI & End-to-End Verification")
    ap.add_argument("--config", default=DEFAULT_CONFIG_PATH)
    ap.add_argument("--node1-ssh", default="")
    ap.add_argument("--node1-ip", default="")
    ap.add_argument("--host-ip", default="")
    ap.add_argument("--out-if", default="")
    ap.add_argument("--ssh-identity", default="")
    ap.add_argument("--ssh-port", type=int, default=22)
    ap.add_argument("--cli", default=DEFAULT_CLI_PATH)
    ap.add_argument("--socket", default=DEFAULT_SOCKET_PATH)
    ap.add_argument("--auto-attach-host", action="store_true",
                    help="Temporarily switch node2 to topology=host and restore inline topology on exit")
    ap.add_argument("--dry-run", action="store_true",
                    help="Validate arguments, config parsing, and scenario plan offline")
    ap.add_argument("--json-out", default="", help="Optional path to write JSON report")
    args = ap.parse_args()

    cfg = load_config(args)
    if args.dry_run:
        plan = [
            "PRE::preflight",
            "HC-1::host_only_flags (strict-sockets, host-dnat)",
            "HC-2::ddos_and_service_config",
            "HC-3::acl_crud_host",
            "HC-4::inspect_all_host_views (19 inspect invocations)",
            "HB-1::baseline_2vm (ICMP, UDP, HTTP + p95/p99)",
            "HB-2::acl_drop_recovery",
            "HB-3::live_block_unblock",
            "HB-4::deadman_rollback",
            "HB-5::burst_vs_benign (+ benign p95/p99)",
        ]
        print(json.dumps({"dry_run": True, "config": asdict(cfg), "plan": plan}, indent=2))
        return 0

    suite = Host2VmSuite(cfg, auto_attach_host=args.auto_attach_host)
    svcs = LocalHostServices(cfg.node2_host_ip, DEFAULT_HTTP_PORT, [DEFAULT_UDP_PRIMARY_PORT, DEFAULT_UDP_TEST_PORT])
    svcs_started = False
    try:
        if not suite.run_step("PRE", "preflight", suite.preflight):
            return 1
        svcs.start()
        svcs_started = True

        suite.run_step("HC-1", "host_only_flags", suite.hc1_host_only_flags)
        suite.run_step("HC-2", "ddos_and_service_config", suite.hc2_ddos_and_service_config)
        suite.run_step("HC-3", "acl_crud_host", suite.hc3_acl_crud_host)
        suite.run_step("HC-4", "inspect_all_host_views", suite.hc4_inspect_all_host_views)
        suite.run_step("HB-1", "baseline_2vm", suite.hb1_baseline_2vm)
        suite.run_step("HB-2", "acl_drop_recovery", suite.hb2_acl_drop_recovery)
        suite.run_step("HB-3", "live_block_unblock", suite.hb3_live_block_unblock)
        suite.run_step("HB-4", "deadman_rollback", suite.hb4_deadman_rollback)
        suite.run_step("HB-5", "burst_vs_benign", suite.hb5_burst_vs_benign)
    finally:
        if svcs_started:
            svcs.stop()
            # Clean up ephemeral local services from config
            for port, proto in ((DEFAULT_UDP_PRIMARY_PORT, "udp"), (DEFAULT_UDP_TEST_PORT, "udp"), (DEFAULT_HTTP_PORT, "tcp")):
                suite.cli.run("net", "service", "del", cfg.node2_host_ip, str(port), proto)
            try:
                suite.cli.commit_and_confirm(timeout_s=15)
            except Exception:
                suite.cli.run("tx", "discard")
        suite.restore_topology_if_switched()

    passed = sum(1 for r in suite.results if r.status == "PASS")
    failed = sum(1 for r in suite.results if r.status == "FAIL")
    print(f"\nSUMMARY: {passed}/{len(suite.results)} PASS, {failed} FAIL", flush=True)
    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "config": asdict(cfg),
                "passed": passed,
                "failed": failed,
                "results": [asdict(r) for r in suite.results],
            }, indent=2) + "\n",
            encoding="utf-8",
        )
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
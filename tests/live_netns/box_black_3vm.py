#!/usr/bin/env python3
"""Black-Box 3-VM End-to-End Wire Verification for LAPIS.

Verifies real external dataplane & control-plane behavior across the 3-VM
inline topology:

    node1 (stimulus/benign) -> node2 (LAPIS inline XDP ens18/ens20) -> node3 (services)

Scenarios:
  BB-1  Baseline Multi-Protocol (ICMP Echo, UDP 9000, UDP 9002, HTTP/TCP 8080)
  BB-2  Programmable ACL DROP & Delete Recovery (with inspect acl stats check)
  BB-3  Live Operational Block & Unblock (lapisctl block add / del)
  BB-4  Deadman Switch Auto-Rollback on Live Traffic (RFC 6241 confirmed commit)
  BB-5  Controlled Attack Burst (198.18.x.x) vs Benign Survival (192.168.10.100)

Run this script on node2 (where lapis_run and lapisctl reside). Use --dry-run
to validate CLI arguments, config.env parsing, scenario plan, and response
parsers offline without SSHing to any VM.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import shutil
from string import Template
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
import urllib.error
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_PATH = "experiments/testbed/config.env"
DEFAULT_CLI_PATH = "build/lapisctl"
DEFAULT_SOCKET_PATH = "/run/lapis/lapisd.sock"
DEFAULT_ACL_SEQ = 9002
DEFAULT_UDP_PRIMARY_PORT = 9000
DEFAULT_UDP_TEST_PORT = 9002
DEFAULT_HTTP_PORT = 8080
DEFAULT_BURST_PPS = 2000
DEFAULT_BURST_SECONDS = 6.0


# ---------------------------------------------------------------------------
# Configuration Loading & Validation
# ---------------------------------------------------------------------------


@dataclass
class TestbedConfig:
    config_path: str
    node1_ssh: str
    node2_ssh: str
    node3_ssh: str
    node1_iface: str
    node1_benign_iface: str
    node2_outside_if: str
    node2_inside_if: str
    node2_outside_mac: str
    node3_iface: str
    gateway_ip: str
    protected_ip: str
    benign_ip: str
    block_test_ip: str
    benign_sources: List[str]
    reflector_ips: List[str]
    udp_echo_ports: List[int]
    http_port: int
    remote_dir: str
    node3_state: str
    ssh_key: Optional[str] = None
    known_hosts: Optional[str] = None


_SHELL_DEFAULT_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*):-([^}]*)\}")


def _expand_shell_value(val: str, expansion_env: Dict[str, str]) -> str:
    def _repl(match: re.Match[str]) -> str:
        name, default = match.group(1), match.group(2)
        cur = expansion_env.get(name)
        return cur if cur else default

    return Template(_SHELL_DEFAULT_RE.sub(_repl, val)).safe_substitute(expansion_env)


def parse_env_file(env_path: Path, repo_root: Path = REPO_ROOT) -> Dict[str, str]:
    """Parse KEY=VALUE pairs from config.env with ${VAR} and ${VAR:-default} expansion (stdlib only)."""
    if not env_path.is_file():
        raise FileNotFoundError(f"config file not found: {env_path}")

    expansion_env = os.environ.copy()
    expansion_env.setdefault("LAPIS_REPO_ROOT", str(repo_root))
    sudo_user = expansion_env.get("SUDO_USER")
    if sudo_user:
        try:
            expansion_env["HOME"] = pwd.getpwnam(sudo_user).pw_dir
        except KeyError:
            pass

    parsed: Dict[str, str] = {}
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        val = _expand_shell_value(val, expansion_env)
        parsed[key] = val
        expansion_env[key] = val
    return parsed


def _split_csv(value: str) -> List[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def load_testbed_config(config_path: str) -> TestbedConfig:
    """Load and validate TestbedConfig from experiments/testbed/config.env."""
    path = Path(config_path)
    if not path.is_absolute() and not path.is_file():
        candidate = REPO_ROOT / path
        if candidate.is_file():
            path = candidate

    raw = parse_env_file(path)

    benign_sources = _split_csv(raw.get("LAPIS_BENIGN_SOURCES", "198.18.10.10"))
    benign_ip = raw.get(
        "LAPIS_BENIGN_PRIMARY_V4",
        benign_sources[0] if benign_sources else raw.get("LAPIS_NODE1_OUTBOUND_IP", "198.18.10.10"),
    )
    # Pick a distinct benign source IP for BB-3 block/unblock if available so .100 stays clean.
    block_test_ip = next((ip for ip in benign_sources if ip != benign_ip), benign_ip)

    reflector_ips = _split_csv(raw.get("LAPIS_REFLECTOR_IPS", "198.18.0.2"))
    udp_ports = [int(p) for p in _split_csv(raw.get("LAPIS_UDP_ECHO_PORTS", "9000,9001,9002"))]
    http_port = int(raw.get("LAPIS_HTTP_PORT", str(DEFAULT_HTTP_PORT)))

    ssh_key_val = raw.get("LAPIS_BENIGN_SSH_KEY")
    ssh_key = ssh_key_val if (ssh_key_val and Path(ssh_key_val).is_file()) else None
    known_hosts_val = raw.get("LAPIS_BENIGN_KNOWN_HOSTS")
    known_hosts = known_hosts_val if (known_hosts_val and Path(known_hosts_val).is_file()) else None

    cfg = TestbedConfig(
        config_path=str(path),
        node1_ssh=raw.get("LAPIS_NODE1_SSH", "fxz@10.0.0.101"),
        node2_ssh=raw.get("LAPIS_NODE2_SSH", "fxz@10.0.0.102"),
        node3_ssh=raw.get("LAPIS_NODE3_SSH", "fxz@10.0.0.103"),
        node1_iface=raw.get("LAPIS_NODE1_IFACE", "ens21"),
        node1_benign_iface=raw.get("LAPIS_NODE1_BENIGN_IFACE", "ens21"),
        node2_outside_if=raw.get("LAPIS_NODE2_OUTSIDE_IF", "ens18"),
        node2_inside_if=raw.get("LAPIS_NODE2_INSIDE_IF", "ens20"),
        node2_outside_mac=raw.get("LAPIS_NODE2_OUTSIDE_MAC", "bc:24:11:62:80:25"),
        node3_iface=raw.get("LAPIS_NODE3_IFACE", "ens18"),
        gateway_ip=raw.get("LAPIS_GATEWAY_IP", "192.168.10.2"),
        protected_ip=raw.get("LAPIS_PROTECTED_IP", "192.168.20.3"),
        benign_ip=benign_ip,
        block_test_ip=block_test_ip,
        benign_sources=benign_sources,
        reflector_ips=reflector_ips,
        udp_echo_ports=udp_ports,
        http_port=http_port,
        remote_dir=raw.get("LAPIS_REMOTE_DIR", str(REPO_ROOT / "experiments/testbed/node1")),
        node3_state=raw.get("LAPIS_NODE3_STATE", "/run/lapis-node3.json"),
        ssh_key=ssh_key,
        known_hosts=known_hosts,
    )
    validate_testbed_config(cfg)
    return cfg


def validate_testbed_config(cfg: TestbedConfig) -> None:
    """Validate mandatory testbed config fields before execution."""
    if not cfg.node1_ssh or not cfg.node3_ssh:
        raise ValueError("LAPIS_NODE1_SSH and LAPIS_NODE3_SSH must be non-empty")
    if cfg.node2_outside_if == cfg.node2_inside_if:
        raise ValueError("LAPIS_NODE2_OUTSIDE_IF and LAPIS_NODE2_INSIDE_IF must differ")
    if DEFAULT_UDP_PRIMARY_PORT not in cfg.udp_echo_ports:
        raise ValueError(f"LAPIS_UDP_ECHO_PORTS must include {DEFAULT_UDP_PRIMARY_PORT}: {cfg.udp_echo_ports}")
    if DEFAULT_UDP_TEST_PORT not in cfg.udp_echo_ports:
        raise ValueError(f"LAPIS_UDP_ECHO_PORTS must include {DEFAULT_UDP_TEST_PORT}: {cfg.udp_echo_ports}")
    if not cfg.protected_ip or not cfg.benign_ip:
        raise ValueError("LAPIS_PROTECTED_IP and LAPIS_NODE1_OUTBOUND_IP must be non-empty")


# ---------------------------------------------------------------------------
# Response Parsers (Pure Functions, Verified by --dry-run)
# ---------------------------------------------------------------------------


def parse_kv_tokens(line: str) -> Dict[str, str]:
    """Parse space-separated key=value tokens from a lapisctl OK reply line."""
    fields: Dict[str, str] = {}
    tokens = line.strip().split()
    if tokens and tokens[0] in ("OK", "ERR"):
        tokens = tokens[1:]
    for tok in tokens:
        if "=" in tok:
            k, v = tok.split("=", 1)
            fields[k] = v
    return fields


def parse_status_reply(reply: str) -> Dict[str, str]:
    """Parse `lapisctl inspect status` output."""
    first = reply.strip().splitlines()[0] if reply.strip() else ""
    if not first.startswith("OK "):
        raise ValueError(f"unexpected inspect status reply: {reply!r}")
    return parse_kv_tokens(first)


def parse_running_reply(reply: str) -> Dict[str, Any]:
    """Parse `lapisctl inspect running` output."""
    first = reply.strip().splitlines()[0] if reply.strip() else ""
    if not first.startswith("OK "):
        raise ValueError(f"unexpected inspect running reply: {reply!r}")
    kv = parse_kv_tokens(first)
    return {
        "raw": kv,
        "running_revision": int(kv.get("running_revision", "0")),
        "pending_confirm": int(kv.get("pending_confirm", "0")),
        "confirm_remaining_s": float(kv.get("confirm_remaining_s", "0.0")),
        "commit_preparing": int(kv.get("commit_preparing", "0")),
        "commit_preparation": kv.get("commit_preparation", "idle"),
        "mode": kv.get("mode", "unknown"),
    }


def parse_traffic_reply(reply: str) -> Dict[str, int]:
    """Parse `lapisctl inspect traffic` output into integer rx/pass/drop counters."""
    first = reply.strip().splitlines()[0] if reply.strip() else ""
    if not first.startswith("OK "):
        raise ValueError(f"unexpected inspect traffic reply: {reply!r}")
    kv = parse_kv_tokens(first)
    for key in ("rx", "pass", "drop"):
        if key not in kv:
            raise ValueError(f"missing {key!r} in inspect traffic reply: {reply!r}")
    return {
        "rx": int(kv["rx"]),
        "pass": int(kv["pass"]),
        "drop": int(kv["drop"]),
        "sample_ns": int(kv.get("sample_ns", "0")),
    }


def parse_acl_stats_reply(reply: str) -> Dict[str, Any]:
    """Parse `lapisctl inspect acl stats` multi-line output."""
    lines = [ln.strip() for ln in reply.strip().splitlines() if ln.strip()]
    if not lines or not lines[0].startswith("OK "):
        raise ValueError(f"unexpected inspect acl stats reply: {reply!r}")
    header = parse_kv_tokens(lines[0])
    rules: List[Dict[str, Any]] = []
    total_pkts = 0
    total_bytes = 0
    for ln in lines[1:]:
        if ln.startswith("truncated="):
            continue
        kv = parse_kv_tokens(ln)
        if "seq" not in kv and "pkts" not in kv:
            continue
        pkts = int(kv.get("pkts", "0"))
        nbytes = int(kv.get("bytes", "0"))
        total_pkts += pkts
        total_bytes += nbytes
        rules.append({
            "rule": int(kv.get("rule", "0")),
            "acl_id": int(kv.get("acl_id", "0")),
            "seq": int(kv.get("seq", "0")),
            "dir": kv.get("dir", ""),
            "stage": kv.get("stage", ""),
            "ifindex": int(kv.get("if", "0")),
            "act": int(kv.get("act", "0")),
            "pkts": pkts,
            "bytes": nbytes,
            "rl_drops": int(kv.get("rl_drops", "0")),
        })
    return {
        "slot": int(header.get("slot", "0")),
        "rule_count": int(header.get("rules", str(len(rules)))),
        "total_pkts": total_pkts,
        "total_bytes": total_bytes,
        "rules": rules,
    }


def acl_pkts_for_seq(stats: Dict[str, Any], seq: int) -> int:
    """Return summed packet hits for all ACL entries matching seq."""
    return sum(r["pkts"] for r in stats.get("rules", []) if r.get("seq") == seq)


def parse_ddos_status_reply(reply: str) -> Dict[str, Any]:
    """Parse `lapisctl inspect ddos status` output."""
    first = reply.strip().splitlines()[0] if reply.strip() else ""
    if not first.startswith("OK "):
        raise ValueError(f"unexpected inspect ddos status reply: {reply!r}")
    kv = parse_kv_tokens(first)
    return {
        "v5_mode": kv.get("v5_mode", "unknown"),
        "macro_engine": kv.get("macro_engine", "unknown"),
        "ml_ready": int(kv.get("ml_ready", "0")),
        "pop_ready_obs": int(kv.get("pop_ready_obs", "0")),
        "pop_total_ref": int(kv.get("pop_total_ref", "0")),
        "micro_probation_cnt": int(kv.get("micro_probation_cnt", "0")),
        "micro_blocked_cnt": int(kv.get("micro_blocked_cnt", "0")),
        "override_triggered": int(kv.get("override_triggered", "0")),
    }


def parse_ping_received(stdout: str) -> Tuple[int, int]:
    """Extract (transmitted, received) counts from Linux iputils ping output."""
    m = re.search(r"(\d+)\s+packets transmitted,\s+(\d+)\s+(?:packets\s+)?received", stdout)
    if not m:
        return (0, 0)
    return (int(m.group(1)), int(m.group(2)))


# ---------------------------------------------------------------------------
# Helpers: Polling, Local lapisctl Wrapper, Remote SSH Runner & Cleanup
# ---------------------------------------------------------------------------


def wait_until(
    fn: Callable[[], Any],
    predicate: Callable[[Any], bool],
    description: str,
    timeout: float = 15.0,
    interval: float = 0.1,
) -> Any:
    """Poll fn() until predicate(result) is True or timeout expires."""
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = fn()
        if predicate(last):
            return last
        time.sleep(interval)
    last = fn()
    if predicate(last):
        return last
    raise RuntimeError(f"timed out waiting for {description}; last={last!r}")


def resolve_cli_path(cli_path: str) -> str:
    """Resolve lapisctl path from explicit path, REPO_ROOT-relative path, or PATH."""
    p = Path(cli_path)
    if p.is_file():
        return str(p)
    if not p.is_absolute():
        repo_candidate = REPO_ROOT / p
        if repo_candidate.is_file():
            return str(repo_candidate)
    found = shutil.which(cli_path)
    return found if found else cli_path


class LapisCli:
    """Wrapper around `lapisctl --socket <sock> ...` executed on node2."""

    def __init__(self, cli_path: str, socket_path: str, timeout: float = 15.0):
        self.cli_path = resolve_cli_path(cli_path)
        self.socket_path = socket_path
        self.timeout = timeout

    def run(self, args: Sequence[str], *, check_ok: bool = True) -> str:
        cmd = [self.cli_path, "--socket", self.socket_path, *args]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout)
        out = (proc.stdout or "").strip()
        err = (proc.stderr or "").strip()
        if proc.returncode != 0:
            raise RuntimeError(
                f"lapisctl failed (rc={proc.returncode}): {shlex.join(cmd)} | stdout={out!r} stderr={err!r}"
            )
        if check_ok and not out.startswith("OK"):
            raise RuntimeError(f"lapisctl returned non-OK: {shlex.join(cmd)} -> {out!r}")
        return out

    def inspect_status(self) -> Dict[str, str]:
        return parse_status_reply(self.run(["inspect", "status"]))

    def inspect_running(self) -> Dict[str, Any]:
        return parse_running_reply(self.run(["inspect", "running"]))

    def inspect_traffic(self) -> Dict[str, int]:
        return parse_traffic_reply(self.run(["inspect", "traffic"]))

    def inspect_acl_stats(self) -> Dict[str, Any]:
        return parse_acl_stats_reply(self.run(["inspect", "acl", "stats"]))

    def inspect_ddos_status(self) -> Dict[str, Any]:
        return parse_ddos_status_reply(self.run(["inspect", "ddos", "status"]))

    def tx_commit_and_wait(self, timeout_s: int, wait_s: float = 15.0) -> Dict[str, Any]:
        """Run `tx validate` + `tx commit --timeout <timeout_s>` and wait until trial is active."""
        self.run(["tx", "validate"])
        reply = self.run(["tx", "commit", "--timeout", str(timeout_s)])
        if not reply.startswith(("OK committed-confirmed", "OK preparing-commit", "OK ")):
            raise RuntimeError(f"unexpected tx commit reply: {reply!r}")

        def _poll() -> Dict[str, Any]:
            st = self.inspect_running()
            if st["commit_preparing"] == 0 and st["commit_preparation"] in ("failed", "cancelled", "timeout"):
                raise RuntimeError(f"commit preparation failed: {st}")
            return st

        return wait_until(
            _poll,
            lambda st: st["pending_confirm"] == 1,
            "pending_confirm=1 after tx commit",
            timeout=wait_s,
            interval=0.1,
        )

    def tx_confirm_and_wait(self, wait_s: float = 15.0) -> Dict[str, Any]:
        """Run `tx confirm` and wait until confirmation persistence finishes."""
        self.run(["tx", "confirm"])
        return wait_until(
            self.inspect_running,
            lambda st: st["pending_confirm"] == 0,
            "pending_confirm=0 after tx confirm",
            timeout=wait_s,
            interval=0.1,
        )


class RemoteRunner:
    """SSH command and wire-probe runner for node1 and node3."""

    def __init__(self, cfg: TestbedConfig, ssh_timeout: int = 5):
        self.cfg = cfg
        self.ssh_timeout = ssh_timeout

    def _ssh_base(self) -> List[str]:
        opts = [
            "ssh",
            "-o", "BatchMode=yes",
            "-o", f"ConnectTimeout={self.ssh_timeout}",
            "-o", "StrictHostKeyChecking=accept-new",
        ]
        if self.cfg.ssh_key:
            opts += ["-i", self.cfg.ssh_key]
        if self.cfg.known_hosts:
            opts += ["-o", f"UserKnownHostsFile={self.cfg.known_hosts}"]
        return opts

    def ssh_run(self, host: str, argv: Sequence[str], timeout: float = 30.0) -> subprocess.CompletedProcess:
        cmd = [*self._ssh_base(), "--", host, shlex.join(argv)]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)

    def ssh_popen(self, host: str, argv: Sequence[str]) -> subprocess.Popen:
        cmd = [*self._ssh_base(), "--", host, shlex.join(argv)]
        return subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def check_ssh(self, host: str) -> None:
        proc = self.ssh_run(host, ["true"], timeout=float(self.ssh_timeout) + 5.0)
        if proc.returncode != 0:
            raise RuntimeError(f"SSH liveness failed for {host}: {proc.stderr.strip() or proc.stdout.strip()}")

    def probe_icmp(
        self,
        host: str,
        dst_ip: str,
        src_ip: Optional[str] = None,
        count: int = 2,
        wait_s: int = 2,
    ) -> Dict[str, Any]:
        argv = ["ping", "-n", "-c", str(count), "-W", str(wait_s)]
        if src_ip:
            argv += ["-I", src_ip]
        argv.append(dst_ip)
        proc = self.ssh_run(host, argv, timeout=float(count * wait_s) + 8.0)
        tx, rx = parse_ping_received(proc.stdout)
        return {
            "ok": proc.returncode == 0 and rx >= 1,
            "transmitted": tx,
            "received": rx,
            "returncode": proc.returncode,
        }

    def probe_udp(
        self,
        host: str,
        dst_ip: str,
        port: int,
        src_ip: Optional[str] = None,
        attempts: int = 3,
        timeout_s: float = 1.2,
    ) -> Dict[str, Any]:
        """Run a self-contained stdlib UDP echo probe from `host`."""
        script = (
            "import json, socket, sys, time\n"
            "dst, port, src, attempts, timeout_s = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4]), float(sys.argv[5])\n"
            "sent = 0; recv = 0; errs = []\n"
            "for i in range(attempts):\n"
            "    payload = f'LAPIS-BB-{port}-{i}-{time.time_ns()}'.encode('ascii')\n"
            "    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:\n"
            "        s.settimeout(timeout_s)\n"
            "        if src:\n"
            "            s.bind((src, 0))\n"
            "        sent += 1\n"
            "        try:\n"
            "            s.sendto(payload, (dst, port))\n"
            "            data, _ = s.recvfrom(2048)\n"
            "            if data == payload:\n"
            "                recv += 1\n"
            "            else:\n"
            "                errs.append('payload_mismatch')\n"
            "        except OSError as exc:\n"
            "            errs.append(type(exc).__name__)\n"
            "print(json.dumps({'sent': sent, 'received': recv, 'errors': errs}))\n"
        )
        proc = self.ssh_run(
            host,
            ["python3", "-c", script, dst_ip, str(port), src_ip or "", str(attempts), str(timeout_s)],
            timeout=attempts * timeout_s + 10.0,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"UDP probe runner error on {host}: {proc.stderr.strip() or proc.stdout.strip()}")
        data = json.loads(proc.stdout.strip().splitlines()[-1])
        data["ok"] = data["received"] >= 1
        data["dropped_all"] = data["sent"] == attempts and data["received"] == 0
        return data

    def probe_http(
        self,
        host: str,
        dst_ip: str,
        port: int,
        src_ip: Optional[str] = None,
        path: str = "/tiny.bin",
        expected_len: int = 64,
        timeout_s: float = 3.0,
    ) -> Dict[str, Any]:
        """Run a self-contained stdlib HTTP/1.1 GET probe from `host`."""
        script = (
            "import json, socket, sys\n"
            "dst, port, src, path, exp_len, timeout_s = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], int(sys.argv[5]), float(sys.argv[6])\n"
            "out = {'ok': False, 'status': None, 'body_len': 0, 'error': None}\n"
            "try:\n"
            "    sa = (src, 0) if src else None\n"
            "    with socket.create_connection((dst, port), timeout=timeout_s, source_address=sa) as s:\n"
            "        s.settimeout(timeout_s)\n"
            "        req = f'GET {path} HTTP/1.1\\r\\nHost: lab\\r\\nConnection: close\\r\\n\\r\\n'.encode('ascii')\n"
            "        s.sendall(req)\n"
            "        chunks = []\n"
            "        while True:\n"
            "            buf = s.recv(4096)\n"
            "            if not buf:\n"
            "                break\n"
            "            chunks.append(buf)\n"
            "    raw = b''.join(chunks)\n"
            "    head, _, body = raw.partition(b'\\r\\n\\r\\n')\n"
            "    status_line = head.split(b'\\r\\n', 1)[0].decode('ascii', errors='replace')\n"
            "    parts = status_line.split()\n"
            "    code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else None\n"
            "    out['status'] = code\n"
            "    out['body_len'] = len(body)\n"
            "    out['ok'] = (code == 200 and len(body) == exp_len and body == b'B' * exp_len)\n"
            "except Exception as exc:\n"
            "    out['error'] = f'{type(exc).__name__}: {exc}'\n"
            "print(json.dumps(out))\n"
        )
        proc = self.ssh_run(
            host,
            ["python3", "-c", script, dst_ip, str(port), src_ip or "", path, str(expected_len), str(timeout_s)],
            timeout=timeout_s + 10.0,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"HTTP probe runner error on {host}: {proc.stderr.strip() or proc.stdout.strip()}")
        return json.loads(proc.stdout.strip().splitlines()[-1])

    def start_attack_burst(
        self,
        pps: int,
        seconds: float,
        profile: str = "mix",
    ) -> Tuple[subprocess.Popen, str]:
        """Launch controlled disjoint 198.18.x.x UDP/SYN burst on node1 via burst_sender.py."""
        burst_script = f"{self.cfg.remote_dir}/burst_sender.py"
        argv = [
            "sudo", "-n", "python3", burst_script,
            "--iface", self.cfg.node1_iface,
            "--dst-mac", self.cfg.node2_outside_mac,
            "--profile", profile,
            "--ip-mode", "disjoint",
            "--pps", str(pps),
            "--seconds", str(seconds),
            "--isolated-confirmed",
        ]
        return self.ssh_popen(self.cfg.node1_ssh, argv), burst_script


class CleanupRegistry:
    """Tracks temporary ACL rules, live blocks, pending tx, and remote generators for finally cleanup."""

    def __init__(self, cli: LapisCli, runner: RemoteRunner, cfg: TestbedConfig):
        self.cli = cli
        self.runner = runner
        self.cfg = cfg
        self.acl_seqs: List[int] = []
        self.blocks: List[Tuple[str, str]] = []
        self.local_procs: List[subprocess.Popen] = []
        self.remote_patterns: List[str] = []

    def track_acl(self, seq: int) -> None:
        if seq not in self.acl_seqs:
            self.acl_seqs.append(seq)

    def untrack_acl(self, seq: int) -> None:
        if seq in self.acl_seqs:
            self.acl_seqs.remove(seq)

    def track_block(self, ip: str, proto: str) -> None:
        key = (ip, proto)
        if key not in self.blocks:
            self.blocks.append(key)

    def untrack_block(self, ip: str, proto: str) -> None:
        key = (ip, proto)
        if key in self.blocks:
            self.blocks.remove(key)

    def track_proc(self, proc: subprocess.Popen, remote_pattern: str) -> None:
        self.local_procs.append(proc)
        if remote_pattern and remote_pattern not in self.remote_patterns:
            self.remote_patterns.append(remote_pattern)

    def untrack_proc(self, proc: subprocess.Popen, remote_pattern: str) -> None:
        if proc in self.local_procs:
            self.local_procs.remove(proc)
        if remote_pattern and remote_pattern in self.remote_patterns:
            self.remote_patterns.remove(remote_pattern)

    def cleanup_all(self) -> Dict[str, Any]:
        """Best-effort cleanup executed in finally; never raises to mask test failures."""
        actions: List[Dict[str, Any]] = []

        # 1. Stop any local SSH burst handles and remote generator processes on node1.
        for proc in list(self.local_procs):
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=3.0)
                    actions.append({"action": "terminate_local_ssh_proc", "ok": True})
                except Exception as exc:
                    try:
                        proc.kill()
                        proc.wait(timeout=2.0)
                    except Exception:
                        pass
                    actions.append({"action": "kill_local_ssh_proc", "ok": False, "error": str(exc)})
        self.local_procs.clear()

        for pattern in list(self.remote_patterns):
            try:
                self.runner.ssh_run(self.cfg.node1_ssh, ["sudo", "-n", "pkill", "-f", pattern], timeout=8.0)
                actions.append({"action": f"remote_pkill:{pattern}", "ok": True})
            except Exception as exc:
                actions.append({"action": f"remote_pkill:{pattern}", "ok": False, "error": str(exc)})
        self.remote_patterns.clear()

        # 2. Remove any temporary live operational blocks.
        for ip, proto in list(self.blocks):
            try:
                self.cli.run(["block", "del", ip, proto], check_ok=False)
                actions.append({"action": f"block_del:{ip}:{proto}", "ok": True})
            except Exception as exc:
                actions.append({"action": f"block_del:{ip}:{proto}", "ok": False, "error": str(exc)})
        self.blocks.clear()

        # 3. Roll back any active unconfirmed commit and discard dirty candidate.
        try:
            running = self.cli.inspect_running()
            if running["pending_confirm"] == 1:
                self.cli.run(["tx", "rollback"], check_ok=False)
                wait_until(
                    self.cli.inspect_running,
                    lambda st: st["pending_confirm"] == 0,
                    "cleanup tx rollback",
                    timeout=10.0,
                )
                actions.append({"action": "tx_rollback", "ok": True})
            self.cli.run(["tx", "discard"], check_ok=False)
            actions.append({"action": "tx_discard", "ok": True})
        except Exception as exc:
            actions.append({"action": "tx_rollback_or_discard", "ok": False, "error": str(exc)})

        # 4. Remove any temporary ACL test rules that remain committed.
        for seq in list(self.acl_seqs):
            try:
                res = self.cli.run(
                    ["acl", "rule", "del", f"seq={seq}", "dir=ingress", "stage=pre", "if=outside"],
                    check_ok=False,
                )
                if res.startswith("OK"):
                    self.cli.tx_commit_and_wait(30)
                    self.cli.tx_confirm_and_wait()
                    actions.append({"action": f"acl_rule_del_commit:seq={seq}", "ok": True})
                else:
                    actions.append({"action": f"acl_rule_del_skip:seq={seq}", "ok": True, "note": res})
            except Exception as exc:
                actions.append({"action": f"acl_rule_del:seq={seq}", "ok": False, "error": str(exc)})
        self.acl_seqs.clear()

        return {"actions": actions, "all_ok": all(a.get("ok", False) for a in actions)}


# ---------------------------------------------------------------------------
# Pre-Flight Verification
# ---------------------------------------------------------------------------


def check_webui_health(webui_url: str, timeout: float = 5.0) -> Dict[str, Any]:
    """Optional check against `<webui_url>/api/v1/health`."""
    url = webui_url.rstrip("/") + "/api/v1/health"
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            ok = resp.status == 200 and bool(body.get("ok", False))
            return {"url": url, "status": resp.status, "ok": ok, "body": body}
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        return {"url": url, "status": None, "ok": False, "error": str(exc)}


def run_preflight(
    cli: LapisCli,
    runner: RemoteRunner,
    cfg: TestbedConfig,
    webui_url: Optional[str],
) -> Dict[str, Any]:
    """Verify node2 XDP attachment, SSH to node1/node3, node3 services, and optional WebUI."""
    report: Dict[str, Any] = {}

    if not Path(cli.cli_path).is_file():
        raise RuntimeError(f"lapisctl binary not found: {cli.cli_path}")
    if not Path(cli.socket_path).exists():
        raise RuntimeError(f"control socket not found: {cli.socket_path}")

    # 1. Verify node2 LAPIS daemon attached=yes on expected outside/inside NICs.
    status = cli.inspect_status()
    report["node2_status"] = status
    if status.get("running") != "yes":
        raise RuntimeError(f"node2 daemon is not running: {status}")
    if status.get("attached") != "yes":
        raise RuntimeError(f"node2 XDP is not attached (expected attached=yes): {status}")
    if status.get("out") != cfg.node2_outside_if or status.get("in") != cfg.node2_inside_if:
        raise RuntimeError(
            f"node2 XDP interfaces mismatch: got out={status.get('out')} in={status.get('in')}, "
            f"expected out={cfg.node2_outside_if} in={cfg.node2_inside_if}"
        )
    if status.get("pending_confirm", "0") != "0":
        raise RuntimeError(f"node2 has an active pending_confirm transaction before test start: {status}")

    # 2. Verify SSH connectivity to node1 and node3.
    runner.check_ssh(cfg.node1_ssh)
    runner.check_ssh(cfg.node3_ssh)
    report["ssh"] = {"node1": cfg.node1_ssh, "node3": cfg.node3_ssh, "ok": True}

    # 3. Verify target services on node3 respond locally (ICMP, UDP 9000/9002, HTTP 8080).
    n3_icmp = runner.probe_icmp(cfg.node3_ssh, cfg.protected_ip, count=1, wait_s=2)
    n3_udp9000 = runner.probe_udp(cfg.node3_ssh, cfg.protected_ip, DEFAULT_UDP_PRIMARY_PORT, attempts=2, timeout_s=1.0)
    n3_udp9002 = runner.probe_udp(cfg.node3_ssh, cfg.protected_ip, DEFAULT_UDP_TEST_PORT, attempts=2, timeout_s=1.0)
    n3_http = runner.probe_http(cfg.node3_ssh, cfg.protected_ip, cfg.http_port, timeout_s=3.0)
    report["node3_services"] = {
        "icmp": n3_icmp,
        "udp_9000": n3_udp9000,
        "udp_9002": n3_udp9002,
        "http_8080": n3_http,
    }
    if not (n3_icmp["ok"] and n3_udp9000["ok"] and n3_udp9002["ok"] and n3_http["ok"]):
        raise RuntimeError(f"node3 target services pre-flight failed: {report['node3_services']}")

    # 4. Optional WebUI health check.
    if webui_url:
        w = check_webui_health(webui_url)
        report["webui"] = w
        if not w["ok"]:
            raise RuntimeError(f"WebUI health check failed: {w}")

    return report


# ---------------------------------------------------------------------------
# 5 Black-Box Wire Scenarios (BB-1 .. BB-5)
# ---------------------------------------------------------------------------


def run_bb1_baseline(cli: LapisCli, runner: RemoteRunner, cfg: TestbedConfig, _cleanup: CleanupRegistry) -> Dict[str, Any]:
    """BB-1: ICMP Echo, UDP 9000, UDP 9002, HTTP/TCP 8080 from node1 benign IP to node3 all PASS."""
    icmp = runner.probe_icmp(cfg.node1_ssh, cfg.protected_ip, src_ip=cfg.benign_ip, count=2, wait_s=2)
    udp9000 = runner.probe_udp(cfg.node1_ssh, cfg.protected_ip, DEFAULT_UDP_PRIMARY_PORT, src_ip=cfg.benign_ip, attempts=2)
    udp9002 = runner.probe_udp(cfg.node1_ssh, cfg.protected_ip, DEFAULT_UDP_TEST_PORT, src_ip=cfg.benign_ip, attempts=2)
    http8080 = runner.probe_http(cfg.node1_ssh, cfg.protected_ip, cfg.http_port, src_ip=cfg.benign_ip)

    details = {
        "src_ip": cfg.benign_ip,
        "dst_ip": cfg.protected_ip,
        "icmp": icmp,
        "udp_9000": udp9000,
        "udp_9002": udp9002,
        "http_8080": http8080,
    }
    if not (icmp["ok"] and udp9000["ok"] and udp9002["ok"] and http8080["ok"]):
        raise AssertionError(f"BB-1 baseline probe failed: {details}")
    return details


def run_bb2_acl_drop_recovery(
    cli: LapisCli,
    runner: RemoteRunner,
    cfg: TestbedConfig,
    cleanup: CleanupRegistry,
    acl_seq: int,
) -> Dict[str, Any]:
    """BB-2: ACL DROP UDP 9002 -> DROP + UDP 9000 PASS + acl stats pkts++ -> del rule -> UDP 9002 PASS."""
    # Stage & confirm ACL DROP for UDP dport=9002.
    cli.run([
        "acl", "rule", "add",
        f"seq={acl_seq}", "dir=ingress", "stage=pre", "if=outside",
        "act=drop", "proto=udp", f"dport={DEFAULT_UDP_TEST_PORT}",
    ])
    cleanup.track_acl(acl_seq)
    cli.tx_commit_and_wait(30)
    cli.tx_confirm_and_wait()

    stats_before = cli.inspect_acl_stats()
    pkts_before = acl_pkts_for_seq(stats_before, acl_seq)

    drop_9002 = runner.probe_udp(
        cfg.node1_ssh, cfg.protected_ip, DEFAULT_UDP_TEST_PORT, src_ip=cfg.benign_ip, attempts=3, timeout_s=1.0
    )
    pass_9000 = runner.probe_udp(
        cfg.node1_ssh, cfg.protected_ip, DEFAULT_UDP_PRIMARY_PORT, src_ip=cfg.benign_ip, attempts=2, timeout_s=1.2
    )

    stats_after = cli.inspect_acl_stats()
    pkts_after = acl_pkts_for_seq(stats_after, acl_seq)

    if not drop_9002["dropped_all"]:
        raise AssertionError(f"BB-2 expected UDP {DEFAULT_UDP_TEST_PORT} DROP (0 replies), got: {drop_9002}")
    if not pass_9000["ok"]:
        raise AssertionError(f"BB-2 expected UDP {DEFAULT_UDP_PRIMARY_PORT} PASS during 9002 DROP, got: {pass_9000}")
    if pkts_after <= pkts_before:
        raise AssertionError(
            f"BB-2 expected inspect acl stats pkts to increase for seq={acl_seq}: before={pkts_before}, after={pkts_after}"
        )

    # Delete rule, commit & confirm, then verify UDP 9002 recovers.
    cli.run(["acl", "rule", "del", f"seq={acl_seq}", "dir=ingress", "stage=pre", "if=outside"])
    cli.tx_commit_and_wait(30)
    cli.tx_confirm_and_wait()
    cleanup.untrack_acl(acl_seq)

    recover_9002 = runner.probe_udp(
        cfg.node1_ssh, cfg.protected_ip, DEFAULT_UDP_TEST_PORT, src_ip=cfg.benign_ip, attempts=2, timeout_s=1.2
    )
    if not recover_9002["ok"]:
        raise AssertionError(f"BB-2 expected UDP {DEFAULT_UDP_TEST_PORT} recovery PASS after rule del, got: {recover_9002}")

    return {
        "acl_seq": acl_seq,
        "drop_udp_9002": drop_9002,
        "pass_udp_9000": pass_9000,
        "acl_pkts_before": pkts_before,
        "acl_pkts_after": pkts_after,
        "acl_pkts_delta": pkts_after - pkts_before,
        "recover_udp_9002": recover_9002,
    }


def run_bb3_live_block_unblock(
    cli: LapisCli,
    runner: RemoteRunner,
    cfg: TestbedConfig,
    cleanup: CleanupRegistry,
) -> Dict[str, Any]:
    """BB-3: `lapisctl block add <src_ip> udp --ttl 30` -> DROP -> `block del` -> PASS."""
    # Verify preferred test source IP is reachable; fall back to primary benign_ip if not bound on node1.
    test_ip = cfg.block_test_ip
    pre = runner.probe_udp(cfg.node1_ssh, cfg.protected_ip, DEFAULT_UDP_PRIMARY_PORT, src_ip=test_ip, attempts=2)
    if not pre["ok"] and test_ip != cfg.benign_ip:
        test_ip = cfg.benign_ip
        pre = runner.probe_udp(cfg.node1_ssh, cfg.protected_ip, DEFAULT_UDP_PRIMARY_PORT, src_ip=test_ip, attempts=2)
    if not pre["ok"]:
        raise AssertionError(f"BB-3 baseline UDP probe from {test_ip} failed before block add: {pre}")

    cli.run(["block", "add", test_ip, "udp", "--ttl", "30"])
    cleanup.track_block(test_ip, "udp")

    blocked = runner.probe_udp(
        cfg.node1_ssh, cfg.protected_ip, DEFAULT_UDP_PRIMARY_PORT, src_ip=test_ip, attempts=3, timeout_s=1.0
    )
    if not blocked["dropped_all"]:
        raise AssertionError(f"BB-3 expected UDP DROP for blocked IP {test_ip}, got: {blocked}")

    cli.run(["block", "del", test_ip, "udp"])
    cleanup.untrack_block(test_ip, "udp")

    unblocked = runner.probe_udp(
        cfg.node1_ssh, cfg.protected_ip, DEFAULT_UDP_PRIMARY_PORT, src_ip=test_ip, attempts=2, timeout_s=1.2
    )
    if not unblocked["ok"]:
        raise AssertionError(f"BB-3 expected UDP PASS after block del for {test_ip}, got: {unblocked}")

    return {
        "src_ip": test_ip,
        "before_block": pre,
        "during_block": blocked,
        "after_unblock": unblocked,
    }


def run_bb4_deadman_rollback(
    cli: LapisCli,
    runner: RemoteRunner,
    cfg: TestbedConfig,
    cleanup: CleanupRegistry,
    acl_seq: int,
) -> Dict[str, Any]:
    """BB-4: Stage + `tx commit --timeout 8` WITHOUT confirm -> DROP -> wait auto-rollback -> PASS & rev restored."""
    before_running = cli.inspect_running()
    rev_before = before_running["running_revision"]

    cli.run([
        "acl", "rule", "add",
        f"seq={acl_seq}", "dir=ingress", "stage=pre", "if=outside",
        "act=drop", "proto=udp", f"dport={DEFAULT_UDP_TEST_PORT}",
    ])
    cleanup.track_acl(acl_seq)
    trial_running = cli.tx_commit_and_wait(8)

    during_trial = runner.probe_udp(
        cfg.node1_ssh, cfg.protected_ip, DEFAULT_UDP_TEST_PORT, src_ip=cfg.benign_ip, attempts=2, timeout_s=0.8
    )
    if not during_trial["dropped_all"]:
        raise AssertionError(f"BB-4 expected UDP {DEFAULT_UDP_TEST_PORT} DROP during 8s trial, got: {during_trial}")

    # Poll until the 8s deadman switch auto-rolls back without any operator intervention.
    after_running = wait_until(
        cli.inspect_running,
        lambda st: st["pending_confirm"] == 0,
        "deadman auto-rollback completion",
        timeout=16.0,
        interval=0.25,
    )
    cleanup.untrack_acl(acl_seq)

    rev_after = after_running["running_revision"]
    if rev_after != rev_before:
        raise AssertionError(
            f"BB-4 expected running_revision to revert to {rev_before}, got {rev_after} ({after_running})"
        )

    after_rollback = runner.probe_udp(
        cfg.node1_ssh, cfg.protected_ip, DEFAULT_UDP_TEST_PORT, src_ip=cfg.benign_ip, attempts=2, timeout_s=1.2
    )
    if not after_rollback["ok"]:
        raise AssertionError(
            f"BB-4 expected UDP {DEFAULT_UDP_TEST_PORT} automatic PASS after rollback, got: {after_rollback}"
        )

    return {
        "acl_seq": acl_seq,
        "rev_before": rev_before,
        "rev_during_trial": trial_running["running_revision"],
        "rev_after": rev_after,
        "during_trial": during_trial,
        "after_rollback": after_rollback,
    }


def run_bb5_attack_vs_benign(
    cli: LapisCli,
    runner: RemoteRunner,
    cfg: TestbedConfig,
    cleanup: CleanupRegistry,
    burst_pps: int,
    burst_seconds: float,
    attack_profile: str,
) -> Dict[str, Any]:
    """BB-5: Controlled 198.18.x.x UDP/SYN burst from node1 while 192.168.10.100 benign probes survive."""
    traffic_before = cli.inspect_traffic()
    ddos_before = cli.inspect_ddos_status()

    proc, burst_pattern = runner.start_attack_burst(pps=burst_pps, seconds=burst_seconds, profile=attack_profile)
    cleanup.track_proc(proc, burst_pattern)

    # Give burst a brief head start so packets are in-flight during benign probing.
    time.sleep(1.0)
    benign_icmp = runner.probe_icmp(cfg.node1_ssh, cfg.protected_ip, src_ip=cfg.benign_ip, count=2, wait_s=2)
    benign_udp = runner.probe_udp(cfg.node1_ssh, cfg.protected_ip, DEFAULT_UDP_PRIMARY_PORT, src_ip=cfg.benign_ip, attempts=2)
    benign_http = runner.probe_http(cfg.node1_ssh, cfg.protected_ip, cfg.http_port, src_ip=cfg.benign_ip)

    burst_stdout = ""
    burst_stderr = ""
    burst_rc = None
    try:
        burst_stdout, burst_stderr = proc.communicate(timeout=burst_seconds + 15.0)
        burst_rc = proc.returncode
        if burst_rc == 0:
            cleanup.untrack_proc(proc, burst_pattern)
    except subprocess.TimeoutExpired:
        proc.terminate()
        burst_stdout, burst_stderr = proc.communicate(timeout=5.0)
        burst_rc = proc.returncode

    traffic_after = cli.inspect_traffic()
    ddos_after = cli.inspect_ddos_status()

    rx_delta = traffic_after["rx"] - traffic_before["rx"]
    pass_delta = traffic_after["pass"] - traffic_before["pass"]
    drop_delta = traffic_after["drop"] - traffic_before["drop"]

    burst_summary: Any = burst_stdout.strip()
    try:
        if burst_stdout.strip():
            burst_summary = json.loads(burst_stdout.strip().splitlines()[-1])
    except ValueError:
        pass

    details = {
        "attack_profile": attack_profile,
        "attack_subnet": "198.18.0.0/16",
        "burst_pps": burst_pps,
        "burst_seconds": burst_seconds,
        "burst_rc": burst_rc,
        "burst_summary": burst_summary,
        "burst_stderr": burst_stderr.strip()[:400],
        "benign_src_ip": cfg.benign_ip,
        "benign_probes": {
            "icmp": benign_icmp,
            "udp_9000": benign_udp,
            "http_8080": benign_http,
        },
        "traffic_before": traffic_before,
        "traffic_after": traffic_after,
        "traffic_delta": {"rx": rx_delta, "pass": pass_delta, "drop": drop_delta},
        "ddos_before": ddos_before,
        "ddos_after": ddos_after,
    }

    if burst_rc != 0:
        raise AssertionError(f"BB-5 attack burst sender exited non-zero (rc={burst_rc}): {burst_stderr.strip()}")
    if rx_delta <= 0:
        raise AssertionError(f"BB-5 inspect traffic rx did not increase during burst: delta={rx_delta}")
    if not (benign_icmp["ok"] and benign_udp["ok"] and benign_http["ok"]):
        raise AssertionError(f"BB-5 benign probe(s) disrupted during attack burst: {details['benign_probes']}")
    return details


# ---------------------------------------------------------------------------
# Dry-Run Self-Verification & Plan Builder
# ---------------------------------------------------------------------------


def build_scenario_plan(args: argparse.Namespace, cfg: TestbedConfig) -> List[Dict[str, Any]]:
    """Return structured execution plan for Pre-Flight, BB-1..BB-5, and Cleanup."""
    return [
        {
            "id": "PRE-FLIGHT",
            "name": "3-VM Readiness & Interface Verification",
            "checks": [
                f"lapisctl ({args.cli}) -> {args.socket} inspect status: attached=yes out={cfg.node2_outside_if} in={cfg.node2_inside_if}",
                f"SSH liveness: node1={cfg.node1_ssh}, node3={cfg.node3_ssh}",
                f"node3 target services on {cfg.protected_ip}: ICMP, UDP {DEFAULT_UDP_PRIMARY_PORT}/{DEFAULT_UDP_TEST_PORT}, HTTP {cfg.http_port}",
                f"WebUI health check: {args.webui + '/api/v1/health' if args.webui else 'skipped (not provided)'}",
            ],
        },
        {
            "id": "BB-1",
            "name": "Baseline Multi-Protocol",
            "path": f"node1 ({cfg.benign_ip}) -> node2 ({cfg.node2_outside_if}/{cfg.node2_inside_if}) -> node3 ({cfg.protected_ip})",
            "probes": ["ICMP Echo", f"UDP/{DEFAULT_UDP_PRIMARY_PORT}", f"UDP/{DEFAULT_UDP_TEST_PORT}", f"HTTP/TCP/{cfg.http_port}"],
            "expected": "ALL PASS",
        },
        {
            "id": "BB-2",
            "name": "Programmable ACL DROP & Delete Recovery",
            "commands": [
                f"acl rule add seq={args.acl_seq} dir=ingress stage=pre if=outside act=drop proto=udp dport={DEFAULT_UDP_TEST_PORT}",
                "tx validate -> tx commit --timeout 30 -> tx confirm",
                f"probe UDP/{DEFAULT_UDP_TEST_PORT} (expect DROP) & UDP/{DEFAULT_UDP_PRIMARY_PORT} (expect PASS) & inspect acl stats pkts++",
                f"acl rule del seq={args.acl_seq} dir=ingress stage=pre if=outside -> tx commit --timeout 30 -> tx confirm",
                f"probe UDP/{DEFAULT_UDP_TEST_PORT} (expect PASS)",
            ],
        },
        {
            "id": "BB-3",
            "name": "Live Operational Block & Unblock",
            "commands": [
                f"block add {cfg.block_test_ip} udp --ttl 30 -> probe UDP/{DEFAULT_UDP_PRIMARY_PORT} from {cfg.block_test_ip} (expect DROP)",
                f"block del {cfg.block_test_ip} udp -> probe UDP/{DEFAULT_UDP_PRIMARY_PORT} from {cfg.block_test_ip} (expect PASS)",
            ],
        },
        {
            "id": "BB-4",
            "name": "Deadman Switch Auto-Rollback on Live Traffic",
            "commands": [
                f"acl rule add seq={args.acl_seq} dir=ingress stage=pre if=outside act=drop proto=udp dport={DEFAULT_UDP_TEST_PORT}",
                "tx validate -> tx commit --timeout 8 (NO tx confirm)",
                f"probe UDP/{DEFAULT_UDP_TEST_PORT} during trial (expect DROP)",
                f"poll until pending_confirm=0 -> verify running_revision restored, UDP/{DEFAULT_UDP_TEST_PORT} PASS",
            ],
        },
        {
            "id": "BB-5",
            "name": "Controlled Attack Burst vs Benign Survival",
            "commands": [
                f"node1 burst_sender.py --iface {cfg.node1_iface} --dst-mac {cfg.node2_outside_mac} --profile {args.attack_profile} --ip-mode disjoint --pps {args.burst_pps} --seconds {args.burst_seconds} --isolated-confirmed",
                f"concurrent benign probes from {cfg.benign_ip} (ICMP, UDP/{DEFAULT_UDP_PRIMARY_PORT}, HTTP/{cfg.http_port}) -> expect ALL PASS",
                "verify inspect traffic rx delta > 0 and inspect ddos status valid",
            ],
        },
    ]


def verify_parsers_offline() -> Dict[str, Any]:
    """Self-test all response parsers against canonical LAPIS daemon output samples."""
    st = parse_status_reply(
        "OK running=yes attached=yes out=ens18 in=ens20 pending_confirm=0 health=ready version=0.1.0 "
        "xdp_policy=auto xdp_out=native xdp_in=native topology=inline v5_mode=two-tier macro_engine=r-plus"
    )
    assert st["attached"] == "yes" and st["out"] == "ens18" and st["in"] == "ens20"

    rn = parse_running_reply(
        "OK running_revision=42 running_parent_revision=41 mode=enforce pending_confirm=1 "
        "confirm_remaining_s=4.5 commit_preparing=0 commit_preparation=idle"
    )
    assert rn["running_revision"] == 42 and rn["pending_confirm"] == 1

    tr = parse_traffic_reply("OK attachment=12.345678900 sample_ns=999999 rx=15420 pass=3120 drop=12300")
    assert tr["rx"] == 15420 and tr["pass"] == 3120 and tr["drop"] == 12300

    acl = parse_acl_stats_reply(
        "OK slot=1 rules=1 total=1 offset=0 limit=256 counter_epoch=3 counter_reset_mono_ns=100\n"
        "rule=0 acl_id=1 seq=9002 dir=ingress stage=pre if=2 act=2 pkts=5 bytes=320 rl_drops=0 last_ns=200\n"
    )
    assert acl["rule_count"] == 1 and acl_pkts_for_seq(acl, 9002) == 5

    ddos = parse_ddos_status_reply(
        "OK v5_mode=two-tier macro_engine=r-plus macro_eval_mask=1 blind_egress=0 "
        "ml_ready=1 pop_ready_obs=12 pop_total_ref=64 micro_probation_cnt=1 micro_blocked_cnt=2 "
        "rebaseline_seq=0 override_triggered=0"
    )
    assert ddos["v5_mode"] == "two-tier" and ddos["micro_blocked_cnt"] == 2

    tx, rx = parse_ping_received(
        "2 packets transmitted, 2 received, 0% packet loss, time 1002ms\nrtt min/avg/max/mdev = 0.3/0.4/0.5/0.1 ms\n"
    )
    assert (tx, rx) == (2, 2)

    return {
        "status_parser": "PASS",
        "running_parser": "PASS",
        "traffic_parser": "PASS",
        "acl_stats_parser": "PASS",
        "ddos_status_parser": "PASS",
        "ping_parser": "PASS",
    }


def write_json_report(path_str: str, payload: Dict[str, Any]) -> None:
    """Atomically write JSON report to disk."""
    target = Path(path_str)
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w",
        dir=target.parent,
        prefix=f".{target.name}.",
        suffix=".tmp",
        delete=False,
        encoding="utf-8",
    ) as tmp:
        tmp_path = Path(tmp.name)
        try:
            json.dump(payload, tmp, indent=2, sort_keys=True)
            tmp.write("\n")
            tmp.flush()
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
    os.replace(tmp_path, target)


# ---------------------------------------------------------------------------
# CLI Entry Point
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Black-Box 3-VM End-to-End Wire Verification for LAPIS (node1 -> node2 XDP -> node3)."
    )
    parser.add_argument(
        "--config",
        default=DEFAULT_CONFIG_PATH,
        help=f"Path to testbed config.env (default: {DEFAULT_CONFIG_PATH})",
    )
    parser.add_argument(
        "--cli",
        default=DEFAULT_CLI_PATH,
        help=f"Path to lapisctl binary on node2 (default: {DEFAULT_CLI_PATH})",
    )
    parser.add_argument(
        "--socket",
        default=DEFAULT_SOCKET_PATH,
        help=f"Path to lapis_run control socket (default: {DEFAULT_SOCKET_PATH})",
    )
    parser.add_argument(
        "--webui",
        default=None,
        help="Optional WebUI base URL (e.g. http://10.0.0.102:8088) for /api/v1/health pre-flight check",
    )
    parser.add_argument(
        "--json-report",
        default=None,
        help="Optional output path for structured JSON verification report",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Verify CLI arguments, config.env, scenario plan, and response parsers without SSHing to any VM",
    )
    parser.add_argument(
        "--acl-seq",
        type=int,
        default=DEFAULT_ACL_SEQ,
        help=f"Temporary ACL sequence number for BB-2/BB-4 (default: {DEFAULT_ACL_SEQ})",
    )
    parser.add_argument(
        "--burst-pps",
        type=int,
        default=DEFAULT_BURST_PPS,
        help=f"Controlled attack burst rate in PPS for BB-5 (default: {DEFAULT_BURST_PPS})",
    )
    parser.add_argument(
        "--burst-seconds",
        type=float,
        default=DEFAULT_BURST_SECONDS,
        help=f"Controlled attack burst duration in seconds for BB-5 (default: {DEFAULT_BURST_SECONDS})",
    )
    parser.add_argument(
        "--attack-profile",
        choices=("udp", "syn", "mix"),
        default="mix",
        help="Attack burst profile for BB-5 (default: mix)",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    started_at = datetime.now(timezone.utc).isoformat()
    cfg = load_testbed_config(args.config)
    plan = build_scenario_plan(args, cfg)

    if args.dry_run:
        parser_checks = verify_parsers_offline()
        report = {
            "mode": "dry-run",
            "started_at": started_at,
            "finished_at": datetime.now(timezone.utc).isoformat(),
            "passed": True,
            "args": {
                "config": args.config,
                "cli": args.cli,
                "socket": args.socket,
                "webui": args.webui,
                "json_report": args.json_report,
                "acl_seq": args.acl_seq,
                "burst_pps": args.burst_pps,
                "burst_seconds": args.burst_seconds,
                "attack_profile": args.attack_profile,
            },
            "testbed_config": asdict(cfg),
            "parser_self_checks": parser_checks,
            "plan": plan,
        }
        if args.json_report:
            write_json_report(args.json_report, report)
        print(f"DRY-RUN OK: config={cfg.config_path}")
        print(
            f"Topology: node1({cfg.node1_ssh}, benign={cfg.benign_ip}, block_test={cfg.block_test_ip}) "
            f"-> node2({cfg.node2_outside_if}/{cfg.node2_inside_if}) "
            f"-> node3({cfg.node3_ssh}, protected={cfg.protected_ip})"
        )
        print(f"Parsers verified: {', '.join(parser_checks.keys())}")
        for step in plan:
            print(f"  [{step['id']}] {step['name']}")
        return 0

    cli = LapisCli(args.cli, args.socket)
    runner = RemoteRunner(cfg)
    cleanup = CleanupRegistry(cli, runner, cfg)

    scenarios_out: List[Dict[str, Any]] = []
    preflight_out: Dict[str, Any] = {}
    cleanup_out: Dict[str, Any] = {}
    overall_ok = False
    fatal_error: Optional[str] = None

    try:
        print("[PRE-FLIGHT] Checking node2 XDP, SSH (node1/node3), and node3 target services...", flush=True)
        preflight_out = run_preflight(cli, runner, cfg, args.webui)
        print("[PRE-FLIGHT] PASS", flush=True)

        scenario_defs: List[Tuple[str, str, Callable[[], Dict[str, Any]]]] = [
            ("BB-1", "Baseline Multi-Protocol", lambda: run_bb1_baseline(cli, runner, cfg, cleanup)),
            (
                "BB-2",
                "Programmable ACL DROP & Delete Recovery",
                lambda: run_bb2_acl_drop_recovery(cli, runner, cfg, cleanup, args.acl_seq),
            ),
            ("BB-3", "Live Operational Block & Unblock", lambda: run_bb3_live_block_unblock(cli, runner, cfg, cleanup)),
            (
                "BB-4",
                "Deadman Switch Auto-Rollback on Live Traffic",
                lambda: run_bb4_deadman_rollback(cli, runner, cfg, cleanup, args.acl_seq),
            ),
            (
                "BB-5",
                "Controlled Attack Burst vs Benign Survival",
                lambda: run_bb5_attack_vs_benign(
                    cli, runner, cfg, cleanup, args.burst_pps, args.burst_seconds, args.attack_profile
                ),
            ),
        ]

        all_passed = True
        for sid, sname, fn in scenario_defs:
            t0 = time.monotonic()
            print(f"[{sid}] Running {sname}...", flush=True)
            try:
                details = fn()
                dt = round(time.monotonic() - t0, 3)
                scenarios_out.append({
                    "id": sid,
                    "name": sname,
                    "passed": True,
                    "duration_s": dt,
                    "details": details,
                    "error": None,
                })
                print(f"[{sid}] PASS ({dt:.3f}s)", flush=True)
            except Exception as exc:
                dt = round(time.monotonic() - t0, 3)
                all_passed = False
                scenarios_out.append({
                    "id": sid,
                    "name": sname,
                    "passed": False,
                    "duration_s": dt,
                    "details": {},
                    "error": str(exc),
                })
                print(f"[{sid}] FAIL ({dt:.3f}s): {exc}", file=sys.stderr, flush=True)
        overall_ok = all_passed
    except Exception as exc:
        fatal_error = str(exc)
        print(f"[FATAL] {exc}", file=sys.stderr, flush=True)
        if "Permission denied" in fatal_error or "rc=5" in fatal_error:
            print(
                "[HINT] Control socket requires elevated access. Run with `sudo python3 ...` "
                "or add your user to the `lapis` group.",
                file=sys.stderr,
                flush=True,
            )
    finally:
        cleanup_out = cleanup.cleanup_all()

    report = {
        "mode": "live",
        "started_at": started_at,
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "passed": overall_ok,
        "fatal_error": fatal_error,
        "testbed_config": asdict(cfg),
        "preflight": preflight_out,
        "scenarios": scenarios_out,
        "cleanup": cleanup_out,
    }
    if args.json_report:
        write_json_report(args.json_report, report)

    return 0 if overall_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
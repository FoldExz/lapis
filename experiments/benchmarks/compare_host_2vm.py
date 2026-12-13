#!/usr/bin/env python3
"""Audit-hardened 2-VM Host-based benchmark comparing LAPIS `demo` vs `production`.

Topology (2 VMs, TOPOLOGY_HOST `--host ens18`):
  - Node 1 (SSH): External generator running:
      1. `multi_attack_gen.py --dst-ip 192.168.10.2 --dns-direct` (randomized 5-vector morphing attack)
      2. `python3 -m benign` (7-protocol benign workload: HTTP, HTTPS, SSH, DNS, UDP, ICMP, ARP)
      3. Multi-source independent TCP probe (`198.20/16` pre-verified + `198.21/16` fresh challenge peers)
      4. Outbound Responder (`192.168.10.100:19090` UDP echo & `:19053` DNS) for Host-as-Client testing
  - Node 2 (local DUT): Protected Host (`192.168.10.2`) running:
      1. `node3_service.py --bind 192.168.10.2` (HTTP/HTTPS/DNS/UDP) + echo TCP server `:19002` + `sshd` `:22`
      2. `lapis_run <obj> --host ens18` alternating between `demo` (`build/`) and `production` (`build-production/`)
      3. Host-as-Client outbound probe (UDP/DNS/ICMP -> `192.168.10.100`) exercising `TCX_EGRESS`
      4. Management control-plane responsiveness probe + 1 Hz host/BPF telemetry & `bpftool` snapshots

Methodology follows RFC 9411 (isolated generator, 3-phase Baseline -> Sustain -> Recovery, closed-loop endpoints),
NIST SP 800-94 (host CPU/softirq & socket awareness), RFC 6192 (control-plane isolation), and
Arp et al. USENIX Security 2022 (independent paired runs, avoiding raw window pseudoreplication).
"""

import argparse
from contextlib import contextmanager
import csv
from datetime import datetime, timezone
import fcntl
import json
import math
import os
from pathlib import Path, PurePosixPath
import platform
import shlex
import socket
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "common"))
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "node2"))
sys.path.insert(0, str(ROOT / "experiments" / "benchmarks" / "micro"))
sys.path.insert(0, str(ROOT))

import env  # noqa: E402
from benchmark_metrics import benign_completion, delta_wire, latency_p99  # noqa: E402
import runner_util as lc  # noqa: E402
from labutil import (  # noqa: E402
    HOST_TCP_MIB_FIELDS,
    read_host_metrics,
    read_proc_softnet_per_cpu,
    read_proc_tcp_mib,
    read_proc_tree_stats,
    read_proc_udp_drops,
    save,
)
from experiments.benchmarks import baselines, breaking_point as bp  # noqa: E402
import bpf_metrics as tbl  # noqa: E402

BPFTOOL = "/usr/sbin/bpftool"
HOST_IP = "192.168.10.2"
NODE1_OUTBOUND_IP = "192.168.10.100"
ECHO_PORT = 19002
OUTBOUND_UDP_PORT = 19090
OUTBOUND_DNS_PORT = 19053
TEMP_KEY_TAG = "# lapis-host-bench-temp"
HOST_UDP_PORTS = (53, 9000, 9001, 9002)

HOST_ENGINE_CHOICES = (
    "none", "observe", "nftables", "suricata", "snort3",
    "demo", "production",
    *bp.engine_names.LAPIS_ENGINE_SPECS,
    "lapis-demo-r", "lapis-demo-dt", "lapis-demo-rf", "lapis-demo-mlp",
    "lapis-prod-r", "lapis-prod-dt", "lapis-prod-rf", "lapis-prod-mlp",
    "lapis-prod-observe",
)

V5_HOST_ENGINE_MAP = bp.V5_ENGINE_CLI_MAP


def resolve_engine_spec(name: str, default_model: str = "r") -> dict:
    """Map a host benchmark engine selector onto its execution profile, model, and enforcement role."""
    name = bp.engine_names.normalize_lapis_engine_name(name)
    if name in V5_HOST_ENGINE_MAP:
        v5_mode, macro_eng = V5_HOST_ENGINE_MAP[name]
        return {
            "name": name, "kind": "lapis", "profile": "v5",
            "model": macro_eng, "v5_mode": v5_mode, "enforce": True, "baseline": None,
        }
    if name in ("demo", "production"):
        return {"name": name, "kind": "lapis", "profile": name, "model": default_model, "enforce": True, "baseline": None}
    if name == "observe":
        return {"name": name, "kind": "lapis", "profile": "demo", "model": default_model, "enforce": False, "baseline": None}
    if name == "lapis-prod-observe":
        return {"name": name, "kind": "lapis", "profile": "production", "model": default_model, "enforce": False, "baseline": None}
    if name.startswith("lapis-demo-"):
        return {"name": name, "kind": "lapis", "profile": "demo", "model": name[len("lapis-demo-"):], "enforce": True, "baseline": None}
    if name.startswith("lapis-prod-"):
        return {"name": name, "kind": "lapis", "profile": "production", "model": name[len("lapis-prod-"):], "enforce": True, "baseline": None}
    if name in ("none", "nftables", "suricata", "snort3"):
        return {"name": name, "kind": "baseline", "profile": "baseline", "model": name, "enforce": (name != "none"), "baseline": name}
    raise ValueError(f"unsupported host-2vm engine: {name}")


def _read_proc_rss_kb(pid: int | None) -> int | None:
    if not pid or pid <= 0:
        return None
    try:
        for ln in Path(f"/proc/{pid}/status").read_text().splitlines():
            if ln.startswith("VmRSS:"):
                parts = ln.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    return int(parts[1])
    except OSError:
        pass
    return None


def _read_softnet_per_cpu() -> list[dict]:
    return read_proc_softnet_per_cpu()


def _collect_host_inventory(outside_if: str) -> dict:
    """Collect RFC 9411 Sec. 4 environment inventory (kernel, CPUs, NIC driver/queues, git SHA, sysctls)."""
    git_sha = ""
    try:
        gr = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"], capture_output=True, text=True, timeout=3)
        if gr.returncode == 0:
            git_sha = gr.stdout.strip()
    except OSError:
        pass
    nic_driver = ""
    rx_channels = None
    try:
        ei = subprocess.run(["ethtool", "-i", outside_if], capture_output=True, text=True, timeout=3)
        if ei.returncode == 0:
            for ln in ei.stdout.splitlines():
                if ln.startswith("driver:"):
                    nic_driver = ln.split(":", 1)[1].strip()
                    break
        el = subprocess.run(["ethtool", "-l", outside_if], capture_output=True, text=True, timeout=3)
        if el.returncode == 0:
            in_cur = False
            for ln in el.stdout.splitlines():
                if "Current hardware settings" in ln:
                    in_cur = True
                elif in_cur and (ln.strip().startswith("RX:") or ln.strip().startswith("Combined:")):
                    val = ln.split(":", 1)[1].strip()
                    if val.isdigit():
                        rx_channels = (rx_channels or 0) + int(val)
    except OSError:
        pass
    sysctls = {}
    for k, p in (
        ("tcp_syncookies", "/proc/sys/net/ipv4/tcp_syncookies"),
        ("somaxconn", "/proc/sys/net/core/somaxconn"),
        ("rmem_max", "/proc/sys/net/core/rmem_max"),
        ("ip_forward", "/proc/sys/net/ipv4/ip_forward"),
    ):
        try:
            sysctls[k] = Path(p).read_text().strip()
        except OSError:
            pass
    return {
        "kernel": platform.release(),
        "machine": platform.machine(),
        "cpus": os.cpu_count(),
        "outside_if": outside_if,
        "nic_driver": nic_driver or "unknown",
        "rx_channels": rx_channels,
        "git_commit": git_sha or "unknown",
        "sysctls": sysctls,
    }


def _read_kernel_udp_drops(ports=HOST_UDP_PORTS) -> int:
    return read_proc_udp_drops(ports, default=0)


def _bpftool_sudo(*args) -> object:
    proc = subprocess.run(["sudo", "-n", BPFTOOL, "-j", *map(str, args)], capture_output=True, text=True, timeout=10)
    if proc.returncode != 0:
        raise RuntimeError(f"bpftool {' '.join(map(str, args))} failed: {proc.stderr.strip()}")
    return json.loads(proc.stdout)


def _ctl_sudo(lapisctl: Path, sock: Path, command: str) -> str:
    proc = subprocess.run(
        ["sudo", "-n", str(lapisctl), "--socket", str(sock), "--timeout", "5000", *command.split()],
        capture_output=True, text=True, timeout=10,
    )
    out = proc.stdout.strip()
    if proc.returncode != 0 or not out.startswith("OK"):
        raise RuntimeError(f"lapisctl {command!r} failed (rc={proc.returncode}): out={out!r} err={proc.stderr.strip()!r}")
    return out


def _read_nf_conntrack_count() -> int | None:
    p = Path("/proc/sys/net/netfilter/nf_conntrack_count")
    try:
        return int(p.read_text().strip())
    except OSError:
        return None


def _read_snmp_tcp() -> dict[str, int]:
    return read_proc_tcp_mib(HOST_TCP_MIB_FIELDS)


def _parse_verified_all_tcp(dump_obj) -> dict[str, int]:
    import struct as _st
    out: dict[str, int] = {}
    if not isinstance(dump_obj, list):
        return out
    for row in dump_obj:
        if not isinstance(row, dict):
            continue
        fmt = row.get("formatted") if isinstance(row.get("formatted"), dict) else {}
        key_obj = fmt.get("key", row.get("key"))
        val_obj = fmt.get("value", row.get("value"))
        if key_obj is None or val_obj is None:
            continue
        if isinstance(key_obj, dict):
            skey_id = int(key_obj.get("id", 0))
            cls = int(key_obj.get("cls", -1))
            pad = int(key_obj.get("pad", 0))
        else:
            raw_k = tbl._hex_bytes_to_bytes(key_obj)
            if len(raw_k) < 16:
                continue
            skey_id, cls, pad = _st.unpack("<QII", raw_k[:16])
        if cls != 2:
            continue
        src_ip = socket.inet_ntoa(_st.pack("=I", skey_id & 0xFFFFFFFF))
        if isinstance(val_obj, dict):
            exp_ns = int(val_obj.get("exp_ns", 0))
        else:
            raw_v = tbl._hex_bytes_to_bytes(val_obj)
            if len(raw_v) < 8:
                continue
            exp_ns = _st.unpack("<Q", raw_v[:8])[0]
        if exp_ns > 0:
            out[f"{src_ip}:{pad}"] = exp_ns
    return out


def _count_ips_drop_alerts(cfg_dir: Path, engine: str) -> int:
    """Count inline IPS drop alert lines for Suricata/Snort3 when running NFQ host baseline."""
    path = cfg_dir / ("fast.log" if engine == "suricata" else "alert_fast.txt")
    if not path.exists():
        return 0
    cnt = 0
    try:
        with path.open("r", errors="replace") as fh:
            for line in fh:
                if "[Drop]" in line or "LAPIS_BENCH" in line:
                    cnt += 1
    except OSError:
        return 0
    return cnt


def _snapshot_host_bpf(pin_dir: Path, outside_if: str, lapisctl: Path, sock: Path, label: str) -> dict:
    verdict = tbl.parse_verdict_dump(_bpftool_sudo("map", "dump", "pinned", pin_dir / "maps/verdict_stats"))
    why = tbl.parse_why_lookup(_bpftool_sudo("map", "lookup", "pinned", pin_dir / "maps/why_cnt",
                                           "key", "hex", "00", "00", "00", "00"))
    verified_all = _parse_verified_all_tcp(_bpftool_sudo("map", "dump", "pinned", pin_dir / "maps/verified"))
    chal_dump = _bpftool_sudo("map", "dump", "pinned", pin_dir / "maps/chal_verified")
    mode_reply = _ctl_sudo(lapisctl, sock, "GET mode")
    tcp_obs = _ctl_sudo(lapisctl, sock, "GET tcp-observer")
    return {
        "label": label,
        "ts_utc": tbl.utc_now_iso(),
        "mono_s": round(time.monotonic(), 6),
        "verdict_cnt": verdict,
        "why_cnt": why,
        "verified_all_tcp": verified_all,
        "verified_count": len(verified_all),
        "chal_verified_count": len(chal_dump) if isinstance(chal_dump, list) else 0,
        "nic_stats": bp._read_iface_stats(outside_if),
        "softnet": bp._read_softnet(),
        "softnet_per_cpu": _read_softnet_per_cpu(),
        "nf_conntrack_count": _read_nf_conntrack_count(),
        "snmp_tcp": _read_snmp_tcp(),
        "kernel_udp_drops": _read_kernel_udp_drops(),
        "nft_counters": None,
        "mode_reply": mode_reply,
        "tcp_observer_reply": tcp_obs,
    }


def _snapshot_host_state(spec: dict, pin_dir: Path, outside_if: str, lapisctl: Path | None,
                         sock: Path | None, label: str, run_dir: Path | None = None) -> dict:
    if spec["kind"] == "lapis":
        return _snapshot_host_bpf(pin_dir, outside_if, lapisctl, sock, label)
    nft_tbl = None
    if spec["baseline"] == "nftables":
        nft_tbl = baselines.read_nftables_table_counters("lapis_bench")
    elif spec["baseline"] in ("suricata", "snort3"):
        nft_tbl = baselines.read_nftables_table_counters("lapis_nfq")
    return {
        "label": label,
        "ts_utc": tbl.utc_now_iso(),
        "mono_s": round(time.monotonic(), 6),
        "verdict_cnt": {"rx": 0, "aborted": 0, "drop": 0, "pass": 0, "tx": 0, "redirect": 0},
        "why_cnt": {c: {} for c in tbl.CLS_NAMES},
        "verified_all_tcp": {},
        "verified_count": 0,
        "chal_verified_count": 0,
        "nic_stats": bp._read_iface_stats(outside_if),
        "softnet": bp._read_softnet(),
        "softnet_per_cpu": _read_softnet_per_cpu(),
        "nf_conntrack_count": _read_nf_conntrack_count(),
        "snmp_tcp": _read_snmp_tcp(),
        "kernel_udp_drops": _read_kernel_udp_drops(),
        "nft_counters": nft_tbl,
        "ips_drop_alerts": _count_ips_drop_alerts(run_dir / "baseline-cfg", spec["baseline"]) if (run_dir and spec["baseline"] in ("suricata", "snort3")) else 0,
        "mode_reply": "",
        "tcp_observer_reply": "N/A (baseline)",
    }


def diff_host_snapshots(before: dict, after: dict) -> dict:
    verdict_delta = {
        k: max(0, int(after["verdict_cnt"].get(k, 0)) - int(before["verdict_cnt"].get(k, 0)))
        for k in ("rx", "aborted", "drop", "pass", "tx", "redirect")
    }
    why_delta: dict[str, dict[str, int]] = {}
    for cls_name in tbl.CLS_NAMES:
        b_cls = (before.get("why_cnt") or {}).get(cls_name, {})
        a_cls = (after.get("why_cnt") or {}).get(cls_name, {})
        d_cls = {}
        for w_name in set(b_cls) | set(a_cls):
            d = max(0, int(a_cls.get(w_name, 0)) - int(b_cls.get(w_name, 0)))
            if d:
                d_cls[w_name] = d
        why_delta[cls_name] = d_cls
    nic_delta = {
        k: max(0, int(after["nic_stats"].get(k, 0)) - int(before["nic_stats"].get(k, 0)))
        for k in ("rx_packets", "tx_packets", "rx_dropped", "tx_dropped")
    }
    b_sn, a_sn = before.get("softnet") or {}, after.get("softnet") or {}
    softnet_delta = {
        k: max(0, int(a_sn.get(k, 0)) - int(b_sn.get(k, 0)))
        for k in ("processed", "dropped", "time_squeeze")
    }
    b_pcpu = {int(c["cpu"]): c for c in (before.get("softnet_per_cpu") or []) if "cpu" in c}
    a_pcpu = {int(c["cpu"]): c for c in (after.get("softnet_per_cpu") or []) if "cpu" in c}
    pcpu_deltas = []
    tot_pcpu_proc = 0
    for cid in sorted(set(b_pcpu) & set(a_pcpu)):
        dp = max(0, int(a_pcpu[cid].get("processed", 0)) - int(b_pcpu[cid].get("processed", 0)))
        dd = max(0, int(a_pcpu[cid].get("dropped", 0)) - int(b_pcpu[cid].get("dropped", 0)))
        ds = max(0, int(a_pcpu[cid].get("time_squeeze", 0)) - int(b_pcpu[cid].get("time_squeeze", 0)))
        tot_pcpu_proc += dp
        pcpu_deltas.append({"cpu": cid, "processed": dp, "dropped": dd, "time_squeeze": ds})
    max_cpu_share = round(max((100.0 * c["processed"] / tot_pcpu_proc for c in pcpu_deltas), default=0.0), 2) if tot_pcpu_proc else 0.0
    softnet_per_cpu_summary = {
        "cpus_observed": len(pcpu_deltas),
        "max_cpu_share_pct": max_cpu_share,
        "max_cpu_time_squeeze": max((c["time_squeeze"] for c in pcpu_deltas), default=0),
        "per_cpu": pcpu_deltas,
    }
    b_snmp, a_snmp = before.get("snmp_tcp") or {}, after.get("snmp_tcp") or {}
    snmp_delta = {k: max(0, int(a_snmp.get(k, 0)) - int(b_snmp.get(k, 0))) for k in a_snmp if k in b_snmp}
    b_nft = (before.get("nft_counters") or {}).get("by_comment") or {}
    a_nft = (after.get("nft_counters") or {}).get("by_comment") or {}
    nft_by_comment_delta = {}
    nft_drop_delta = 0
    for cmt in set(b_nft) | set(a_nft):
        dp = max(0, int((a_nft.get(cmt) or {}).get("packets", 0)) - int((b_nft.get(cmt) or {}).get("packets", 0)))
        if dp:
            is_drop = bool((a_nft.get(cmt) or b_nft.get(cmt) or {}).get("drop"))
            nft_by_comment_delta[cmt] = dp
            if is_drop:
                nft_drop_delta += dp
    return {
        "from_label": before.get("label"),
        "to_label": after.get("label"),
        "elapsed_s": round(float(after.get("mono_s", 0.0)) - float(before.get("mono_s", 0.0)), 3),
        "verdict_delta": verdict_delta,
        "why_delta": why_delta,
        "nic_delta": nic_delta,
        "softnet_delta": softnet_delta,
        "softnet_per_cpu_delta": softnet_per_cpu_summary,
        "snmp_delta": snmp_delta,
        "kernel_udp_drops_delta": max(0, int(after.get("kernel_udp_drops") or 0) - int(before.get("kernel_udp_drops") or 0)),
        "nft_drop_delta": nft_drop_delta,
        "nft_by_comment_delta": nft_by_comment_delta,
        "ips_drop_alerts_delta": max(0, int(after.get("ips_drop_alerts") or 0) - int(before.get("ips_drop_alerts") or 0)),
    }


def _detach_existing_xdp(outside_if: str, inside_if: str, demo_build: Path):
    lapisctl = demo_build / "lapisctl"
    socket_path = "/run/lapis/lapisd.sock"
    socket_ready = subprocess.run(
        ["sudo", "-n", "test", "-S", socket_path],
        capture_output=True,
        timeout=5,
    ).returncode == 0
    if socket_ready and lapisctl.is_file():
        subprocess.run(["sudo", "-n", str(lapisctl), "--socket", "/run/lapis/lapisd.sock", "DETACH"],
                       capture_output=True, text=True, timeout=5)
    subprocess.run(["sudo", "-n", "pkill", "-TERM", "-f", "lapis_run"], capture_output=True, timeout=5)
    for tbl_name in ("lapis_bench", "lapis_nfq"):
        subprocess.run(["sudo", "-n", "nft", "delete", "table", "inet", tbl_name], capture_output=True, timeout=5)
    time.sleep(0.5)
    for iface in (outside_if, inside_if):
        for mode in ("xdp", "xdpgeneric", "xdpdrv"):
            subprocess.run(["sudo", "-n", "ip", "link", "set", "dev", iface, mode, "off"],
                           capture_output=True, timeout=5)


@contextmanager
def _host_2vm_environment(cfg: dict, work_dir: Path, detach_existing: bool, demo_build: Path, *, tfo_echo=False):
    """Provision Host-mode prerequisites (ip_forward=0, routes, ephemeral TLS/SSH, target services) and restore all."""
    runner = lc.Runner()
    node1_ssh = cfg["node1"]
    outside_if = cfg["outside"]
    inside_if = cfg["inside"]

    if detach_existing:
        _detach_existing_xdp(outside_if, inside_if, demo_build)

    orig_ip_forward = Path("/proc/sys/net/ipv4/ip_forward").read_text().strip()
    orig_tcp_fastopen = Path("/proc/sys/net/ipv4/tcp_fastopen").read_text().strip()
    tfo_enabled = False
    auth_keys_path = Path.home() / ".ssh" / "authorized_keys"
    auth_keys_path.parent.mkdir(parents=True, exist_ok=True)
    added_temp_key = False

    # Ephemeral TLS certificate for 192.168.10.2
    cert_path = work_dir / "host_cert.pem"
    key_path = work_dir / "host_key.pem"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(key_path), "-out", str(cert_path),
        "-days", "1", "-subj", f"/CN={HOST_IP}",
        "-addext", f"subjectAltName=IP:{HOST_IP}",
    ], check=True, capture_output=True, text=True, timeout=15)

    remote_cert = "/tmp/lapis-host-bench-cert.pem"
    remote_kh = "/tmp/lapis-host-bench-known_hosts"
    svc_state_path = work_dir / "host_service.json"
    echo_stats_path = work_dir / "echo_server_stats.json"

    p_svc = None
    p_echo = None
    p_n1_out = None
    try:
        # 1. Host mode requires ip_forward=0
        subprocess.run(["sudo", "-n", "sysctl", "-w", "net.ipv4.ip_forward=0"], check=True, capture_output=True)
        if tfo_echo:
            subprocess.run(
                ["sudo", "-n", "sysctl", "-w", "net.ipv4.tcp_fastopen=3"],
                check=True,
                capture_output=True,
            )
            tfo_enabled = True

        # 2. Multi-source peer routes (198.20/16 verified, 198.21/16 fresh challenge, 198.22/16 disjoint UDP/DNS & bots)
        for net in ("198.20.0.0/16", "198.21.0.0/16", "198.22.0.0/16"):
            subprocess.run(["sudo", "-n", "ip", "route", "replace", net, "via", NODE1_OUTBOUND_IP, "dev", outside_if],
                           check=True, capture_output=True)
        n1_route_cmd = (
            f"sudo -n ip route replace local 198.20.0.0/16 dev {shlex.quote(cfg['node1_iface'])} && "
            f"sudo -n ip route replace local 198.21.0.0/16 dev {shlex.quote(cfg['node1_iface'])} && "
            f"sudo -n ip route replace local 198.22.0.0/16 dev {shlex.quote(cfg['node1_iface'])} && "
            f"sudo -n sysctl -w net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 "
            f"net.ipv4.conf.{shlex.quote(cfg['node1_iface'])}.rp_filter=0 net.ipv4.tcp_tw_reuse=1"
        )
        res = runner.run(["ssh", "-o", "BatchMode=yes", "--", node1_ssh, n1_route_cmd], timeout=10)
        if res.returncode != 0:
            raise RuntimeError(f"Failed to configure Node 1 routes: {res.stderr}")

        # 3. Sync cert, known_hosts, and authorize Node 1's xdp_lab_ed25519.pub temporarily on Node 2
        if runner.put(node1_ssh, cert_path, remote_cert).returncode != 0:
            raise RuntimeError("Failed to copy ephemeral cert to Node 1")
        kh_cmd = f"ssh-keyscan -H -T 3 {HOST_IP} > {remote_kh} 2>/dev/null"
        if runner.run(["ssh", "-o", "BatchMode=yes", "--", node1_ssh, kh_cmd], timeout=10).returncode != 0:
            raise RuntimeError("Failed to scan Node 2 SSH host key from Node 1")

        ssh_key_path = env.get_env("LAPIS_BENIGN_SSH_KEY", str(Path.home() / ".ssh/xdp_lab_ed25519"))
        pub_res = runner.run(
            ["ssh", "-o", "BatchMode=yes", "--", node1_ssh,
             f"cat {shlex.quote(ssh_key_path + '.pub')} 2>/dev/null || cat ~/.ssh/xdp_lab_ed25519.pub"],
            timeout=8,
        )
        if pub_res.returncode == 0 and pub_res.stdout.strip():
            pubkey = pub_res.stdout.strip()
            existing = auth_keys_path.read_text() if auth_keys_path.exists() else ""
            if pubkey not in existing:
                with auth_keys_path.open("a") as fh:
                    if existing and not existing.endswith("\n"):
                        fh.write("\n")
                    fh.write(f"{pubkey} {TEMP_KEY_TAG}\n")
                os.chmod(auth_keys_path, 0o600)
                added_temp_key = True

        # 4. Sync the benchmark and benign probe modules to Node 1.
        remote_node = PurePosixPath(cfg["remote_dir"])
        for rel_p in ("node1/multi_attack_gen.py", "node1/benign/__init__.py", "node1/benign/__main__.py",
                      "node1/benign/defaults.py", "node1/benign/policy.py", "node1/benign/probes.py",
                      "common/benchmark_metrics.py", "common/node1_util.py"):
            subdir, name = rel_p.split("/", 1)
            remote_path = (remote_node if subdir == "node1" else remote_node.parent / subdir) / name
            sync_res = runner.put(node1_ssh, ROOT / "experiments" / "testbed" / rel_p, str(remote_path))
            if sync_res.returncode != 0:
                raise RuntimeError(f"Failed to sync {rel_p} to Node 1: {sync_res.stderr}")

        # 5. Start target services on Node 2 bound strictly to 192.168.10.2
        p_svc = runner.popen([
            "sudo", "-n", sys.executable, str(ROOT / "experiments" / "testbed" / "node3" / "node3_service.py"),
            "--bind", HOST_IP, "--state", str(svc_state_path),
            "--cert", str(cert_path), "--key", str(key_path),
        ], stderr_path=work_dir / "node3_service.stderr")
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if p_svc.poll() is not None:
                raise RuntimeError("node3_service.py exited early")
            if svc_state_path.exists():
                break
            time.sleep(0.15)

        p_echo = _start_host_echo_server(echo_stats_path, tfo=tfo_echo)

        # 6. Start Node 1 Outbound Responder (for Host-as-Client TCX_EGRESS probes)
        p_n1_out = _start_node1_outbound_responder(node1_ssh)

        yield {
            "remote_cert": remote_cert,
            "remote_kh": remote_kh,
            "svc_state_path": svc_state_path,
            "echo_stats_path": echo_stats_path,
            "echo_proc": p_echo,
        }
    finally:
        for p in (p_n1_out, p_echo):
            if p is not None and p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
        if p_svc is not None:
            bp._stop_proc(runner, p_svc)
        n1_iface_q = shlex.quote(cfg["node1_iface"])
        runner.run(["ssh", "-o", "BatchMode=yes", "--", node1_ssh,
                    "sudo -n pkill -TERM -f lapis-outbound-responder || true; "
                    f"sudo -n ip route del local 198.20.0.0/16 dev {n1_iface_q} 2>/dev/null || true; "
                    f"sudo -n ip route del local 198.21.0.0/16 dev {n1_iface_q} 2>/dev/null || true; "
                    f"sudo -n ip route del local 198.22.0.0/16 dev {n1_iface_q} 2>/dev/null || true"], timeout=10)
        subprocess.run(["sudo", "-n", "ip", "route", "del", "198.20.0.0/16", "dev", outside_if], capture_output=True)
        subprocess.run(["sudo", "-n", "ip", "route", "del", "198.21.0.0/16", "dev", outside_if], capture_output=True)
        subprocess.run(["sudo", "-n", "ip", "route", "del", "198.22.0.0/16", "dev", outside_if], capture_output=True)
        subprocess.run(["sudo", "-n", "sysctl", "-w", f"net.ipv4.ip_forward={orig_ip_forward}"], capture_output=True)
        if tfo_enabled:
            subprocess.run(
                ["sudo", "-n", "sysctl", "-w", f"net.ipv4.tcp_fastopen={orig_tcp_fastopen}"],
                check=True,
                capture_output=True,
            )
        if added_temp_key and auth_keys_path.exists():
            kept = [ln for ln in auth_keys_path.read_text().splitlines() if TEMP_KEY_TAG not in ln]
            auth_keys_path.write_text("\n".join(kept) + ("\n" if kept else ""))


def _start_host_echo_server(stats_path: Path, *, tfo=False) -> subprocess.Popen:
    code = f"""
import json, os, selectors, signal, socket
from pathlib import Path

HOST = {HOST_IP!r}
PORT = {ECHO_PORT}
STATS_PATH = Path({str(stats_path)!r})

def grp(ip):
    if ip.startswith("198.20."): return "verified_subnet"
    if ip.startswith("198.21."): return "challenge_subnet"
    if ip.startswith("192.168.10."):
        oct4 = int(ip.rsplit(".", 1)[-1])
        return "benign_subnet" if 100 <= oct4 <= 107 else "attack_subnet"
    return "other"

def _zero_groups():
    return {{"verified_subnet": 0, "challenge_subnet": 0, "benign_subnet": 0, "attack_subnet": 0, "other": 0}}

accepted = _zero_groups()
echoed = _zero_groups()
running = True
flush_req = False
reset_req = False

def stop_h(_s, _f):
    global running
    running = False

def dump_stats():
    tmp = STATS_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps({{"accepted_by_group": accepted, "echoed_by_group": echoed}}, indent=2))
    os.replace(tmp, STATS_PATH)

def usr1_h(_s, _f):
    global flush_req
    flush_req = True

def usr2_h(_s, _f):
    global reset_req
    reset_req = True

signal.signal(signal.SIGTERM, stop_h)
signal.signal(signal.SIGINT, stop_h)
signal.signal(signal.SIGUSR1, usr1_h)
signal.signal(signal.SIGUSR2, usr2_h)

sel = selectors.DefaultSelector()
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
if {tfo!r}:
    srv.setsockopt(socket.IPPROTO_TCP, getattr(socket, "TCP_FASTOPEN", 23), 64)
srv.setblocking(False)
srv.bind((HOST, PORT))
srv.listen(1024)
sel.register(srv, selectors.EVENT_READ, data=None)
print("ready", flush=True)

def close_c(c):
    try: sel.unregister(c)
    except Exception: pass
    try: c.close()
    except Exception: pass

while running:
    if reset_req:
        reset_req = False
        accepted = _zero_groups()
        echoed = _zero_groups()
        dump_stats()
    if flush_req:
        flush_req = False
        dump_stats()
    for key, _ in sel.select(timeout=0.05):
        if key.data is None:
            while True:
                try: conn, addr = srv.accept()
                except (BlockingIOError, OSError): break
                conn.setblocking(False)
                g = grp(addr[0])
                accepted[g] += 1
                sel.register(conn, selectors.EVENT_READ, data=g)
        else:
            conn, g = key.fileobj, key.data
            try:
                d = conn.recv(4096)
                if not d:
                    close_c(conn)
                else:
                    mv = memoryview(d)
                    while mv:
                        try:
                            sent = conn.send(mv)
                            if sent <= 0:
                                close_c(conn)
                                break
                            mv = mv[sent:]
                        except BlockingIOError:
                            break
                    if not mv:
                        echoed[g] += 1
            except BlockingIOError:
                pass
            except OSError:
                close_c(conn)
for key in list(sel.get_map().values()):
    try: key.fileobj.close()
    except Exception: pass
sel.close()
dump_stats()
"""
    p = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
    if p.stdout.readline().strip() != "ready":
        raise RuntimeError("Host echo server failed to start")
    return p


def _read_svc_echo_counts(env_info: dict) -> dict[str, int]:
    """Flush and snapshot cumulative attack app connections, UDP budget packets, and kernel UDP drops."""
    subprocess.run(["sudo", "-n", "pkill", "-USR1", "-f", "node3_service.py"], capture_output=True, timeout=5)
    if env_info.get("echo_proc") and env_info["echo_proc"].poll() is None:
        env_info["echo_proc"].send_signal(10)  # SIGUSR1
    time.sleep(0.15)
    attack_app_conns = 0
    attack_udp_pkts = 0
    kernel_udp_drops = 0
    svc_raw = subprocess.run(
        ["sudo", "-n", "cat", str(env_info["svc_state_path"])],
        capture_output=True, text=True, timeout=5,
    )
    if svc_raw.returncode == 0 and svc_raw.stdout.strip():
        svc_data = json.loads(svc_raw.stdout)
        for svc_name, peers in (svc_data.get("services") or {}).items():
            if not isinstance(peers, dict):
                continue
            for peer_ip, pstats in peers.items():
                if peer_ip.startswith("192.168.10."):
                    try:
                        oct4 = int(peer_ip.rsplit(".", 1)[-1])
                    except ValueError:
                        continue
                    if not (100 <= oct4 <= 107) and oct4 != 2:
                        if svc_name in ("http", "https"):
                            attack_app_conns += int(pstats.get("connections", 0))
                        else:
                            attack_udp_pkts += int(pstats.get("received", 0))
        for p_str, val in (svc_data.get("kernel_udp_drops") or {}).items():
            if val is not None:
                kernel_udp_drops += int(val)
    if env_info["echo_stats_path"].exists():
        edata = json.loads(env_info["echo_stats_path"].read_text())
        attack_app_conns += int((edata.get("accepted_by_group") or {}).get("attack_subnet", 0))
    return {
        "attack_app_conns": attack_app_conns,
        "attack_udp_pkts": attack_udp_pkts,
        "kernel_udp_drops": kernel_udp_drops,
    }


def _start_node1_outbound_responder(node1_ssh: str) -> subprocess.Popen:
    resp_code = f"""
# lapis-outbound-responder
import selectors, signal, socket, struct
IP = {NODE1_OUTBOUND_IP!r}
UDP_P = {OUTBOUND_UDP_PORT}
DNS_P = {OUTBOUND_DNS_PORT}
running = True
def stop_h(_s, _f):
    global running
    running = False
signal.signal(signal.SIGTERM, stop_h)
sel = selectors.DefaultSelector()
su = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
su.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
su.bind((IP, UDP_P))
sel.register(su, selectors.EVENT_READ, data="udp")
sd = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sd.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sd.bind((IP, DNS_P))
sel.register(sd, selectors.EVENT_READ, data="dns")
print("ready", flush=True)
while running:
    for key, _ in sel.select(timeout=0.2):
        data, addr = key.fileobj.recvfrom(4096)
        if key.data == "udp":
            key.fileobj.sendto(data, addr)
        elif len(data) >= 17:
            q = data[12:]
            rep = data[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0) + q + b"\\xc0\\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton(IP)
            key.fileobj.sendto(rep, addr)
su.close(); sd.close(); sel.close()
"""
    p = subprocess.Popen(
        ["ssh", "-o", "BatchMode=yes", "--", node1_ssh, f"python3 -c {shlex.quote(resp_code)}"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    if p.stdout.readline().strip() != "ready":
        err = p.stderr.read() if p.stderr else ""
        raise RuntimeError(f"Node 1 outbound responder failed: {err}")
    return p


@contextmanager
def _activate_lapis_host(build_dir: Path, run_dir: Path, outside_if: str, profile: str,
                         model: str, grant_ttl: int, pin_dir: Path, enforce: bool = True,
                         tcp_cps_rate: int = 80, v5_mode: str | None = None):
    runner = lc.Runner()
    lapis_run = build_dir / "lapis_run"
    lapis_obj = build_dir / "lapis.bpf.o"
    lapisctl = build_dir / "lapisctl"
    log_path = run_dir / "lapis-events.jsonl"
    sock_path = run_dir / "bench_ctl.sock"
    cfg_path = run_dir / "config"
    audit_path = run_dir / "audit"
    lease_path = run_dir / "tc_lease.json"
    stderr_path = run_dir / "lapis-stderr.txt"

    subprocess.run(["sudo", "-n", "rm", "-rf", str(pin_dir)], capture_output=True)
    log_path.unlink(missing_ok=True)

    cmd = [
        "sudo", "-n", str(lapis_run), str(lapis_obj), "--host", outside_if, str(log_path),
        "--replace-log",
    ]
    if enforce:
        cmd.append("--enforce")
    if v5_mode:
        cmd.extend(["--v5-mode", v5_mode, "--macro-engine", model])
    else:
        cmd.extend(["--model", model])
    cmd.extend([
        "--control-socket", str(sock_path),
        "--config", str(cfg_path),
        "--audit", str(audit_path),
        "--pin-dir", str(pin_dir),
        "--tc-lease", str(lease_path),
        "--tcp-observer-cgroup", "/sys/fs/cgroup",
    ])
    proc = runner.popen(cmd, stderr_path=stderr_path)
    pstats = None
    try:
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                err = stderr_path.read_text(errors="replace") if stderr_path.exists() else ""
                raise RuntimeError(f"lapis_run exited early ({proc.returncode}): {err}")
            if sock_path.exists():
                try:
                    st = _ctl_sudo(lapisctl, sock_path, "STATUS")
                    if "attached=yes" in st and "health=ready" in st:
                        break
                except RuntimeError:
                    pass
            time.sleep(0.25)
        else:
            raise RuntimeError("Timed out waiting for lapis_run STATUS ready")

        rcfg = _ctl_sudo(lapisctl, sock_path, "GET running-config")
        if profile == "v5":
            if "build_profile=v5" not in rcfg and "build_profile=demo" not in rcfg:
                raise RuntimeError(f"Profile mismatch for {build_dir}: expected v5 build, got {rcfg.splitlines()[0]}")
        elif f"build_profile={profile}" not in rcfg:
            raise RuntimeError(f"Profile mismatch for {build_dir}: expected build_profile={profile}, got {rcfg.splitlines()[0]}")

        _ctl_sudo(lapisctl, sock_path, f"SET mode {'enforce' if enforce else 'observe'}")
        _ctl_sudo(lapisctl, sock_path, "SET flag challenge 1")
        _ctl_sudo(lapisctl, sock_path, "SET gcra challenge 100000 10000")
        _ctl_sudo(lapisctl, sock_path, "SET window-ms 500")
        _ctl_sudo(lapisctl, sock_path, "SET escalate 1")
        _ctl_sudo(lapisctl, sock_path, "SET floor tcp 500")
        _ctl_sudo(lapisctl, sock_path, f"SET ttl verified {grant_ttl}")
        if v5_mode:
            if v5_mode == "two-tier":
                _ctl_sudo(lapisctl, sock_path, "SET v5-rebaseline")
        else:
            for cls in ("arp", "icmp", "tcp", "udp", "dns"):
                _ctl_sudo(lapisctl, sock_path, f"SET model {cls} {model}")
        _ctl_sudo(lapisctl, sock_path, f"SET management {NODE1_OUTBOUND_IP} {HOST_IP} 22 50 100")
        for port, proto, role in (
            (8080, "tcp", "server"), (8443, "tcp", "server"), (22, "tcp", "server"),
            (ECHO_PORT, "tcp", "server"), (53, "udp", "server"),
            (9000, "udp", "server"), (9001, "udp", "server"), (9002, "udp", "server"),
        ):
            _ctl_sudo(lapisctl, sock_path, f"SET service add {HOST_IP} {port} {proto} {role}")
        if tcp_cps_rate > 0:
            burst = max(tcp_cps_rate * 2, tcp_cps_rate + 40)
            for tport in (8080, 8443, ECHO_PORT):
                _ctl_sudo(lapisctl, sock_path, f"SET tcp-cps {HOST_IP} {tport} {tcp_cps_rate} {burst}")

        _ctl_sudo(lapisctl, sock_path, "COMMIT 30")
        c_dead = time.monotonic() + 15.0
        while time.monotonic() < c_dead:
            if "pending_confirm=1" in _ctl_sudo(lapisctl, sock_path, "GET running"):
                break
            time.sleep(0.1)
        _ctl_sudo(lapisctl, sock_path, "CONFIRM")
        while time.monotonic() < c_dead:
            if "pending_confirm=0" in _ctl_sudo(lapisctl, sock_path, "GET running"):
                break
            time.sleep(0.1)

        yield proc, log_path, sock_path, lapisctl
        pstats = read_proc_tree_stats(proc.pid)
    finally:
        if pstats:
            save(run_dir / "engine-proc.json", pstats)
        if sock_path.exists() and proc.poll() is None:
            try:
                _ctl_sudo(lapisctl, sock_path, "DETACH")
            except Exception:
                pass
        bp._stop_proc(runner, proc)
        subprocess.run(["sudo", "-n", "rm", "-rf", str(pin_dir)], capture_output=True)


@contextmanager
def _activate_engine_host(spec: dict, build_map: dict[str, Path], run_dir: Path, outside_if: str,
                          grant_ttl: int, pin_dir: Path, runner: lc.Runner, tcp_cps_rate: int = 80):
    if spec["kind"] == "lapis":
        with _activate_lapis_host(
            build_map[spec["profile"]], run_dir, outside_if, spec["profile"],
            spec["model"], grant_ttl, pin_dir, enforce=spec["enforce"],
            tcp_cps_rate=tcp_cps_rate, v5_mode=spec.get("v5_mode"),
        ) as active:
            yield active
        return
    with baselines.activate_baseline(
        spec["baseline"], run_dir / "baseline-cfg", outside_if, outside_if, runner,
        protected_ip=HOST_IP, ips_mode="nfq", hook="input",
    ):
        yield None, None, None, None


def _start_node1_benign_segment(cfg: dict, runner: lc.Runner, run_id: str, seg_label: str,
                                seg_seconds: int, benign_sources: int, benign_scale: int,
                                seed: int, env_info: dict, run_dir: Path,
                                skip_preflight: bool = False) -> tuple[subprocess.Popen, str]:
    remote_job = f"/tmp/h2v-ben-job-{run_id}-{seg_label}.json"
    remote_cfg = f"/tmp/h2v-ben-cfg-{run_id}-{seg_label}.json"
    remote_out = f"/tmp/h2v-ben-out-{run_id}-{seg_label}.json"
    benign_job = {
        "id": f"{run_id}-{seg_label}",
        "arm": "control",
        "profile": "control",
        "phase_seconds": int(seg_seconds),
        "benign_pattern": "burst",
        "benign_scale": benign_scale,
        "benign_sources": benign_sources,
        "seed": int(seed),
    }
    bcfg = {
        "server": HOST_IP,
        "gateway": HOST_IP,
        "cafile": env_info["remote_cert"],
        "known_hosts": env_info["remote_kh"],
        "ssh_key": env.get_env("LAPIS_BENIGN_SSH_KEY", str(Path.home() / ".ssh/xdp_lab_ed25519")),
    }
    if skip_preflight:
        bcfg["skip_preflight"] = True
    l_job = run_dir / f"benign-job-{seg_label}.json"
    l_cfg = run_dir / f"benign-cfg-{seg_label}.json"
    save(l_job, benign_job)
    save(l_cfg, bcfg)
    runner.put(cfg["node1"], l_job, remote_job)
    runner.put(cfg["node1"], l_cfg, remote_cfg)
    cmd = bp._remote_benign_cmd(cfg["remote_dir"], remote_job, remote_out, remote_cfg)
    proc = subprocess.Popen(
        ["ssh", "-o", "BatchMode=yes", "--", cfg["node1"], cmd],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    return proc, remote_out


def _run_node1_multisource_tcp(node1_ssh: str, phase: str, verified_ips: list[str],
                               challenge_ips: list[str], duration_s: float, grant_ttl: int,
                               cadence_s: float, challenge_concurrency: int,
                               remote_out: str, baseline_grants: dict[str, float] | None = None,
                               async_proc: bool = False):
    """Run multi-source independent TCP probe on Node 1 targeting Node 2 (192.168.10.2:19002)."""
    code = f"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json, socket, threading, time
from pathlib import Path

PHASE = {phase!r}
VERIFIED_IPS = {verified_ips!r}
CHALLENGE_IPS = {challenge_ips!r}
DURATION_S = {duration_s}
GRANT_TTL = {grant_ttl}
CADENCE_S = {cadence_s}
CHAL_CONC = {challenge_concurrency}
BASE_GRANTS = {baseline_grants or {}!r}
HOST = {HOST_IP!r}
PORT = {ECHO_PORT}
OUT_PATH = Path({remote_out!r})

lock = threading.Lock()
seq_no = 0
rows = []

def do_tx(src_ip: str, timeout_s: float = 7.5):
    global seq_no
    with lock:
        seq_no += 1
        seq = seq_no
    ts_s = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    m0 = time.monotonic()
    ok = False
    err = ""
    rtt_ms = None
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout_s)
    try:
        s.bind((src_ip, 0))
        s.connect((HOST, PORT))
        msg = f"ms-{{seq:06d}}".encode()
        s.sendall(msg)
        if s.recv(64) == msg:
            m1 = time.monotonic()
            ok = True
            rtt_ms = round((m1 - m0) * 1000.0, 3)
        else:
            m1 = time.monotonic()
            err = "mismatch"
    except Exception as exc:
        m1 = time.monotonic()
        err = str(exc)
    finally:
        ts_e = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        s.close()
    return seq, ts_s, ts_e, m0, m1, rtt_ms, ok, err

if PHASE == "baseline":
    for r_idx in range(3):
        for ip in VERIFIED_IPS:
            seq, ts_s, ts_e, m0, m1, rtt_ms, ok, err = do_tx(ip, timeout_s=3.0)
            rows.append({{
                "phase": "baseline", "peer_group": "verified", "tx_class": "baseline_verified",
                "src_ip": ip, "grant_cycle": 1, "ts_start_utc": ts_s, "ts_end_utc": ts_e,
                "mono_start_s": round(m0, 6), "mono_end_s": round(m1, 6),
                "rtt_ms": rtt_ms, "ok": ok, "error": err,
            }})
else:
    p_start = time.monotonic()
    p_end = p_start + DURATION_S

    def v_worker(ip_slice, widx):
        g_mono = {{ip: float(BASE_GRANTS.get(ip, p_start)) for ip in ip_slice}}
        g_cyc = {{ip: 1 for ip in ip_slice}}
        nxt = {{ip: p_start + 0.2 + widx * 0.05 + i * (CADENCE_S / max(1, len(ip_slice))) for i, ip in enumerate(ip_slice)}}
        lrows = []
        while time.monotonic() < p_end:
            ip = min(ip_slice, key=lambda k: nxt[k])
            due = nxt[ip]
            if due >= p_end:
                break
            now = time.monotonic()
            if due > now:
                time.sleep(min(0.25, due - now))
                continue
            seq, ts_s, ts_e, m0, m1, rtt_ms, ok, err = do_tx(ip, timeout_s=7.5)
            age = m0 - g_mono[ip]
            is_rechal = age >= (GRANT_TTL - 0.5) and (not ok or (rtt_ms is not None and rtt_ms >= 150.0))
            if is_rechal:
                tx_cls = "rechallenge_post_ttl"
                if ok:
                    g_cyc[ip] += 1
                    g_mono[ip] = m1
            else:
                tx_cls = "verified_steady"
            lrows.append({{
                "phase": "sustain", "peer_group": "verified", "tx_class": tx_cls,
                "src_ip": ip, "grant_cycle": g_cyc[ip], "ts_start_utc": ts_s, "ts_end_utc": ts_e,
                "mono_start_s": round(m0, 6), "mono_end_s": round(m1, 6),
                "rtt_ms": rtt_ms, "ok": ok, "error": err,
            }})
            nxt[ip] = max(time.monotonic(), due) + CADENCE_S
        with lock:
            rows.extend(lrows)

    def c_worker(ip, delay):
        tgt = p_start + delay
        while time.monotonic() < tgt:
            if time.monotonic() >= p_end - 2.0:
                return
            time.sleep(min(0.25, tgt - time.monotonic()))
        lrows = []
        seq, ts_s, ts_e, m0, m1, rtt_ms, ok, err = do_tx(ip, timeout_s=7.5)
        cyc = 1
        g_m = m1
        lrows.append({{
            "phase": "sustain", "peer_group": "challenge", "tx_class": "initial_challenge",
            "src_ip": ip, "grant_cycle": cyc, "ts_start_utc": ts_s, "ts_end_utc": ts_e,
            "mono_start_s": round(m0, 6), "mono_end_s": round(m1, 6),
            "rtt_ms": rtt_ms, "ok": ok, "error": err,
        }})
        if ok:
            for _ in range(3):
                if time.monotonic() + 1.0 >= p_end:
                    break
                time.sleep(0.5)
                seq, ts_s, ts_e, m0, m1, rtt_ms, fok, ferr = do_tx(ip, timeout_s=7.5)
                lrows.append({{
                    "phase": "sustain", "peer_group": "challenge", "tx_class": "verified_steady",
                    "src_ip": ip, "grant_cycle": cyc, "ts_start_utc": ts_s, "ts_end_utc": ts_e,
                    "mono_start_s": round(m0, 6), "mono_end_s": round(m1, 6),
                    "rtt_ms": rtt_ms, "ok": fok, "error": ferr,
                }})
            re_t = g_m + GRANT_TTL + 1.5
            if re_t < p_end - 3.0:
                while time.monotonic() < re_t:
                    if time.monotonic() >= p_end - 2.0:
                        break
                    time.sleep(min(0.25, re_t - time.monotonic()))
                if time.monotonic() < p_end - 2.0:
                    seq, ts_s, ts_e, m0, m1, rtt_ms, rok, rerr = do_tx(ip, timeout_s=7.5)
                    if rok:
                        cyc += 1
                    lrows.append({{
                        "phase": "sustain", "peer_group": "challenge", "tx_class": "rechallenge_post_ttl",
                        "src_ip": ip, "grant_cycle": cyc, "ts_start_utc": ts_s, "ts_end_utc": ts_e,
                        "mono_start_s": round(m0, 6), "mono_end_s": round(m1, 6),
                        "rtt_ms": rtt_ms, "ok": rok, "error": rerr,
                    }})
        with lock:
            rows.extend(lrows)

    stagger = min(DURATION_S * 0.45, max(4.0, DURATION_S - GRANT_TTL - 6.0)) if DURATION_S > GRANT_TTL + 10.0 else DURATION_S * 0.5
    nw = min(8, max(1, len(VERIFIED_IPS)))
    slices = [VERIFIED_IPS[i::nw] for i in range(nw) if VERIFIED_IPS[i::nw]]
    with ThreadPoolExecutor(max_workers=len(slices) + CHAL_CONC) as pool:
        futs = [pool.submit(v_worker, sl, idx) for idx, sl in enumerate(slices)]
        for i, ip in enumerate(CHALLENGE_IPS):
            d = (stagger * i / max(1, len(CHALLENGE_IPS) - 1)) if len(CHALLENGE_IPS) > 1 else 0.0
            futs.append(pool.submit(c_worker, ip, d))
        for f in futs:
            f.result()

rows.sort(key=lambda r: (r["mono_start_s"], r["src_ip"]))
OUT_PATH.write_text(json.dumps(rows))
print(json.dumps({{"count": len(rows), "ok": sum(1 for r in rows if r["ok"])}}), flush=True)
"""
    cmd = ["ssh", "-o", "BatchMode=yes", "--", node1_ssh, f"python3 -c {shlex.quote(code)}"]
    if async_proc:
        return subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=120)
    return None


def _start_host_outbound_probe(outside_if: str, phase: str, duration_s: float, out_path: Path) -> subprocess.Popen:
    """Exercise Host-as-Client egress (TCX_EGRESS) from 192.168.10.2 -> Node 1 (192.168.10.100)."""
    code = f"""
from datetime import datetime, timezone
import json, socket, struct, subprocess, time
from pathlib import Path

PHASE = {phase!r}
DURATION_S = {duration_s}
SRC = {HOST_IP!r}
DST = {NODE1_OUTBOUND_IP!r}
UDP_P = {OUTBOUND_UDP_PORT}
DNS_P = {OUTBOUND_DNS_PORT}
OUT_PATH = Path({str(out_path)!r})

rows = []
end = time.monotonic() + DURATION_S
seq = 0
while time.monotonic() < end:
    seq += 1
    # 1. Outbound UDP (large 1500B+ payload occasionally to exercise GSO/TSO on TCX_EGRESS)
    for kind in ("outbound_udp", "outbound_dns", "outbound_icmp"):
        ts_s = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        m0 = time.monotonic()
        ok = False
        err = ""
        rtt_ms = None
        try:
            if kind == "outbound_udp":
                sz = 1200 if seq % 4 == 0 else 64
                payload = f"out-{{seq:06d}}-".encode() + b"X" * max(0, sz - 11)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(2.0)
                    s.bind((SRC, 0))
                    s.sendto(payload, (DST, UDP_P))
                    if s.recvfrom(4096)[0] == payload:
                        ok = True
            elif kind == "outbound_dns":
                txid = seq % 65536
                q = b"\\x03web\\x03lab\\x04test\\x00" + struct.pack("!HH", 1, 1)
                pkt = struct.pack("!6H", txid, 0x0100, 1, 0, 0, 0) + q
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(2.0)
                    s.bind((SRC, 0))
                    s.sendto(pkt, (DST, DNS_P))
                    rep = s.recvfrom(2048)[0]
                    if len(rep) >= len(pkt) and rep[:2] == pkt[:2]:
                        ok = True
            else:
                res = subprocess.run(["ping", "-n", "-I", SRC, "-c", "1", "-W", "2", DST],
                                     capture_output=True, text=True, timeout=3)
                ok = (res.returncode == 0)
                if not ok:
                    err = res.stderr.strip() or res.stdout.strip()[-120:]
        except Exception as exc:
            err = str(exc)
        m1 = time.monotonic()
        rtt_ms = round((m1 - m0) * 1000.0, 3) if ok else None
        rows.append({{
            "phase": PHASE, "kind": kind, "seq": seq,
            "ts_start_utc": ts_s, "rtt_ms": rtt_ms, "ok": ok, "error": err,
        }})
    time.sleep(max(0.0, min(1.0, end - time.monotonic())))
OUT_PATH.write_text(json.dumps(rows))
"""
    return subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def _start_node1_disjoint_udp_dns_probe(node1_ssh: str, src_ip: str, duration_s: float, remote_out: str) -> subprocess.Popen:
    """Measure unauthenticated UDP & DNS survival from a /24 disjoint from attacking 192.168.10.0/24 peers (RFC 6269)."""
    code = f"""
from datetime import datetime, timezone
import json, socket, struct, time
from pathlib import Path

SRC = {src_ip!r}
DST = {HOST_IP!r}
DURATION_S = {float(duration_s)}
OUT_PATH = Path({remote_out!r})

rows = []
end = time.monotonic() + DURATION_S
seq = 0
while time.monotonic() < end:
    seq += 1
    for kind in ("disjoint_udp", "disjoint_dns"):
        ts_s = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        m0 = time.monotonic()
        ok = False
        err = ""
        try:
            if kind == "disjoint_udp":
                payload = f"disjoint-{{seq:06d}}-".encode() + b"U" * 48
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(1.5)
                    s.bind((SRC, 0))
                    s.sendto(payload, (DST, 9000))
                    if s.recvfrom(2048)[0] == payload:
                        ok = True
            else:
                txid = seq % 65536
                q = b"\\x03web\\x03lab\\x04test\\x00" + struct.pack("!HH", 1, 1)
                pkt = struct.pack("!6H", txid, 0x0100, 1, 0, 0, 0) + q
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(1.5)
                    s.bind((SRC, 0))
                    s.sendto(pkt, (DST, 53))
                    rep = s.recvfrom(2048)[0]
                    if len(rep) >= len(pkt) and rep[:2] == pkt[:2]:
                        ok = True
        except Exception as exc:
            err = str(exc)
        m1 = time.monotonic()
        rows.append({{
            "kind": kind, "seq": seq, "ts_start_utc": ts_s,
            "rtt_ms": round((m1 - m0) * 1000.0, 3) if ok else None,
            "ok": ok, "error": err,
        }})
    time.sleep(max(0.0, min(0.2, end - time.monotonic())))
OUT_PATH.write_text(json.dumps(rows))
"""
    return subprocess.Popen(
        ["ssh", "-o", "BatchMode=yes", "--", node1_ssh, f"python3 -c {shlex.quote(code)}"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )


def _summarize_disjoint_udp_dns(rows: list[dict]) -> dict:
    ok_rows = [r for r in rows if r.get("ok")]
    rtts = [float(r["rtt_ms"]) for r in ok_rows if r.get("rtt_ms") is not None]
    per_kind = {}
    for k in ("disjoint_udp", "disjoint_dns"):
        kr = [r for r in rows if r.get("kind") == k]
        kok = [r for r in kr if r.get("ok")]
        per_kind[k] = {
            "attempted": len(kr),
            "succeeded": len(kok),
            "sr_pct": round(100.0 * len(kok) / len(kr), 3) if kr else 0.0,
            "latency_ms": tbl.compute_latency_stats([float(r["rtt_ms"]) for r in kok if r.get("rtt_ms") is not None]),
        }
    return {
        "attempted": len(rows),
        "succeeded": len(ok_rows),
        "sr_pct": round(100.0 * len(ok_rows) / len(rows), 3) if rows else 0.0,
        "latency_ms": tbl.compute_latency_stats(rtts),
        "per_kind": per_kind,
    }


def evaluate_host_2vm_gates(summary: dict, thresholds: dict) -> dict:
    b7 = summary["benign_7proto"]
    ms = summary["multisource_tcp"]
    outb = summary["host_outbound"]
    mgmt = summary["management_probe"]
    mit = summary["non_legit_mitigation"]
    rechal = summary["rechallenge_proof"]
    vd = summary["xdp_verdict_breakdown"]["sustain_phase"]
    rec = summary["recovery_check"]

    is_lapis_kind = summary.get("engine_kind", "lapis") == "lapis"
    is_lapis_enforce = is_lapis_kind and bool(summary.get("enforce", True))

    auth_sr = b7["sustain"]["authenticated_sr_pct"]
    base_lat = b7["baseline"].get("interactive_latency_ms") or b7["baseline"]["authenticated_latency_ms"]
    sust_lat = b7["sustain"].get("interactive_latency_ms") or b7["sustain"]["authenticated_latency_ms"]
    base_p95 = base_lat["p95_ms"]
    sust_p95 = sust_lat["p95_ms"]
    p95_denom = max(float(base_p95), 25.0) if base_p95 is not None else 25.0
    p95_ratio = round(float(sust_p95) / p95_denom, 3) if sust_p95 is not None else 1.0

    ver_steady = ms["sustain_verified_steady"]
    ver_p99 = ver_steady["latency_ms"]["p99_ms"]
    min_rechal = max(1, int(math.ceil(float(thresholds["min_rechallenge_ratio"]) * max(1, int(summary["params"]["verified_peers"])))))
    disjoint_udp = summary.get("disjoint_udp_dns") or {}
    disjoint_attempted = int(disjoint_udp.get("attempted") or 0)
    disjoint_sr = float(disjoint_udp.get("sr_pct") or 0.0)
    min_disjoint_sr = float(thresholds.get("min_disjoint_udp_dns_sr_pct", 95.0))
    auth_req = int(b7["sustain"].get("authenticated_requested") or 0)
    auth_miss = int(b7["sustain"].get("authenticated_generator_miss") or 0)
    auth_miss_pct = float(b7["sustain"].get("authenticated_generator_miss_pct") or (
        round(100.0 * auth_miss / auth_req, 3) if auth_req else 0.0
    ))
    max_auth_miss = float(thresholds.get("max_auth_gen_miss_pct", 2.0))
    tf = summary.get("telemetry_fidelity")
    target_pps = int((summary.get("params") or {}).get("pps") or 0)
    min_pps_comp = float(thresholds.get("min_offered_pps_compliance_pct", 75.0))
    pps_comp = tf.get("offered_pps_compliance_pct") if isinstance(tf, dict) else None
    rx_gap = int(tf.get("rx_to_xdp_gap_pkts") or 0) if (isinstance(tf, dict) and tf.get("rx_to_xdp_gap_pkts") is not None) else 0
    seg_exp = tf.get("benign_segments_expected") if isinstance(tf, dict) else None
    seg_cmp = tf.get("benign_segments_completed") if isinstance(tf, dict) else None

    gates = [
        {
            "name": "authenticated_inbound_7proto_sr",
            "applicable": True,
            "actual": auth_sr,
            "threshold": f">= {thresholds['min_benign_sr_pct']}%",
            "passed": auth_sr >= float(thresholds["min_benign_sr_pct"]),
        },
        {
            "name": "authenticated_generator_no_omission",
            "applicable": auth_req > 0 and ("authenticated_generator_miss_pct" in b7["sustain"] or "authenticated_generator_miss" in b7["sustain"]),
            "actual": auth_miss_pct,
            "threshold": f"<= {max_auth_miss}%",
            "passed": auth_miss_pct <= max_auth_miss,
        },
        {
            "name": "benign_segments_complete",
            "applicable": seg_exp is not None and int(seg_exp) > 0,
            "actual": {"completed": seg_cmp, "expected": seg_exp},
            "threshold": "completed == expected",
            "passed": seg_exp is not None and seg_cmp is not None and int(seg_cmp) == int(seg_exp),
        },
        {
            "name": "disjoint_24_udp_dns_sr",
            "applicable": disjoint_attempted > 0,
            "actual": disjoint_sr,
            "threshold": f">= {min_disjoint_sr}%",
            "passed": disjoint_sr >= min_disjoint_sr,
        },
        {
            "name": "authenticated_inbound_p95_inflation_ratio",
            "applicable": True,
            "actual": p95_ratio,
            "threshold": f"<= {thresholds['max_benign_p99_ratio']}x",
            "passed": p95_ratio <= float(thresholds["max_benign_p99_ratio"]),
        },
        {
            "name": "multisource_verified_false_drop",
            "applicable": True,
            "actual": ver_steady["false_drop_pct"],
            "threshold": f"<= {thresholds['max_verified_false_drop_pct']}%",
            "passed": ver_steady["false_drop_pct"] <= float(thresholds["max_verified_false_drop_pct"]),
        },
        {
            "name": "multisource_verified_p99_ms",
            "applicable": True,
            "actual": ver_p99,
            "threshold": f"<= {thresholds['max_verified_p99_ms']} ms",
            "passed": ver_p99 is not None and float(ver_p99) <= float(thresholds["max_verified_p99_ms"]),
        },
        {
            "name": "fresh_challenge_peers_verified",
            "applicable": is_lapis_enforce,
            "actual": ms["sustain_fresh_challenge"]["succeeded"],
            "threshold": f"== {ms['sustain_fresh_challenge']['attempted']}",
            "passed": ms["sustain_fresh_challenge"]["attempted"] > 0 and ms["sustain_fresh_challenge"]["succeeded"] == ms["sustain_fresh_challenge"]["attempted"],
        },
        {
            "name": "grant_expiry_under_attack_rechallenge_proven",
            "applicable": is_lapis_enforce,
            "actual": {
                "renewed_keys": rechal["renewed_tcp_keys_count"],
                "client_rechallenge_ok": rechal["client_rechallenge_ok"],
                "challenge_ok_total": rechal["challenge_ok_total"],
                "tcp_attack_mode_ratio": summary["timestamps"]["tcp_attack_mode_ratio"],
            },
            "threshold": f"renewed_keys >= {min_rechal} and client_rechallenge_ok >= {min_rechal} and challenge_ok > challenge_peers",
            "passed": (
                rechal["renewed_tcp_keys_count"] >= min_rechal
                and rechal["client_rechallenge_ok"] >= min_rechal
                and rechal["challenge_ok_total"] > int(summary["params"]["challenge_peers"])
            ),
        },
        {
            "name": "host_as_client_tcx_outbound_sr",
            "applicable": True,
            "actual": outb["sustain"]["sr_pct"],
            "threshold": f">= {thresholds['min_outbound_sr_pct']}%",
            "passed": outb["sustain"]["sr_pct"] >= float(thresholds["min_outbound_sr_pct"]),
        },
        {
            "name": "management_plane_responsiveness",
            "applicable": True,
            "actual": mgmt["sr_pct"],
            "threshold": f">= {thresholds['min_mgmt_sr_pct']}%",
            "passed": mgmt["sr_pct"] >= float(thresholds["min_mgmt_sr_pct"]),
        },
        {
            "name": "attack_mitigation_ratio",
            "applicable": True,
            "actual": mit["attack_mitigation_ratio_pct"],
            "threshold": f">= {thresholds['min_attack_mitigation_pct']}%",
            "passed": mit["attack_mitigation_ratio_pct"] >= float(thresholds["min_attack_mitigation_pct"]),
        },
        {
            "name": "attack_app_connections_admitted",
            "applicable": True,
            "actual": mit["attack_app_connections_admitted"],
            "threshold": f"<= {thresholds['max_attack_app_conns']}",
            "passed": mit["attack_app_connections_admitted"] <= int(thresholds["max_attack_app_conns"]),
        },
        {
            "name": "xdp_no_aborted_and_exact_drop_accounting",
            "applicable": is_lapis_kind,
            "actual": {"aborted": vd["aborted"], "drop_accounting_gap": vd["drop_accounting_gap"]},
            "threshold": "aborted == 0 and drop_accounting_gap == 0",
            "passed": vd["aborted"] == 0 and vd["drop_accounting_gap"] == 0,
        },
        {
            "name": "post_attack_recovery_to_normal",
            "applicable": is_lapis_kind,
            "actual": {"recovery_benign_sr_pct": b7["recovery"]["overall_sr_pct"], "all_normal": rec["all_classes_normal"]},
            "threshold": "recovery_benign_sr >= 99.5% and all_classes_normal == True",
            "passed": b7["recovery"]["overall_sr_pct"] >= float(thresholds["min_benign_sr_pct"]) and rec["all_classes_normal"],
        },
        {
            "name": "offered_load_fidelity",
            "applicable": target_pps > 0 and isinstance(tf, dict) and pps_comp is not None,
            "actual": {"offered_pps_compliance_pct": pps_comp, "rx_to_xdp_gap_pkts": rx_gap},
            "threshold": f"offered_pps >= {min_pps_comp}% and (non-lapis or rx_to_xdp_gap == 0)",
            "passed": (pps_comp is not None and float(pps_comp) >= min_pps_comp) and (not is_lapis_kind or rx_gap == 0),
        },
    ]
    passed = all(g["passed"] for g in gates if g.get("applicable", True))
    return {"status": "LULUS" if passed else "GAGAL", "passed": passed, "gates": gates}


def _summarize_benign_ops(ops: list[dict]) -> dict:
    per_proto = {}
    all_rtts = []
    tot_req = len(ops)
    tot_ok = 0
    gen_miss = 0
    for kind in ("http", "https", "ssh", "dns", "udp", "icmp", "arp"):
        k_ops = [o for o in ops if o.get("kind") == kind]
        ok_ops = [o for o in k_ops if o.get("outcome") == "success"]
        miss_ops = [o for o in k_ops if o.get("outcome") == "generator_miss"]
        submitted = len(k_ops) - len(miss_ops)
        rtts = [float(o["latency_ns"]) / 1e6 for o in ok_ops]
        tot_ok += len(ok_ops)
        gen_miss += len(miss_ops)
        all_rtts.extend(rtts)
        per_proto[kind] = {
            "requested": len(k_ops),
            "submitted": submitted,
            "success": len(ok_ops),
            "generator_miss": len(miss_ops),
            "sr_pct": round(100.0 * len(ok_ops) / len(k_ops), 3) if k_ops else 0.0,
            "submitted_sr_pct": round(100.0 * len(ok_ops) / submitted, 3) if submitted else 0.0,
            "latency_ms": tbl.compute_latency_stats(rtts),
        }
    auth_kinds = ("http", "https", "ssh", "arp")
    unauth_kinds = ("udp", "dns", "icmp")
    auth_req = sum(per_proto[k]["requested"] for k in auth_kinds)
    auth_sub = sum(per_proto[k]["submitted"] for k in auth_kinds)
    auth_ok = sum(per_proto[k]["success"] for k in auth_kinds)
    auth_rtts = [
        float(o["latency_ns"]) / 1e6
        for o in ops
        if o.get("kind") in auth_kinds and o.get("outcome") == "success"
    ]
    interactive_rtts = [
        float(o["latency_ns"]) / 1e6
        for o in ops
        if o.get("kind") in ("http", "https") and o.get("outcome") == "success"
    ]
    auth_miss = sum(per_proto[k]["generator_miss"] for k in auth_kinds)
    unauth_req = sum(per_proto[k]["requested"] for k in unauth_kinds)
    unauth_sub = sum(per_proto[k]["submitted"] for k in unauth_kinds)
    unauth_ok = sum(per_proto[k]["success"] for k in unauth_kinds)
    unauth_miss = sum(per_proto[k]["generator_miss"] for k in unauth_kinds)
    tot_sub = tot_req - gen_miss
    return {
        "overall_requested": tot_req,
        "overall_submitted": tot_sub,
        "overall_success": tot_ok,
        "generator_miss": gen_miss,
        "overall_sr_pct": round(100.0 * tot_ok / tot_req, 3) if tot_req else 0.0,
        "submitted_sr_pct": round(100.0 * tot_ok / tot_sub, 3) if tot_sub else 0.0,
        "overall_latency_ms": tbl.compute_latency_stats(all_rtts),
        "authenticated_requested": auth_req,
        "authenticated_submitted": auth_sub,
        "authenticated_success": auth_ok,
        "authenticated_generator_miss": auth_miss,
        "authenticated_generator_miss_pct": round(100.0 * auth_miss / auth_req, 3) if auth_req else 0.0,
        "authenticated_sr_pct": round(100.0 * auth_ok / auth_req, 3) if auth_req else 0.0,
        "authenticated_submitted_sr_pct": round(100.0 * auth_ok / auth_sub, 3) if auth_sub else 0.0,
        "authenticated_latency_ms": tbl.compute_latency_stats(auth_rtts),
        "interactive_latency_ms": tbl.compute_latency_stats(interactive_rtts),
        "unauthenticated_shared_l2_requested": unauth_req,
        "unauthenticated_shared_l2_submitted": unauth_sub,
        "unauthenticated_shared_l2_success": unauth_ok,
        "unauthenticated_shared_l2_generator_miss": unauth_miss,
        "unauthenticated_shared_l2_generator_miss_pct": round(100.0 * unauth_miss / unauth_req, 3) if unauth_req else 0.0,
        "unauthenticated_shared_l2_sr_pct": round(100.0 * unauth_ok / unauth_req, 3) if unauth_req else 0.0,
        "unauthenticated_shared_l2_submitted_sr_pct": round(100.0 * unauth_ok / unauth_sub, 3) if unauth_sub else 0.0,
        "per_protocol": per_proto,
    }


def _summarize_outbound(rows: list[dict]) -> dict:
    ok_rows = [r for r in rows if r.get("ok")]
    rtts = [float(r["rtt_ms"]) for r in ok_rows if r.get("rtt_ms") is not None]
    per_kind = {}
    for k in ("outbound_udp", "outbound_dns", "outbound_icmp"):
        kr = [r for r in rows if r.get("kind") == k]
        kok = [r for r in kr if r.get("ok")]
        per_kind[k] = {
            "attempted": len(kr),
            "succeeded": len(kok),
            "sr_pct": round(100.0 * len(kok) / len(kr), 3) if kr else 0.0,
            "latency_ms": tbl.compute_latency_stats([float(r["rtt_ms"]) for r in kok if r.get("rtt_ms") is not None]),
        }
    return {
        "attempted": len(rows),
        "succeeded": len(ok_rows),
        "sr_pct": round(100.0 * len(ok_rows) / len(rows), 3) if rows else 0.0,
        "latency_ms": tbl.compute_latency_stats(rtts),
        "per_kind": per_kind,
    }


def _probe_host_http_health(host_ip: str = HOST_IP, port: int = 8080) -> bool:
    try:
        with socket.create_connection((host_ip, port), timeout=2.0) as s:
            s.settimeout(2.0)
            s.sendall(b"GET /tiny.bin HTTP/1.1\r\nHost: lab\r\nConnection: close\r\n\r\n")
            resp = s.recv(128)
        return b"200 OK" in resp
    except OSError:
        return False


def _drop_acct_for_engine(d_obj: dict, spec: dict) -> dict:
    vd = d_obj["verdict_delta"]
    wd = d_obj["why_delta"]
    if spec["kind"] == "lapis":
        pol = {}
        pol_tot = 0
        for c in tbl.CLS_NAMES:
            for w_n in tbl.DROP_WHY_NAMES:
                val = tbl.why_get(wd, c, w_n)
                if val:
                    pol[f"{c}.{w_n}"] = val
                    pol_tot += val
        chal_ok = tbl.why_get(wd, "tcp", "W_CHALLENGE_OK")
        if spec["enforce"]:
            return {
                **vd,
                "policy_drops_total": pol_tot,
                "would_drop_total": 0,
                "challenge_rst_absorbed": chal_ok,
                "drop_accounting_gap": vd["drop"] - (pol_tot + chal_ok),
                "policy_drops_by_reason": pol,
                "challenge_tx_total": tbl.why_get(wd, "tcp", "W_CHALLENGE_TX"),
                "nfq_enqueued_packets": 0,
            }
        return {
            **vd,
            "policy_drops_total": 0,
            "would_drop_total": pol_tot,
            "challenge_rst_absorbed": chal_ok,
            "drop_accounting_gap": vd["drop"],
            "policy_drops_by_reason": {},
            "would_drop_by_reason": pol,
            "challenge_tx_total": tbl.why_get(wd, "tcp", "W_CHALLENGE_TX"),
            "nfq_enqueued_packets": 0,
        }
    if spec["baseline"] == "nftables":
        pol = {k: v for k, v in (d_obj.get("nft_by_comment_delta") or {}).items() if k.startswith("drop_")}
        pol_tot = int(d_obj.get("nft_drop_delta") or 0)
        return {
            **vd,
            "policy_drops_total": pol_tot,
            "challenge_rst_absorbed": 0,
            "drop_accounting_gap": 0,
            "policy_drops_by_reason": pol,
            "challenge_tx_total": 0,
            "nfq_enqueued_packets": 0,
        }
    if spec["baseline"] in ("suricata", "snort3"):
        alerts = int(d_obj.get("ips_drop_alerts_delta") or 0)
        nfq_enq = int((d_obj.get("nft_by_comment_delta") or {}).get("nfq_enqueue", 0))
        return {
            **vd,
            "policy_drops_total": alerts,
            "challenge_rst_absorbed": 0,
            "drop_accounting_gap": 0,
            "policy_drops_by_reason": {f"{spec['baseline']}.ips_drop_alerts": alerts} if alerts else {},
            "challenge_tx_total": 0,
            "nfq_enqueued_packets": nfq_enq,
        }
    return {
        **vd,
        "policy_drops_total": 0,
        "challenge_rst_absorbed": 0,
        "drop_accounting_gap": 0,
        "policy_drops_by_reason": {},
        "challenge_tx_total": 0,
        "nfq_enqueued_packets": 0,
    }


def run_one_2vm(cfg: dict, engine_name: str, spec: dict, build_map: dict[str, Path], rep_idx: int,
                seed: int, args: argparse.Namespace, run_dir: Path, env_info: dict) -> dict:
    import signal as _sig
    runner = lc.Runner()
    safe_tag = engine_name.replace("/", "_")
    run_id = f"h2v-{safe_tag}-r{rep_idx}-s{seed}"
    run_dir.mkdir(parents=True, exist_ok=True)
    outside_if = cfg["outside"]
    node1_ssh = cfg["node1"]
    pin_dir = Path(f"/sys/fs/bpf/lapis/host2vm_{safe_tag}_r{rep_idx}")

    verified_ips = [f"198.20.{10 + (i % 200)}.{10 + (i // 200)}" for i in range(args.verified_peers)]
    challenge_ips = [f"198.21.{10 + (i % 200)}.{10 + (i // 200)}" for i in range(args.challenge_peers)]

    runner.run(["ssh", "-o", "BatchMode=yes", "--", node1_ssh, "sudo -n ip neigh flush all || true"], timeout=8)
    subprocess.run(["sudo", "-n", "pkill", "-USR2", "-f", "node3_service.py"], capture_output=True, timeout=5)
    if env_info.get("echo_proc") and env_info["echo_proc"].poll() is None:
        env_info["echo_proc"].send_signal(_sig.SIGUSR2)
    time.sleep(1.0)

    snapshots: list[dict] = []
    exp_ns_history: dict[str, list[int]] = {}
    timeseries: list[dict] = []
    mgmt_attempts = 0
    mgmt_success = 0

    def record_snap(label: str, lapisctl: Path | None, sock: Path | None) -> dict:
        s = _snapshot_host_state(spec, pin_dir, outside_if, lapisctl, sock, label, run_dir=run_dir)
        snapshots.append(s)
        for k, v in s["verified_all_tcp"].items():
            exp_ns_history.setdefault(k, []).append(v)
        return s

    with _activate_engine_host(spec, build_map, run_dir, outside_if, args.grant_ttl, pin_dir, runner, tcp_cps_rate=args.tcp_cps_rate) as (proc, lapis_log, sock_path, lapisctl):
        run_start_utc = tbl.utc_now_iso()
        lapis_rss_start_kb = _read_proc_rss_kb(getattr(proc, "pid", None)) if proc is not None else None
        snap_pre_base = record_snap("pre_baseline", lapisctl, sock_path)

        # ---- Phase 1: Quiet Baseline ----
        p_out_base = _start_host_outbound_probe(outside_if, "baseline", args.baseline_s, run_dir / "outb_base.json")
        p_ben_base, r_ben_base = _start_node1_benign_segment(
            cfg, runner, run_id, "baseline", max(5, int(args.baseline_s)),
            args.benign_sources, args.benign_scale, seed + 1, env_info, run_dir,
        )
        p_ben_base.communicate(timeout=max(30, int(args.baseline_s) + 30))
        p_out_base.communicate(timeout=max(30, int(args.baseline_s) + 20))
        remote_ms_base = f"/tmp/h2v-ms-base-{run_id}.json"
        _run_node1_multisource_tcp(node1_ssh, "baseline", verified_ips, [], 0.0, args.grant_ttl,
                                   args.verified_cadence_s, args.challenge_concurrency, remote_ms_base)

        snap_post_base = record_snap("post_baseline", lapisctl, sock_path)
        svc_post_base = _read_svc_echo_counts(env_info)
        l_ms_base = run_dir / "ms_base.json"
        runner.get(node1_ssh, remote_ms_base, l_ms_base)
        ms_base_rows = json.loads(l_ms_base.read_text())
        grant_issued = {r["src_ip"]: float(r["mono_end_s"]) for r in ms_base_rows if r.get("ok")}

        # ---- Phase 2: Sustain Randomized 5-Vector Attack + Diverse Benign + Multi-Source + Outbound ----
        total_s = int(args.seconds)
        seg_durs = []
        rem = total_s
        while rem > 0:
            d = min(75, rem)
            if 0 < rem - d < 8:
                d = rem // 2
            seg_durs.append(d)
            rem -= d

        seg_idx = 0
        ben_segments: list[tuple[str, str]] = []
        p_ben_cur, r_ben_cur = _start_node1_benign_segment(
            cfg, runner, run_id, f"sust_s{seg_idx}", seg_durs[seg_idx],
            args.benign_sources, args.benign_scale, seed + 100 + seg_idx, env_info, run_dir,
        )
        time.sleep(2.5)

        remote_ms_sust = f"/tmp/h2v-ms-sust-{run_id}.json"
        p_ms_sust = _run_node1_multisource_tcp(
            node1_ssh, "sustain", verified_ips, challenge_ips, float(args.seconds), args.grant_ttl,
            args.verified_cadence_s, args.challenge_concurrency, remote_ms_sust,
            baseline_grants=grant_issued, async_proc=True,
        )
        p_out_sust = _start_host_outbound_probe(outside_if, "sustain", float(args.seconds), run_dir / "outb_sust.json")
        remote_disjoint_out = f"/tmp/h2v-disjoint-udp-sust-{run_id}.json"
        p_disjoint_sust = _start_node1_disjoint_udp_dns_probe(node1_ssh, "198.22.10.10", float(args.seconds), remote_disjoint_out)

        remote_atk_out = f"/tmp/h2v-atk-out-{run_id}.json"
        atk_argv = [
            "sudo", "-n", "python3", f"{cfg['remote_dir']}/multi_attack_gen.py",
            "--iface", cfg["node1_iface"], "--dst-mac", cfg["dst_mac"],
            "--dst-ip", HOST_IP, "--dns-direct",
            "--seconds", str(float(args.seconds)), "--pps", str(int(args.pps)),
            "--morph-min-s", str(float(args.morph_min_s)), "--morph-max-s", str(float(args.morph_max_s)),
            "--ip-rot-min-s", str(float(args.ip_rot_min_s)), "--ip-rot-max-s", str(float(args.ip_rot_max_s)),
            "--seed", str(int(seed)),
            "--isolated-confirmed", "--out", remote_atk_out,
        ]
        if not getattr(args, "no_evasion", False):
            atk_argv.append("--include-evasion")
        p_atk = subprocess.Popen(
            ["ssh", "-o", "BatchMode=yes", "--", node1_ssh, shlex.join(atk_argv)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )

        prev_h = read_host_metrics()
        prev_nic = bp._read_iface_stats(outside_if)
        prev_sn = bp._read_softnet()
        t0 = time.monotonic()
        prev_mono = t0
        last_snap = t0
        last_mgmt = t0
        snap_every = max(6.0, min(12.0, args.grant_ttl / 2.5))
        cp_idx = 0
        sec_idx = 0
        tcp_mode_checks = 0
        tcp_mode_attack = 0

        try:
            while time.monotonic() < t0 + args.seconds + 30.0:
                if p_ben_cur is not None and p_ben_cur.poll() is not None:
                    b_out, b_err = p_ben_cur.communicate(timeout=15)
                    (run_dir / f"ben-stdout-s{seg_idx}.log").write_text(b_out or "")
                    if b_err:
                        (run_dir / f"ben-stderr-s{seg_idx}.log").write_text(b_err)
                    ben_segments.append((f"sust_s{seg_idx}", r_ben_cur))
                    seg_idx += 1
                    if seg_idx < len(seg_durs) and p_atk.poll() is None:
                        p_ben_cur, r_ben_cur = _start_node1_benign_segment(
                            cfg, runner, run_id, f"sust_s{seg_idx}", seg_durs[seg_idx],
                            args.benign_sources, args.benign_scale, seed + 100 + seg_idx, env_info, run_dir,
                            skip_preflight=True,
                        )
                    else:
                        p_ben_cur = None

                if (p_atk.poll() is not None and p_ms_sust.poll() is not None and p_out_sust.poll() is not None
                        and p_disjoint_sust.poll() is not None and p_ben_cur is None):
                    break

                time.sleep(1.0)
                cur_mono = time.monotonic()
                dt = max(1e-3, cur_mono - prev_mono)
                sec_idx += 1
                cur_h = read_host_metrics()
                cur_nic = bp._read_iface_stats(outside_if)
                cur_sn = bp._read_softnet()
                cd = bp._cpu_delta_pct(prev_h["cpu"], cur_h["cpu"])
                timeseries.append({
                    "t_s": sec_idx,
                    "n2_cpu_pct": cd["cpu_pct"],
                    "n2_softirq_pct": cd["softirq_pct"],
                    "n2_mem_pct": bp._mem_used_pct(cur_h["mem"]),
                    "ens18_rx_pps": round((cur_nic["rx_packets"] - prev_nic["rx_packets"]) / dt, 1),
                    "ens18_tx_pps": round((cur_nic["tx_packets"] - prev_nic["tx_packets"]) / dt, 1),
                    "ens18_rx_drop_s": cur_nic["rx_dropped"] - prev_nic["rx_dropped"],
                    "softnet_drop_s": cur_sn["dropped"] - prev_sn["dropped"],
                    "nf_conntrack_count": _read_nf_conntrack_count(),
                })
                prev_h, prev_nic, prev_sn, prev_mono = cur_h, cur_nic, cur_sn, cur_mono

                if cur_mono - last_mgmt >= 5.0:
                    mgmt_attempts += 1
                    try:
                        if spec["kind"] == "lapis":
                            st_rep = _ctl_sudo(lapisctl, sock_path, "STATUS")
                            if "health=ready" in st_rep:
                                mgmt_success += 1
                        else:
                            if _probe_host_http_health(HOST_IP, 8080):
                                mgmt_success += 1
                    except Exception:
                        pass
                    last_mgmt = cur_mono

                if cur_mono - last_snap >= snap_every and p_atk.poll() is None:
                    cp_idx += 1
                    cp = record_snap(f"sustain_cp_{cp_idx}", lapisctl, sock_path)
                    if spec["kind"] == "lapis":
                        tcp_mode_checks += 1
                        if "class=tcp mode=ATTACK" in cp["mode_reply"]:
                            tcp_mode_attack += 1
                    last_snap = cur_mono

            atk_out, atk_err = p_atk.communicate(timeout=30)
            (run_dir / "atk-stdout.log").write_text(atk_out or "")
            if atk_err:
                (run_dir / "atk-stderr.log").write_text(atk_err)
            if p_ben_cur is not None:
                b_out, _ = p_ben_cur.communicate(timeout=30)
                (run_dir / f"ben-stdout-s{seg_idx}.log").write_text(b_out or "")
                ben_segments.append((f"sust_s{seg_idx}", r_ben_cur))
            p_ms_sust.communicate(timeout=30)
            p_out_sust.communicate(timeout=30)
            p_disjoint_sust.communicate(timeout=30)
        finally:
            for p in (p_atk, p_ben_cur, p_ms_sust, p_out_sust, p_disjoint_sust):
                if p is not None and p.poll() is None:
                    p.terminate()
            if p_atk.poll() is None:
                runner.run(["ssh", "-o", "BatchMode=yes", "--", node1_ssh,
                            "sudo -n pkill -TERM -f multi_attack_gen.py || true; "
                            "sudo -n pkill -TERM -f '^python3 -m benign --job /tmp/h2v-ben-job-' || true"], timeout=8)

        time.sleep(0.8)
        snap_post_sust = record_snap("post_sustain", lapisctl, sock_path)
        svc_post_sust = _read_svc_echo_counts(env_info)

        # ---- Phase 3: Post-Attack Recovery ----
        p_out_rec = _start_host_outbound_probe(outside_if, "recovery", args.recovery_s, run_dir / "outb_rec.json")
        p_ben_rec, r_ben_rec = _start_node1_benign_segment(
            cfg, runner, run_id, "recovery", max(5, int(args.recovery_s)),
            args.benign_sources, args.benign_scale, seed + 900, env_info, run_dir,
        )
        p_ben_rec.communicate(timeout=max(30, int(args.recovery_s) + 30))
        p_out_rec.communicate(timeout=max(30, int(args.recovery_s) + 20))
        snap_post_rec = record_snap("post_recovery", lapisctl, sock_path)
        lapis_rss_end_kb = _read_proc_rss_kb(getattr(proc, "pid", None)) if proc is not None else None
        run_end_utc = tbl.utc_now_iso()

    # Collect artifacts after engine/baseline detaches cleanly
    with (run_dir / "timeseries.jsonl").open("w") as fh:
        for row in timeseries:
            fh.write(json.dumps(row) + "\n")
    (run_dir / "bpf_snapshots.json").write_text(json.dumps(snapshots, indent=2) + "\n")

    local_atk = run_dir / "attack.json"
    runner.get(node1_ssh, remote_atk_out, local_atk)
    atk_data = json.loads(local_atk.read_text()) if local_atk.exists() else {}

    local_disjoint_sust = run_dir / "disjoint_udp_dns_sust.json"
    disjoint_rows = json.loads(local_disjoint_sust.read_text()) if (runner.get(node1_ssh, remote_disjoint_out, local_disjoint_sust).returncode == 0 and local_disjoint_sust.exists()) else []

    def fetch_benign_ops(seg_pairs):
        ops_all = []
        completed_segs = 0
        for s_label, rpath in seg_pairs:
            lp = run_dir / f"benign_{s_label}.json"
            result = runner.ssh(node1_ssh, ["sudo", "-n", "cat", "--", rpath], timeout=30)
            if result.returncode == 0:
                lp.write_text(result.stdout)
                seg_ops = json.loads(result.stdout).get("operations") or []
                if seg_ops:
                    completed_segs += 1
                for o in seg_ops:
                    o["segment"] = s_label
                    ops_all.append(o)
        return ops_all, completed_segs

    ben_base_ops, _ = fetch_benign_ops([("baseline", r_ben_base)])
    ben_sust_ops, ben_sust_segs_completed = fetch_benign_ops(ben_segments)
    ben_rec_ops, _ = fetch_benign_ops([("recovery", r_ben_rec)])

    l_ms_sust = run_dir / "ms_sust.json"
    runner.get(node1_ssh, remote_ms_sust, l_ms_sust)
    ms_sust_rows = json.loads(l_ms_sust.read_text())

    outb_base_rows = json.loads((run_dir / "outb_base.json").read_text())
    outb_sust_rows = json.loads((run_dir / "outb_sust.json").read_text())
    outb_rec_rows = json.loads((run_dir / "outb_rec.json").read_text())

    # Write raw CSVs
    with (run_dir / "raw_benign_7proto.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["phase", "segment", "kind", "number", "source", "outcome", "latency_ms", "response_bytes", "error"])
        w.writeheader()
        for ph, olist in (("baseline", ben_base_ops), ("sustain", ben_sust_ops), ("recovery", ben_rec_ops)):
            for o in olist:
                w.writerow({
                    "phase": ph, "segment": o.get("segment", ""), "kind": o.get("kind", ""),
                    "number": o.get("number", ""), "source": o.get("source", ""), "outcome": o.get("outcome", ""),
                    "latency_ms": round(float(o.get("latency_ns", 0)) / 1e6, 3) if o.get("outcome") == "success" else "",
                    "response_bytes": o.get("response_bytes", 0), "error": o.get("error", ""),
                })

    tbl._write_raw_csv(run_dir / "raw_multisource_tcp.csv", ms_base_rows + ms_sust_rows)
    with (run_dir / "raw_host_outbound.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["phase", "kind", "seq", "ts_start_utc", "rtt_ms", "ok", "error"])
        w.writeheader()
        for r in outb_base_rows + outb_sust_rows + outb_rec_rows:
            w.writerow(r)

    attack_app_conns = max(0, svc_post_sust["attack_app_conns"] - svc_post_base["attack_app_conns"])
    attack_udp_budget_pkts = max(0, svc_post_sust["attack_udp_pkts"] - svc_post_base["attack_udp_pkts"])
    kernel_udp_drops_sust = max(0, svc_post_sust["kernel_udp_drops"] - svc_post_base["kernel_udp_drops"])

    diff_base = diff_host_snapshots(snap_pre_base, snap_post_base)
    diff_sust = diff_host_snapshots(snap_post_base, snap_post_sust)
    diff_rec = diff_host_snapshots(snap_post_sust, snap_post_rec)

    verdicts_base = _drop_acct_for_engine(diff_base, spec)
    verdicts_sust = _drop_acct_for_engine(diff_sust, spec)
    verdicts_rec = _drop_acct_for_engine(diff_rec, spec)

    # Multi-source TCP summaries
    ms_ver_steady = [r for r in ms_sust_rows if r.get("tx_class") == "verified_steady"]
    ms_fresh = [r for r in ms_sust_rows if r.get("tx_class") == "initial_challenge"]
    ms_rechal = [r for r in ms_sust_rows if r.get("tx_class") == "rechallenge_post_ttl"]
    ms_rechal_ok = [r for r in ms_rechal if r.get("ok")]

    # Non-legit attack mitigation (separating policy drops from kernel overload drops per RFC 9411)
    atk_sent = int(atk_data.get("raw_tx_packets") or 0) + int((atk_data.get("dns") or {}).get("dns_queries_tx") or 0)
    legit_chal_attempts = len(ms_fresh) + len(ms_rechal)
    if spec["kind"] == "lapis" and spec["enforce"]:
        atk_chal_tx_est = max(0, verdicts_sust["challenge_tx_total"] - legit_chal_attempts)
        atk_mit_est = verdicts_sust["policy_drops_total"] + atk_chal_tx_est
    elif spec["kind"] == "baseline" and spec["enforce"]:
        atk_chal_tx_est = 0
        atk_mit_est = verdicts_sust["policy_drops_total"]
    else:
        atk_chal_tx_est = 0
        atk_mit_est = 0
    atk_mit_pct = round(min(100.0, 100.0 * atk_mit_est / max(1, atk_sent)), 4)

    # Linux net_device stats.rx_dropped includes intentional XDP_DROP verdicts; subtract verdicts_sust["drop"]
    # so kernel_overload_drops counts only post-XDP/NIC ring overload, softnet, ListenDrops, and UDP socket drops.
    nic_non_xdp_rx_dropped = max(0, int(diff_sust["nic_delta"]["rx_dropped"]) - int(verdicts_sust["drop"]))
    kernel_overload_drops = (
        nic_non_xdp_rx_dropped
        + int(diff_sust["softnet_delta"]["dropped"])
        + int(diff_sust["snmp_delta"].get("ListenDrops", 0))
        + int(kernel_udp_drops_sust)
    )

    # Grant expiry & re-challenge proof
    renewed_keys = {k: sorted(set(v)) for k, v in exp_ns_history.items() if len(set(v)) >= 2}
    rechal_summary = {
        "grant_ttl_s": args.grant_ttl,
        "renewed_tcp_keys_count": len(renewed_keys),
        "total_bpf_grant_renewals": sum(len(v) - 1 for v in renewed_keys.values()),
        "client_rechallenge_attempted": len(ms_rechal),
        "client_rechallenge_ok": len(ms_rechal_ok),
        "challenge_ok_total": verdicts_sust["challenge_rst_absorbed"],
        "renewed_keys_sample": dict(list(renewed_keys.items())[:20]),
    }
    (run_dir / "rechallenge_events.json").write_text(json.dumps(rechal_summary, indent=2) + "\n")

    all_normal_after_rec = (
        all(f"class={c} mode=NORMAL" in snap_post_rec["mode_reply"] for c in ("arp", "icmp", "tcp", "udp", "dns"))
        if spec["kind"] == "lapis"
        else None
    )
    core_ts = timeseries[1:-1] if len(timeseries) > 4 else timeseries
    build_dir_str = str(build_map[spec["profile"]]) if spec["kind"] == "lapis" else ""
    ben_base_sum = _summarize_benign_ops(ben_base_ops)
    ben_sust_sum = _summarize_benign_ops(ben_sust_ops)
    ben_rec_sum = _summarize_benign_ops(ben_rec_ops)
    sustain_slots = [r["scheduled_ns"] for r in ben_sust_ops if "scheduled_ns" in r]
    if sustain_slots:
        start_slot = min(sustain_slots)
        end_slot = max(sustain_slots) + 1
        interactive = [r for r in ben_sust_ops if r.get("kind") in ("http", "https") and "scheduled_ns" in r]
        ben_sust_sum["interactive_completion"] = benign_completion(interactive, start_slot, end_slot)
    n2_cpu_avg = round(sum(r["n2_cpu_pct"] for r in core_ts) / max(1, len(core_ts)), 2)
    n2_softirq_avg = round(sum(r["n2_softirq_pct"] for r in core_ts) / max(1, len(core_ts)), 2)
    achieved_pps = float(atk_data.get("raw_achieved_pps") or (atk_sent / max(1.0, float(args.seconds))))
    ten_kpps = max(0.01, achieved_pps / 10000.0)
    nic_rx_sust = int(diff_sust["nic_delta"]["rx_packets"])
    xdp_rx_sust = int(verdicts_sust["rx"])
    softnet_per_cpu_sustain = diff_sust.get("softnet_per_cpu_delta") or {}
    n2_mem_drift = round(core_ts[-1]["n2_mem_pct"] - core_ts[0]["n2_mem_pct"], 2) if len(core_ts) >= 2 else 0.0
    lapis_rss_drift_kb = (lapis_rss_end_kb - lapis_rss_start_kb) if (lapis_rss_start_kb is not None and lapis_rss_end_kb is not None) else None
    verified_peak = max((int(s.get("verified_count") or 0) for s in snapshots), default=0)
    telemetry_fidelity = {
        "offered_pps_target": int(args.pps),
        "offered_pps_achieved": round(achieved_pps, 2),
        "offered_pps_compliance_pct": round(100.0 * achieved_pps / args.pps, 2) if args.pps > 0 else None,
        "rx_to_xdp_gap_pkts": max(0, nic_rx_sust - xdp_rx_sust) if spec["kind"] == "lapis" else None,
        "xdp_verdict_residual_pkts": delta_wire(
            xdp_rx_sust, int(verdicts_sust["pass"]),
            sum(int(verdicts_sust[key]) for key in ("drop", "tx", "redirect", "aborted")),
        ) if spec["kind"] == "lapis" else None,
        "Delta_wire": None,  # Host topology has no independent forward observation.
        "cpu_pct_per_10kpps": round(n2_cpu_avg / ten_kpps, 3),
        "softirq_pct_per_10kpps": round(n2_softirq_avg / ten_kpps, 3),
        "rss_max_cpu_share_pct": float(softnet_per_cpu_sustain.get("max_cpu_share_pct") or 0.0),
        "rss_max_cpu_time_squeeze": int(softnet_per_cpu_sustain.get("max_cpu_time_squeeze") or 0),
        "n2_mem_pct_drift": n2_mem_drift,
        "lapis_rss_drift_kb": lapis_rss_drift_kb,
        "verified_map_peak": verified_peak,
        "benign_segments_expected": len(seg_durs),
        "benign_segments_completed": ben_sust_segs_completed,
        "authenticated_generator_miss_pct": ben_sust_sum["authenticated_generator_miss_pct"],
        "unauthenticated_generator_miss_pct": ben_sust_sum["unauthenticated_shared_l2_generator_miss_pct"],
    }

    summary = {
        "run_id": run_id,
        "engine": engine_name,
        "engine_kind": spec["kind"],
        "enforce": spec["enforce"],
        "profile": spec["profile"],
        "build_dir": build_dir_str,
        "repeat": rep_idx,
        "seed": seed,
        "params": {
            "baseline_s": args.baseline_s,
            "seconds": args.seconds,
            "recovery_s": args.recovery_s,
            "grant_ttl_s": args.grant_ttl,
            "pps": args.pps,
            "model": spec["model"],
            "benign_sources": args.benign_sources,
            "verified_peers": args.verified_peers,
            "challenge_peers": args.challenge_peers,
        },
        "timestamps": {
            "run_start_utc": run_start_utc,
            "run_end_utc": run_end_utc,
            "tcp_mode_checks": tcp_mode_checks,
            "tcp_mode_attack_checks": tcp_mode_attack,
            "tcp_attack_mode_ratio": round(tcp_mode_attack / max(1, tcp_mode_checks), 3),
        },
        "generator_sent": {
            "attack_raw_tx_packets": int(atk_data.get("raw_tx_packets") or 0),
            "attack_raw_class_counts_approx": atk_data.get("raw_class_counts_approx") or {},
            "attack_raw_evasion_syn_approx": int(atk_data.get("raw_evasion_syn_approx") or 0),
            "attack_achieved_pps": atk_data.get("raw_achieved_pps"),
            "morph_epochs": atk_data.get("morph_epochs"),
            "ip_rotations": atk_data.get("ip_rotations"),
            "benign_7proto_ops_sustain": len(ben_sust_ops),
            "multisource_tcp_txns_sustain": len(ms_sust_rows),
            "host_outbound_txns_sustain": len(outb_sust_rows),
            "disjoint_udp_dns_txns_sustain": len(disjoint_rows),
        },
        "xdp_hook_received": {
            "sustain_nic_rx_packets": diff_sust["nic_delta"]["rx_packets"],
            "sustain_xdp_rx_total": verdicts_sust["rx"],
            "sustain_nic_tx_packets": diff_sust["nic_delta"]["tx_packets"],
            "sustain_snmp_delta": diff_sust["snmp_delta"],
            "sustain_softnet_delta": diff_sust["softnet_delta"],
            "sustain_softnet_per_cpu_delta": diff_sust.get("softnet_per_cpu_delta"),
            "sustain_kernel_udp_drops": kernel_udp_drops_sust,
        },
        "telemetry_fidelity": telemetry_fidelity,
        "xdp_verdict_breakdown": {
            "baseline_phase": verdicts_base,
            "sustain_phase": verdicts_sust,
            "recovery_phase": verdicts_rec,
        },
        "non_legit_mitigation": {
            "attack_sent_total": atk_sent,
            "policy_drops_total": verdicts_sust["policy_drops_total"],
            "attack_challenges_tx_est": atk_chal_tx_est,
            "attack_mitigated_est": atk_mit_est,
            "attack_mitigation_ratio_pct": atk_mit_pct,
            "kernel_overload_drops": kernel_overload_drops,
            "attack_app_connections_admitted": attack_app_conns,
            "attack_udp_budget_pkts_to_app": attack_udp_budget_pkts,
        },
        "benign_7proto": {
            "baseline": ben_base_sum,
            "sustain": ben_sust_sum,
            "recovery": ben_rec_sum,
        },
        "disjoint_udp_dns": _summarize_disjoint_udp_dns(disjoint_rows),
        "multisource_tcp": {
            "baseline": tbl._summarize_txn_group(ms_base_rows, mark_false_drop=True),
            "sustain_verified_steady": tbl._summarize_txn_group(ms_ver_steady, mark_false_drop=True),
            "sustain_fresh_challenge": tbl._summarize_txn_group(ms_fresh),
            "sustain_rechallenge_post_ttl": tbl._summarize_txn_group(ms_rechal),
            "sustain_cold_completion": latency_p99(
                [r["rtt_ms"] for r in ms_fresh if r.get("ok") and r.get("rtt_ms") is not None],
                len(ms_fresh), 7500),
            "sustain_warm_completion": latency_p99(
                [r["rtt_ms"] for r in ms_ver_steady if r.get("ok") and r.get("rtt_ms") is not None],
                len(ms_ver_steady), 7500),
        },
        "host_outbound": {
            "baseline": _summarize_outbound(outb_base_rows),
            "sustain": _summarize_outbound(outb_sust_rows),
            "recovery": _summarize_outbound(outb_rec_rows),
        },
        "management_probe": {
            "attempts": mgmt_attempts,
            "succeeded": mgmt_success,
            "sr_pct": round(100.0 * mgmt_success / mgmt_attempts, 3) if mgmt_attempts else 100.0,
        },
        "host_resources": {
            "n2_cpu_avg_pct": n2_cpu_avg,
            "n2_softirq_avg_pct": n2_softirq_avg,
            "n2_cpu_peak_pct": max((r["n2_cpu_pct"] for r in core_ts), default=0.0),
            "n2_mem_pct_drift": n2_mem_drift,
            "lapis_rss_start_kb": lapis_rss_start_kb,
            "lapis_rss_end_kb": lapis_rss_end_kb,
            "lapis_rss_drift_kb": lapis_rss_drift_kb,
            "verified_map_peak": verified_peak,
            "tcp_observer_post_sustain": snap_post_sust["tcp_observer_reply"],
            "nf_conntrack_post_sustain": snap_post_sust["nf_conntrack_count"],
        },
        "rechallenge_proof": rechal_summary,
        "recovery_check": {
            "all_classes_normal": all_normal_after_rec,
            "mode_reply": snap_post_rec["mode_reply"],
        },
    }
    thresholds = {
        "min_benign_sr_pct": args.min_benign_sr_pct,
        "min_disjoint_udp_dns_sr_pct": args.min_disjoint_udp_dns_sr_pct,
        "max_auth_gen_miss_pct": args.max_auth_gen_miss_pct,
        "min_offered_pps_compliance_pct": args.min_offered_pps_compliance_pct,
        "max_benign_p99_ratio": args.max_benign_p99_ratio,
        "max_verified_false_drop_pct": args.max_verified_false_drop_pct,
        "max_verified_p99_ms": args.max_verified_p99_ms,
        "min_outbound_sr_pct": args.min_outbound_sr_pct,
        "min_mgmt_sr_pct": args.min_mgmt_sr_pct,
        "min_attack_mitigation_pct": args.min_attack_mitigation_pct,
        "max_attack_app_conns": args.max_attack_app_conns,
        "min_rechallenge_ratio": args.min_rechallenge_ratio,
    }
    summary["thresholds"] = thresholds
    summary["evaluation"] = evaluate_host_2vm_gates(summary, thresholds)
    save(run_dir / "run_summary.json", summary)
    return summary


def _flatten(s: dict) -> dict:
    b7s = s["benign_7proto"]["sustain"]
    return {
        "engine": s.get("engine", s["profile"]),
        "engine_kind": s.get("engine_kind", "lapis"),
        "enforce": s.get("enforce", True),
        "profile": s["profile"],
        "repeat": s["repeat"],
        "seed": s["seed"],
        "status": s["evaluation"]["status"],
        "passed": s["evaluation"]["passed"],
        "auth_7proto_sr_pct": b7s["authenticated_sr_pct"],
        "unauth_l2_sr_pct": b7s.get("unauthenticated_shared_l2_sr_pct", 0.0),
        "disjoint_udp_dns_sr_pct": (s.get("disjoint_udp_dns") or {}).get("sr_pct", 0.0),
        "benign_7proto_sr_pct": b7s["overall_sr_pct"],
        "benign_gen_miss": b7s.get("generator_miss", 0),
        "auth_7proto_p95_ms": b7s["authenticated_latency_ms"]["p95_ms"],
        "ms_verified_false_drop_pct": s["multisource_tcp"]["sustain_verified_steady"]["false_drop_pct"],
        "ms_verified_p99_ms": s["multisource_tcp"]["sustain_verified_steady"]["latency_ms"]["p99_ms"],
        "ms_fresh_sr_pct": s["multisource_tcp"]["sustain_fresh_challenge"]["success_pct"],
        "host_outbound_sr_pct": s["host_outbound"]["sustain"]["sr_pct"],
        "mgmt_sr_pct": s["management_probe"]["sr_pct"],
        "attack_sent": s["non_legit_mitigation"]["attack_sent_total"],
        "evasion_syn_sent": (s.get("generator_sent") or {}).get("attack_raw_evasion_syn_approx", 0),
        "nic_rx": s["xdp_hook_received"]["sustain_nic_rx_packets"],
        "xdp_rx": s["xdp_hook_received"]["sustain_xdp_rx_total"],
        "xdp_pass": s["xdp_verdict_breakdown"]["sustain_phase"]["pass"],
        "xdp_tx": s["xdp_verdict_breakdown"]["sustain_phase"]["tx"],
        "xdp_drop": s["xdp_verdict_breakdown"]["sustain_phase"]["drop"],
        "policy_drops": s["xdp_verdict_breakdown"]["sustain_phase"]["policy_drops_total"],
        "challenge_rst_absorbed": s["xdp_verdict_breakdown"]["sustain_phase"]["challenge_rst_absorbed"],
        "kernel_overload_drops": s["non_legit_mitigation"].get("kernel_overload_drops", 0),
        "attack_mitigation_pct": s["non_legit_mitigation"]["attack_mitigation_ratio_pct"],
        "attack_app_conns": s["non_legit_mitigation"]["attack_app_connections_admitted"],
        "attack_udp_to_app": s["non_legit_mitigation"].get("attack_udp_budget_pkts_to_app", 0),
        "renewed_tcp_keys": s["rechallenge_proof"]["renewed_tcp_keys_count"],
        "client_rechallenge_ok": s["rechallenge_proof"]["client_rechallenge_ok"],
        "challenge_ok_total": s["rechallenge_proof"]["challenge_ok_total"],
        "n2_cpu_avg_pct": s["host_resources"]["n2_cpu_avg_pct"],
        "n2_softirq_avg_pct": s["host_resources"]["n2_softirq_avg_pct"],
        "auth_gen_miss_pct": b7s.get("authenticated_generator_miss_pct", 0.0),
        "offered_pps_compliance_pct": (s.get("telemetry_fidelity") or {}).get("offered_pps_compliance_pct"),
        "rx_to_xdp_gap_pkts": (s.get("telemetry_fidelity") or {}).get("rx_to_xdp_gap_pkts"),
        "cpu_pct_per_10kpps": (s.get("telemetry_fidelity") or {}).get("cpu_pct_per_10kpps"),
        "rss_max_cpu_share_pct": (s.get("telemetry_fidelity") or {}).get("rss_max_cpu_share_pct", 0.0),
        "n2_mem_pct_drift": (s.get("telemetry_fidelity") or {}).get("n2_mem_pct_drift", 0.0),
        "lapis_rss_drift_kb": (s.get("telemetry_fidelity") or {}).get("lapis_rss_drift_kb"),
        "verified_map_peak": (s.get("telemetry_fidelity") or {}).get("verified_map_peak", 0),
        "recovery_normal": s["recovery_check"]["all_classes_normal"],
    }


# Two-sided 95% Student-t critical values by degrees of freedom (df = n - 1) for finite-sample CI.
_T_95_CRIT = {
    1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262, 10: 2.228,
    11: 2.201, 12: 2.179, 13: 2.160, 14: 2.145, 15: 2.131, 16: 2.120, 17: 2.110, 18: 2.101, 19: 2.093, 20: 2.086,
}


def _stat_box(vals):
    v = [float(x) for x in vals if x is not None and math.isfinite(float(x))]
    if not v:
        return None
    n = len(v)
    sd = statistics.stdev(v) if n >= 2 else 0.0
    q25 = tbl.percentile(v, 25.0)
    q75 = tbl.percentile(v, 75.0)
    t_crit = _T_95_CRIT.get(n - 1, 1.96) if n >= 2 else None
    ci95 = round(t_crit * sd / math.sqrt(n), 3) if (t_crit is not None) else None
    return {
        "n": n,
        "mean": round(statistics.mean(v), 3),
        "sd": round(sd, 3),
        "median": round(statistics.median(v), 3),
        "iqr": round(q75 - q25, 3) if (q25 is not None and q75 is not None) else 0.0,
        "ci95_halfwidth": ci95,
        "min": round(min(v), 3),
        "p95": tbl.percentile(v, 95.0),
        "p99": tbl.percentile(v, 99.0),
        "max": round(max(v), 3),
    }


def compute_paired_engine_comparisons(flats_by_eng: dict[str, list[dict]], engines: list[str]) -> list[dict]:
    """Compute matched-seed paired deltas (`target - reference`) across key engine pairs (RFC 9411 / Jain)."""
    pairs = []
    lapis_enfs = [e for e in engines if flats_by_eng.get(e) and flats_by_eng[e][0].get("engine_kind") == "lapis" and flats_by_eng[e][0].get("enforce")]
    for le in lapis_enfs:
        for ref in ("nftables", "none"):
            if ref in flats_by_eng and flats_by_eng[ref]:
                pairs.append((le, ref))
    prod_l = [e for e in lapis_enfs if flats_by_eng[e][0].get("profile") == "production"]
    demo_l = [e for e in lapis_enfs if flats_by_eng[e][0].get("profile") == "demo"]
    if prod_l and demo_l:
        pairs.append((prod_l[0], demo_l[0]))
    if not pairs and len(engines) >= 2:
        pairs.append((engines[1], engines[0]))

    metrics = (
        "auth_7proto_sr_pct", "disjoint_udp_dns_sr_pct", "ms_verified_p99_ms",
        "attack_mitigation_pct", "n2_cpu_avg_pct", "cpu_pct_per_10kpps", "kernel_overload_drops",
    )
    out = []
    seen = set()
    for target, ref in pairs:
        if (target, ref) in seen:
            continue
        seen.add((target, ref))
        t_map = {r["seed"]: r for r in flats_by_eng.get(target, [])}
        r_map = {r["seed"]: r for r in flats_by_eng.get(ref, [])}
        shared = sorted(set(t_map) & set(r_map))
        if not shared:
            continue
        deltas = {}
        for m in metrics:
            diffs = []
            for s in shared:
                tv, rv = t_map[s].get(m), r_map[s].get(m)
                if tv is not None and rv is not None:
                    diffs.append(float(tv) - float(rv))
            box = _stat_box(diffs)
            if box:
                box["pos_seeds"] = sum(1 for d in diffs if d > 0)
                box["zero_seeds"] = sum(1 for d in diffs if d == 0)
                box["neg_seeds"] = sum(1 for d in diffs if d < 0)
                if box["n"] >= 2 and box["sd"] > 0:
                    box["t_stat"] = round(box["mean"] / (box["sd"] / math.sqrt(box["n"])), 3)
                    box["cohens_dz"] = round(box["mean"] / box["sd"], 3)
                else:
                    box["t_stat"] = None
                    box["cohens_dz"] = None
            deltas[m] = box
        out.append({"target": target, "reference": ref, "paired_seeds": shared, "deltas": deltas})
    return out


def build_parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--engines", nargs="+", type=bp.engine_names.normalize_lapis_engine_name,
        choices=HOST_ENGINE_CHOICES, default=None,
                   help="Comparative engines/baselines (e.g. none observe nftables suricata snort3 lapis-demo-r lapis-prod-rf)")
    p.add_argument("--profiles", nargs="+", choices=("demo", "production"), default=["demo", "production"],
                   help="Used when --engines is omitted (backwards-compatible demo vs production comparison)")
    p.add_argument("--demo-build", type=Path, default=ROOT / "build")
    p.add_argument("--production-build", type=Path, default=ROOT / "build-production")
    p.add_argument("--runs", type=int, default=3)
    p.add_argument("--baseline-s", type=float, default=30.0)
    p.add_argument("--seconds", type=float, default=600.0, help="Sustain phase duration (default 600s = 10m)")
    p.add_argument("--recovery-s", type=float, default=30.0)
    p.add_argument("--grant-ttl", type=int, default=30)
    p.add_argument("--pps", type=int, default=60000)
    p.add_argument("--model", default="r")
    p.add_argument("--morph-min-s", type=float, default=5.0)
    p.add_argument("--morph-max-s", type=float, default=10.0)
    p.add_argument("--ip-rot-min-s", type=float, default=0.3)
    p.add_argument("--ip-rot-max-s", type=float, default=1.8)
    p.add_argument("--benign-sources", type=int, default=8)
    p.add_argument("--benign-scale", type=int, default=1)
    p.add_argument("--verified-peers", type=int, default=16)
    p.add_argument("--challenge-peers", type=int, default=32)
    p.add_argument("--verified-cadence-s", type=float, default=2.5)
    p.add_argument("--challenge-concurrency", type=int, default=6)
    p.add_argument("--seed-base", type=int, default=202601)
    p.add_argument("--pairing", choices=("interleaved", "sequential"), default="interleaved")
    p.add_argument("--cooldown-s", type=float, default=3.0)
    p.add_argument("--tcp-cps-rate", type=int, default=80, help="Per-service LAPIS tcp-cps guard in host mode (0=disabled)")
    p.add_argument("--no-evasion", action="store_true", help="Disable RFC 9293 SYN+payload / IPv4-options evasion SYNs in attack stream")
    p.add_argument("--min-benign-sr-pct", type=float, default=99.5)
    p.add_argument("--min-disjoint-udp-dns-sr-pct", type=float, default=95.0)
    p.add_argument("--max-auth-gen-miss-pct", type=float, default=2.0)
    p.add_argument("--min-offered-pps-compliance-pct", type=float, default=75.0)
    p.add_argument("--max-benign-p99-ratio", type=float, default=2.5)
    p.add_argument("--max-verified-false-drop-pct", type=float, default=0.0)
    p.add_argument("--max-verified-p99-ms", type=float, default=50.0)
    p.add_argument("--min-outbound-sr-pct", type=float, default=99.5)
    p.add_argument("--min-mgmt-sr-pct", type=float, default=100.0)
    p.add_argument("--min-attack-mitigation-pct", type=float, default=95.0)
    p.add_argument("--max-attack-app-conns", type=int, default=0)
    p.add_argument("--min-rechallenge-ratio", type=float, default=0.5)
    p.add_argument("--detach-existing", action="store_true")
    p.add_argument("--resume", action="store_true")
    p.add_argument("--out-dir", type=Path, default=None)
    p.add_argument("--isolated-confirmed", action="store_true")
    return p


def _fmt_mean_sd(box: dict | None, suffix: str = "") -> str:
    if not box:
        return "n/a"
    if box.get("n", 0) >= 2:
        med = box.get("median")
        iqr = box.get("iqr")
        ci = box.get("ci95_halfwidth")
        ci_s = f" (95%CI ±{ci})" if ci is not None else ""
        med_s = f"; med={med} [IQR {iqr}]" if (med is not None and iqr is not None) else ""
        return f"{box['mean']}{suffix} ± {box['sd']}{ci_s}{med_s}"
    return f"{box['mean']}{suffix}"


def _render_md(report: dict) -> str:
    p = report["params"]
    inv = report.get("environment_inventory") or {}
    lines = [
        "# LAPIS 2-VM Host-Based Comparative Benchmark",
        "",
        f"- **Topology**: `Node 1 (external generator) -> Node 2 (--host {p['outside_if']}, {HOST_IP})`",
        f"- **Engines**: `{', '.join(p.get('engines') or list(report['profiles'].keys()))}`",
        f"- **Overall Verdict**: **{report['overall_status']}**",
        f"- **Phases**: `baseline={p['baseline_s']}s -> sustain={p['seconds']}s -> recovery={p['recovery_s']}s`",
        f"- **Controlled Params**: `grant_ttl={p['grant_ttl']}s`, `pps={p['pps']}`, `model={p['model']}`, `runs={p['runs']}`, `pairing={p['pairing']}`",
        f"- **Host Inventory (RFC 9411 §4)**: `kernel={inv.get('kernel', '?')}`, `cpus={inv.get('cpus', '?')}`, `nic={inv.get('nic_driver', '?')} (rxq={inv.get('rx_channels', '?')})`, `git={inv.get('git_commit', '?')}`",
        "",
        "## 1. Per-Run Results",
        "",
        "| Engine | Run | Seed | Status | Auth SR% | Disjoint UDP/DNS% | Shared-/24 Unauth% | Auth GenMiss% | MS FalseDrop% | MS Ver P99 (ms) | Outb SR% | Mgmt SR% | Atk Sent (EvasionSYN) | Mit Ratio% | Policy Drops | Kernel Overload Drops | Atk App Conns | Atk UDP->App | CPU% / Softirq% | Recovery |",
        "|---|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|---:|---|---|",
    ]
    for eng, agg in report["profiles"].items():
        for f in agg["per_run"]:
            lines.append(
                f"| `{eng}` | {f['repeat']} | {f['seed']} | **{f['status']}** | "
                f"{f['auth_7proto_sr_pct']}% | {f.get('disjoint_udp_dns_sr_pct', 0.0)}% | {f['unauth_l2_sr_pct']}% | {f.get('auth_gen_miss_pct', 0.0)}% | "
                f"{f['ms_verified_false_drop_pct']}% | {f['ms_verified_p99_ms']} | "
                f"{f['host_outbound_sr_pct']}% | {f['mgmt_sr_pct']}% | {f['attack_sent']} ({f.get('evasion_syn_sent', 0)}) | "
                f"{f['attack_mitigation_pct']}% | {f['policy_drops']} | {f['kernel_overload_drops']} | "
                f"{f['attack_app_conns']} | {f['attack_udp_to_app']} | "
                f"{f['n2_cpu_avg_pct']}% / {f['n2_softirq_avg_pct']}% | {f['recovery_normal']} |"
            )
    if p["runs"] >= 2:
        lines.extend([
            "",
            "## 2. Aggregate Per Engine (Mean ± SD, 95% CI, Median [IQR])",
            "",
            "| Engine | Passed | Auth SR% | Disjoint UDP/DNS% | MS Ver P99 (ms) | Mit Ratio% | CPU%/10kpps | Kernel Overload Drops | CPU Avg% | Softirq Avg% |",
            "|---|---|---|---|---|---|---|---|---|---|",
        ])
        for eng, agg in report["profiles"].items():
            st = agg["stats"]
            lines.append(
                f"| `{eng}` | {agg['runs_passed']}/{agg['runs']} | "
                f"{_fmt_mean_sd(st.get('auth_7proto_sr_pct'), '%')} | "
                f"{_fmt_mean_sd(st.get('disjoint_udp_dns_sr_pct'), '%')} | "
                f"{_fmt_mean_sd(st.get('ms_verified_p99_ms'))} | "
                f"{_fmt_mean_sd(st.get('attack_mitigation_pct'), '%')} | "
                f"{_fmt_mean_sd(st.get('cpu_pct_per_10kpps'))} | "
                f"{_fmt_mean_sd(st.get('kernel_overload_drops'))} | "
                f"{_fmt_mean_sd(st.get('n2_cpu_avg_pct'), '%')} | "
                f"{_fmt_mean_sd(st.get('n2_softirq_avg_pct'), '%')} |"
            )
    if report.get("paired_comparisons"):
        lines.extend([
            "",
            "## 3. Paired Matched-Seed Comparisons (`target - reference`)",
            "",
            "| Pair (`target - ref`) | Seeds | Mit Ratio% Δ | CPU Avg% Δ | CPU%/10kpps Δ | MS Ver P99 ms Δ | Kernel Overload Δ |",
            "|---|---|---|---|---|---|---|",
        ])
        for pc in report["paired_comparisons"]:
            d = pc["deltas"]
            def _format_paired_delta(m, sfx=""):
                b = d.get(m)
                if not b:
                    return "n/a"
                ci_s = f", CI95 ±{b['ci95_halfwidth']}" if b.get("ci95_halfwidth") is not None else ""
                dz_s = f", t={b['t_stat']:+.2f}, dz={b['cohens_dz']:+.2f}" if b.get("cohens_dz") is not None else ""
                return f"{b['mean']:+.3f}{sfx} (med={b['median']:+.3f}{ci_s}{dz_s}, +/0/-={b['pos_seeds']}/{b['zero_seeds']}/{b['neg_seeds']})"
            lines.append(
                f"| `{pc['target']} - {pc['reference']}` | {len(pc['paired_seeds'])} | "
                f"{_format_paired_delta('attack_mitigation_pct', '%')} | {_format_paired_delta('n2_cpu_avg_pct', '%')} | "
                f"{_format_paired_delta('cpu_pct_per_10kpps')} | {_format_paired_delta('ms_verified_p99_ms')} | {_format_paired_delta('kernel_overload_drops')} |"
            )
    lines.extend([
        "",
        "## 4. Telemetry Fidelity & Sampling Diagnostics",
        "",
        "| Engine | Run | PPS Compliance% | RX->XDP Gap (pkts) | RSS Max CPU Share% | Auth GenMiss% | Unauth GenMiss (cnt) | CPU%/10kpps | HostMem Drift% | ProcRSS Drift (KB) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ])
    for eng, agg in report["profiles"].items():
        for f in agg["per_run"]:
            pps_c = f"{f['offered_pps_compliance_pct']}%" if f.get("offered_pps_compliance_pct") is not None else "n/a"
            rxg = str(f["rx_to_xdp_gap_pkts"]) if f.get("rx_to_xdp_gap_pkts") is not None else "n/a"
            rssd = str(f["lapis_rss_drift_kb"]) if f.get("lapis_rss_drift_kb") is not None else "n/a"
            lines.append(
                f"| `{eng}` | {f['repeat']} | {pps_c} | {rxg} | {f.get('rss_max_cpu_share_pct', 0.0)}% | "
                f"{f.get('auth_gen_miss_pct', 0.0)}% | {f.get('benign_gen_miss', 0)} | {f.get('cpu_pct_per_10kpps', 'n/a')} | "
                f"{f.get('n2_mem_pct_drift', 0.0):+.2f}% | {rssd} |"
            )
    return "\n".join(lines) + "\n"


def _write_comparison_outputs(out_dir: Path, cfg: dict, args: argparse.Namespace,
                              by_eng: dict[str, list[dict]], engines: list[str] | None = None) -> tuple[dict, bool]:
    """Aggregate completed runs per engine/profile and persist JSON/CSV/Markdown comparison outputs."""
    agg = {}
    evals = {}
    flats_all = []
    flats_by_eng = {}
    for eng, runs in by_eng.items():
        if not runs:
            continue
        flats = [_flatten(r) for r in runs]
        flats_by_eng[eng] = flats
        flats_all.extend(flats)
        stats = {
            k: _stat_box([f[k] for f in flats])
            for k in (
                "auth_7proto_sr_pct", "unauth_l2_sr_pct", "disjoint_udp_dns_sr_pct", "benign_7proto_sr_pct", "benign_gen_miss",
                "auth_gen_miss_pct", "offered_pps_compliance_pct", "rx_to_xdp_gap_pkts", "cpu_pct_per_10kpps", "rss_max_cpu_share_pct",
                "auth_7proto_p95_ms", "ms_verified_false_drop_pct", "ms_verified_p99_ms", "ms_fresh_sr_pct",
                "host_outbound_sr_pct", "mgmt_sr_pct", "attack_sent", "evasion_syn_sent", "nic_rx", "xdp_rx", "xdp_pass",
                "xdp_tx", "xdp_drop", "policy_drops", "challenge_rst_absorbed", "kernel_overload_drops",
                "attack_mitigation_pct", "attack_app_conns", "attack_udp_to_app",
                "renewed_tcp_keys", "client_rechallenge_ok", "challenge_ok_total",
                "n2_cpu_avg_pct", "n2_softirq_avg_pct",
            )
        }
        all_ok = all(f["passed"] for f in flats)
        agg[eng] = {"runs": len(runs), "runs_passed": sum(1 for f in flats if f["passed"]), "stats": stats, "per_run": flats}
        evals[eng] = {"status": "LULUS" if all_ok else "GAGAL", "passed": all_ok}

    lapis_enforce_evals = [
        evals[eng]["passed"]
        for eng, runs in by_eng.items()
        if runs and eng in evals and runs[0].get("engine_kind", "lapis") == "lapis" and runs[0].get("enforce", True)
    ]
    overall_ok = bool(evals) and (all(lapis_enforce_evals) if lapis_enforce_evals else all(e["passed"] for e in evals.values()))
    eng_order = engines or list(by_eng.keys())
    paired = compute_paired_engine_comparisons(flats_by_eng, eng_order)
    report = {
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "overall_status": "LULUS" if overall_ok else "GAGAL",
        "overall_passed": overall_ok,
        "environment_inventory": _collect_host_inventory(cfg["outside"]),
        "params": {
            "outside_if": cfg["outside"], "baseline_s": args.baseline_s, "seconds": args.seconds,
            "recovery_s": args.recovery_s, "grant_ttl": args.grant_ttl, "pps": args.pps,
            "model": args.model, "runs": args.runs, "pairing": args.pairing,
            "seed_base": args.seed_base, "engines": eng_order,
        },
        "profiles": agg,
        "profile_evaluations": evals,
        "paired_comparisons": paired,
    }
    save(out_dir / "comparison_report.json", report)
    if flats_all:
        with (out_dir / "all_runs_summary.csv").open("w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(flats_all[0].keys()))
            w.writeheader()
            for r in flats_all:
                w.writerow(r)
    (out_dir / "comparison_report.md").write_text(_render_md(report))
    return report, overall_ok


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if not args.isolated_confirmed:
        raise SystemExit("Refusing to run on 2-VM testbed without --isolated-confirmed")
    if os.geteuid() == 0:
        raise SystemExit("Run as a normal unprivileged user with passwordless sudo, not `sudo python3`.")
    if subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode != 0:
        raise SystemExit("Passwordless sudo (`sudo -n true`) is required.")

    lock_fd = os.open("/tmp/lapis_testbed.lock", os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    lock_f = os.fdopen(lock_fd, "a")
    try:
        try:
            fcntl.flock(lock_f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit("Another benchmark is already running on the testbed.")

        cfg = lc.validate_cfg({
            "node1": env.get_env("LAPIS_NODE1_SSH"),
            "node3": env.get_env("LAPIS_NODE3_SSH"),
            "node1_iface": env.get_env("LAPIS_NODE1_IFACE"),
            "outside": env.get_env("LAPIS_NODE2_OUTSIDE_IF"),
            "inside": env.get_env("LAPIS_NODE2_INSIDE_IF"),
            "dst_mac": env.get_env("LAPIS_NODE2_OUTSIDE_MAC"),
            "remote_dir": env.get_env("LAPIS_REMOTE_DIR"),
            "lapis_obj": env.get_env("LAPIS_OBJ"),
            "lapis_run": env.get_env("LAPIS_RUN_BIN"),
            "node3_state": env.get_env("LAPIS_NODE3_STATE", "/run/lapis-node3.json"),
        })
        engines = list(args.engines) if args.engines else list(args.profiles)
        specs = {e: resolve_engine_spec(e, default_model=args.model) for e in engines}
        build_map = {
            "demo": args.demo_build.resolve(),
            "production": args.production_build.resolve(),
            "v5": args.demo_build.resolve(),
        }
        needed_profiles = {sp["profile"] for sp in specs.values() if sp["kind"] == "lapis"}
        for p in needed_profiles:
            for fn in ("lapis_run", "lapis.bpf.o", "lapisctl"):
                if not (build_map[p] / fn).is_file():
                    raise SystemExit(f"Missing {build_map[p] / fn}")
        tools = baselines.detect_tools()
        for sp in specs.values():
            b = sp.get("baseline")
            if b in ("nftables", "suricata", "snort3"):
                tool_key = "nft" if b == "nftables" else b
                if not (tools.get(tool_key) or {}).get("installed"):
                    raise SystemExit(f"Baseline engine {b!r} requires `{tool_key}` installed on Node 2")

        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out_dir = (args.out_dir or (ROOT / "experiments/results" / f"host_2vm_compare_{stamp}")).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)

        if args.pairing == "interleaved":
            schedule = [(e, r, args.seed_base + r - 1) for r in range(1, args.runs + 1) for e in engines]
        else:
            schedule = [(e, r, args.seed_base + r - 1) for e in engines for r in range(1, args.runs + 1)]

        by_eng: dict[str, list[dict]] = {e: [] for e in engines}
        with tempfile.TemporaryDirectory(prefix="lapis-host-2vm-") as tmp:
            with _host_2vm_environment(cfg, Path(tmp), args.detach_existing, build_map["demo"]) as env_info:
                for idx, (eng, rep, seed) in enumerate(schedule):
                    rdir = out_dir / eng / f"run_{rep}"
                    sum_file = rdir / "run_summary.json"
                    if args.resume and sum_file.is_file():
                        s = json.loads(sum_file.read_text())
                    else:
                        print(f"[{idx + 1}/{len(schedule)}] Host-2VM engine={eng} repeat={rep}/{args.runs} seed={seed}...", flush=True)
                        s = run_one_2vm(cfg, eng, specs[eng], build_map, rep, seed, args, rdir, env_info)
                    by_eng[eng].append(s)
                    _write_comparison_outputs(out_dir, cfg, args, by_eng, engines=engines)
                    print(
                        f"  -> status={s['evaluation']['status']} auth_sr={s['benign_7proto']['sustain']['authenticated_sr_pct']}% "
                        f"ms_fd={s['multisource_tcp']['sustain_verified_steady']['false_drop_pct']}% "
                        f"outb_sr={s['host_outbound']['sustain']['sr_pct']}% "
                        f"mit={s['non_legit_mitigation']['attack_mitigation_ratio_pct']}% "
                        f"app_conns={s['non_legit_mitigation']['attack_app_connections_admitted']} "
                        f"ovl_drop={s['non_legit_mitigation']['kernel_overload_drops']}",
                        flush=True,
                    )
                    if idx + 1 < len(schedule) and args.cooldown_s > 0:
                        time.sleep(args.cooldown_s)

        report, overall_ok = _write_comparison_outputs(out_dir, cfg, args, by_eng, engines=engines)
        print(f"\nHost-2VM Comparison complete: overall_status={report['overall_status']} -> {out_dir}", flush=True)
        return 0 if overall_ok else 1
    finally:
        lock_f.close()


if __name__ == "__main__":
    sys.exit(main())

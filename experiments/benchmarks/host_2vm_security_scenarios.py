#!/usr/bin/env python3
"""Targeted 2-VM Host-based adversarial & protocol compliance scenarios.

Tests three threat regimes on the real Node 1 -> Node 2 (`--host ens18`) link:
  1. `syn_evasion_tfo`: SYN+payload (RFC 9293 §3.4) & SYN+IPv4-NOP-options (IHL=24) evasion floods
     alongside legitimate TCP connections (RFC 7413 TFO-compatible / standard handshake peers).
  2. `cgnat_post_auth_containment`: Real 3-way handshake bot launching post-verification SYN/connection floods
     against `SET tcp-cps` & verified-SYN bounds, plus RFC 6269 disjoint-/24 vs shared-/24 CGNAT UDP/DNS.
  3. `ipv6_extension_nd_guard`: IPv6 L3/L4 flood (oversized extension headers RFC 8200 / RFC 7112, ND hop<255 spoof,
     and IPv6 UDP flood) with concurrent benign IPv6 traffic validating default-on `F_IPV6_GUARD_L4`.
"""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import shlex
import socket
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
import lapis_controller as lc  # noqa: E402
from labutil import save  # noqa: E402
from experiments.benchmarks import baselines, compare_host_2vm as ch2, engine_names  # noqa: E402
import target_bench_live as tbl  # noqa: E402

ALL_SCENARIOS = ("syn_evasion_tfo", "cgnat_post_auth_containment", "ipv6_extension_nd_guard")
HOST_V6_IP = "fd00:20::2"
NODE1_V6_IP = "fd00:20::100"
NODE1_V6_ATK = "fd00:20::200"


def _ssh_py(node1_ssh: str, code: str, timeout: int = 90) -> dict:
    res = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "--", node1_ssh, f"sudo -n python3 -c {shlex.quote(code)}"],
        capture_output=True, text=True, timeout=timeout,
    )
    if res.returncode != 0:
        raise RuntimeError(f"Node 1 scenario script failed (rc={res.returncode}): {res.stderr.strip() or res.stdout.strip()}")
    lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
    return json.loads(lines[-1]) if lines else {}


@contextmanager
def _ipv6_2vm_addresses(cfg: dict):
    """Ephemerally assign ULA fd00:20::/64 on Node 2 outside_if and Node 1 iface for IPv6 guard live testing."""
    outside_if = cfg["outside"]
    n1_if = shlex.quote(cfg["node1_iface"])
    node1_ssh = cfg["node1"]
    try:
        subprocess.run(["sudo", "-n", "ip", "-6", "addr", "replace", f"{HOST_V6_IP}/64", "dev", outside_if, "nodad"],
                       check=True, capture_output=True, timeout=8)
        res = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "--", node1_ssh,
             f"sudo -n ip -6 addr replace {NODE1_V6_IP}/64 dev {n1_if} nodad && "
             f"sudo -n ip -6 addr replace {NODE1_V6_ATK}/64 dev {n1_if} nodad"],
            capture_output=True, text=True, timeout=10,
        )
        if res.returncode != 0:
            raise RuntimeError(f"Failed to configure Node 1 IPv6 addresses: {res.stderr}")
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            chk = subprocess.run(["ip", "-6", "addr", "show", "dev", outside_if], capture_output=True, text=True, timeout=5)
            if HOST_V6_IP in chk.stdout and "tentative" not in chk.stdout:
                break
            time.sleep(0.1)
        time.sleep(0.2)
        yield
    finally:
        subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "--", node1_ssh,
             f"sudo -n ip -6 addr del {NODE1_V6_IP}/64 dev {n1_if} 2>/dev/null || true; "
             f"sudo -n ip -6 addr del {NODE1_V6_ATK}/64 dev {n1_if} 2>/dev/null || true"],
            capture_output=True, timeout=10,
        )
        subprocess.run(["sudo", "-n", "ip", "-6", "addr", "del", f"{HOST_V6_IP}/64", "dev", outside_if],
                       capture_output=True, timeout=8)


def _start_host_v6_udp_echo(bind_ip: str = HOST_V6_IP, port: int = 19003) -> subprocess.Popen:
    code = f"""
import signal, socket
running = True
def stop_h(_s, _f):
    global running
    running = False
signal.signal(signal.SIGTERM, stop_h)
signal.signal(signal.SIGINT, stop_h)
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.settimeout(0.2)
s.bind(({bind_ip!r}, {port}))
print("ready", flush=True)
while running:
    try:
        data, addr = s.recvfrom(2048)
        s.sendto(data, addr)
    except TimeoutError:
        pass
    except OSError:
        break
s.close()
"""
    p = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if p.stdout.readline().strip() != "ready":
        err = p.stderr.read() if p.stderr else ""
        raise RuntimeError(f"IPv6 echo server failed to start: {err}")
    return p


def evaluate_security_scenario_gates(scenario: str, metrics: dict, spec: dict) -> dict:
    """Evaluate pass/fail gates for one targeted security scenario."""
    is_lapis_enforce = (spec["kind"] == "lapis") and bool(spec["enforce"])
    gates = []
    if scenario == "syn_evasion_tfo":
        gates.extend([
            {"name": "legit_tfo_peer_sr", "applicable": True,
             "actual": metrics["legit_peer_sr_pct"], "threshold": ">= 95.0%",
             "passed": metrics["legit_peer_sr_pct"] >= 95.0},
            {"name": "tfo_cookie_data_acknowledged", "applicable": True,
             "actual": metrics.get("tfo_cookie_syn_data_acked", 0),
             "threshold": ">= 1 successful transaction with cookie-required SYN data",
             "passed": metrics.get("tfo_cookie_syn_data_acked", 0) >= 1},
            {"name": "evasion_attack_conns_zero", "applicable": True,
             "actual": metrics["attack_app_connections_admitted"], "threshold": "== 0",
             "passed": metrics["attack_app_connections_admitted"] == 0},
            {"name": "evasion_syn_challenged_and_mitigated", "applicable": is_lapis_enforce,
             "actual": {"mitigation_pct": metrics["mitigation_pct"], "challenge_tx": metrics["challenge_tx_delta"]},
             "threshold": "mitigation >= 90% and challenge_tx >= 100",
             "passed": metrics["mitigation_pct"] >= 90.0 and metrics["challenge_tx_delta"] >= 100},
        ])
    elif scenario == "cgnat_post_auth_containment":
        gates.extend([
            {"name": "alice_verified_0pct_false_drop", "applicable": True,
             "actual": metrics["alice_false_drop_pct"], "threshold": "== 0.0%",
             "passed": metrics["alice_false_drop_pct"] <= 0.0},
            {"name": "disjoint_24_udp_dns_protected", "applicable": True,
             "actual": metrics["disjoint_udp_dns_sr_pct"], "threshold": ">= 95.0%",
             "passed": metrics["disjoint_udp_dns_sr_pct"] >= 95.0},
            {"name": "cgnat_shared_24_legitimate_sr", "applicable": True,
             "actual": metrics.get("cgnat_shared_24_sr_pct"), "threshold": ">= 95.0%",
             "passed": metrics.get("cgnat_shared_24_sr_pct", 0) >= 95.0},
            {"name": "postverif_bot_contained", "applicable": is_lapis_enforce,
             "actual": {"bot_success_pct": metrics["bot_success_pct"], "bot_l1_cps_drops": metrics["bot_containment_drops"]},
             "threshold": "bot_success_pct <= 25.0% and bot_containment_drops >= 300",
             "passed": metrics["bot_success_pct"] <= 25.0 and metrics["bot_containment_drops"] >= 300},
        ])
    elif scenario == "ipv6_extension_nd_guard":
        sent = metrics.get("atk_udp_tx", 0)
        drops = metrics.get("drop_v6_l4", 0)
        ratio = (drops / sent) if sent > 0 else None
        gates.extend([
            {"name": "benign_ipv6_sr", "applicable": True,
             "actual": metrics["benign_v6_sr_pct"], "threshold": ">= 90.0%",
             "passed": metrics["benign_v6_sr_pct"] >= 90.0},
            {"name": "ipv6_default_guard_drops_ext_spoof_frag", "applicable": is_lapis_enforce,
             "actual": {"drop_ipv6_ext": metrics["drop_ipv6_ext"], "drop_spoof": metrics["drop_v6_spoof"], "drop_frag": metrics["drop_v6_frag"]},
             "threshold": "drop_ipv6_ext >= 100 and drop_spoof >= 50 and drop_frag >= 500",
             "passed": metrics["drop_ipv6_ext"] >= 100 and metrics["drop_v6_spoof"] >= 50 and metrics["drop_v6_frag"] >= 500},
            {"name": "ipv6_udp_aggregate_drop_ratio", "applicable": is_lapis_enforce,
             "actual": ratio, "threshold": "90.0% to 100.0% of emitted UDP packets",
             "passed": ratio is not None and 0.90 <= ratio <= 1.0},
        ])
    passed = all(g["passed"] for g in gates if g.get("applicable", True))
    return {"status": "LULUS" if passed else "GAGAL", "passed": passed, "gates": gates}


def _run_syn_evasion_tfo(cfg: dict, engine_name: str, spec: dict, build_map: dict[str, Path],
                         args: argparse.Namespace, run_dir: Path, env_info: dict, runner: lc.Runner) -> dict:
    outside_if = cfg["outside"]
    node1_ssh = cfg["node1"]
    pin_dir = Path(f"/sys/fs/bpf/lapis/sec_syn_evasion_{engine_name}")
    subprocess.run(["sudo", "-n", "pkill", "-USR2", "-f", "node3_service.py"], capture_output=True, timeout=5)
    if env_info.get("echo_proc") and env_info["echo_proc"].poll() is None:
        env_info["echo_proc"].send_signal(12)  # SIGUSR2
    time.sleep(0.5)

    with ch2._activate_engine_host(spec, build_map, run_dir, outside_if, args.grant_ttl, pin_dir, runner) as (_p, _l, sock, lctl):
        snap_before = ch2._snapshot_host_state(spec, pin_dir, outside_if, lctl, sock, "before", run_dir=run_dir)
        svc_before = ch2._read_svc_echo_counts(env_info)

        # Attack: 50/50 SYN+16B payload & SYN+4B IPv4 NOP options (IHL=24) from attack pool, plus real legit peers
        n1_code = f"""
import concurrent.futures, json, socket, struct, time
from pathlib import Path

IFACE = {cfg['node1_iface']!r}
DST_MAC = bytes.fromhex({cfg['dst_mac']!r}.replace(":", ""))
SRC_MAC = bytes.fromhex(Path(f"/sys/class/net/{{IFACE}}/address").read_text().strip().replace(":", ""))
DST_IP = {ch2.HOST_IP!r}
ECHO_PORT = {ch2.ECHO_PORT}
DUR_S = {float(args.duration_s)}
tfo_flags = int(Path("/proc/sys/net/ipv4/tcp_fastopen").read_text())

def csum(b):
    if len(b) & 1:
        b = b + b"\\x00"
    s = 0
    for i in range(0, len(b), 2):
        s += (b[i] << 8) + b[i + 1]
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff

def build_evasion_syn(kind, src_ip, sport, seq):
    opts = b"\\x01\\x01\\x01\\x01" if kind == "opts" else b""
    pl = b"EVADE_SYN_DATA16" if kind == "payload" else b""
    ihl = 5 + (len(opts) // 4)
    ip = bytearray(struct.pack("!BBHHHBBH4s4s", 0x40 | ihl, 0, ihl * 4 + 20 + len(pl), seq & 0xffff, 0x4000, 64, 6, 0,
                               socket.inet_aton(src_ip), socket.inet_aton(DST_IP)))
    ip.extend(opts)
    struct.pack_into("!H", ip, 10, csum(bytes(ip)))
    tcp = bytearray(struct.pack("!HHIIBBHHH", sport, ECHO_PORT, 0x10000000 + seq, 0, 5 << 4, 0x02, 65535, 0, 0) + pl)
    pseudo = ip[12:20] + struct.pack("!BBH", 0, 6, len(tcp))
    struct.pack_into("!H", tcp, 16, csum(pseudo + bytes(tcp)))
    return DST_MAC + SRC_MAC + b"\\x08\\x00" + bytes(ip) + bytes(tcp)

raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
raw.bind((IFACE, 0))
t_end = time.monotonic() + DUR_S
ev_payload_tx = 0
ev_opts_tx = 0
legit_ok = 0
legit_fail = 0

legit_tfo_acked = 0
def legit_loop():
    global legit_tfo_acked
    global legit_ok, legit_fail
    ips = ["198.21.50.10", "198.21.50.11", "198.21.50.12", "198.21.50.13"]
    i = 0
    while time.monotonic() < t_end:
        ip = ips[i % len(ips)]
        i += 1
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(2.5)
                s.setsockopt(socket.SOL_TCP, getattr(socket, "TCP_FASTOPEN_CONNECT", 30), 1)
                s.bind((ip, 0))
                s.connect((DST_IP, ECHO_PORT))
                msg = f"tfo-{{i}}".encode()
                s.sendall(msg)
                if s.recv(64) == msg:
                    tcp_info = s.getsockopt(socket.SOL_TCP, socket.TCP_INFO, 8)
                    legit_tfo_acked += bool(tcp_info[5] & 32)  # TCPI_OPT_SYN_DATA
                    legit_ok += 1
                else:
                    legit_fail += 1
        except Exception:
            legit_fail += 1
        time.sleep(0.15)

with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
    fut = ex.submit(legit_loop)
    seq = 1
    atk_ips = [f"192.168.10.{{i}}" for i in list(range(10, 60)) + list(range(120, 230))]
    pkts_payload = [build_evasion_syn("payload", atk_ips[k % len(atk_ips)], 20000 + k, k + 1) for k in range(512)]
    pkts_opts = [build_evasion_syn("opts", atk_ips[k % len(atk_ips)], 30000 + k, k + 1) for k in range(512)]
    while time.monotonic() < t_end:
        for batch_idx in range(64):
            raw.send(pkts_payload[(seq + batch_idx) & 511])
            raw.send(pkts_opts[(seq + batch_idx) & 511])
            ev_payload_tx += 1
            ev_opts_tx += 1
        seq += 64
        time.sleep(0.008)
    fut.result()
raw.close()
print(json.dumps({{"ev_payload_tx": ev_payload_tx, "ev_opts_tx": ev_opts_tx, "legit_ok": legit_ok,
                   "legit_fail": legit_fail, "tfo_acked": legit_tfo_acked, "tfo_flags": tfo_flags}}))
"""
        client_stats = _ssh_py(node1_ssh, n1_code, timeout=int(args.duration_s + 45))
        time.sleep(1.5)  # allow SYN-ACK / conntrack tails on none/nftables to subside before next scenario
        snap_after = ch2._snapshot_host_state(spec, pin_dir, outside_if, lctl, sock, "after", run_dir=run_dir)
        svc_after = ch2._read_svc_echo_counts(env_info)

    d_snap = ch2.diff_host_snapshots(snap_before, snap_after)
    acct = ch2._drop_acct_for_engine(d_snap, spec)
    atk_sent = int(client_stats["ev_payload_tx"]) + int(client_stats["ev_opts_tx"])
    mit_est = acct["policy_drops_total"] + max(0, acct["challenge_tx_total"] - int(client_stats["legit_ok"]))
    if spec["kind"] == "lapis" and not spec["enforce"]:
        mit_est = 0
    legit_tot = int(client_stats["legit_ok"]) + int(client_stats["legit_fail"])
    client_tfo = int(client_stats["tfo_flags"])
    server_tfo = int(Path("/proc/sys/net/ipv4/tcp_fastopen").read_text())
    requires_cookie = (client_tfo & 5) == 1 and (server_tfo & 0x202) == 2
    metrics = {
        "evasion_syns_sent": atk_sent,
        "ev_payload_tx": int(client_stats["ev_payload_tx"]),
        "ev_opts_tx": int(client_stats["ev_opts_tx"]),
        "legit_attempted": legit_tot,
        "legit_succeeded": int(client_stats["legit_ok"]),
        "tfo_cookie_syn_data_acked": int(client_stats["tfo_acked"]) if requires_cookie else 0,
        "tfo_client_flags": client_tfo,
        "tfo_server_flags": server_tfo,
        "legit_peer_sr_pct": round(100.0 * int(client_stats["legit_ok"]) / max(1, legit_tot), 3),
        "attack_app_connections_admitted": max(0, svc_after["attack_app_conns"] - svc_before["attack_app_conns"]),
        "policy_drops_total": acct["policy_drops_total"],
        "challenge_tx_delta": acct["challenge_tx_total"],
        "mitigation_pct": round(min(100.0, 100.0 * mit_est / max(1, atk_sent)), 3),
    }
    return {"scenario": "syn_evasion_tfo", "engine": engine_name, "metrics": metrics,
            "evaluation": evaluate_security_scenario_gates("syn_evasion_tfo", metrics, spec)}


def _run_cgnat_post_auth_containment(cfg: dict, engine_name: str, spec: dict, build_map: dict[str, Path],
                                      args: argparse.Namespace, run_dir: Path, env_info: dict, runner: lc.Runner) -> dict:
    outside_if = cfg["outside"]
    node1_ssh = cfg["node1"]
    n1_if = shlex.quote(cfg["node1_iface"])
    pin_dir = Path(f"/sys/fs/bpf/lapis/sec_cgnat_{engine_name}")
    subprocess.run(["sudo", "-n", "pkill", "-USR2", "-f", "node3_service.py"], capture_output=True, timeout=5)
    if env_info.get("echo_proc") and env_info["echo_proc"].poll() is None:
        env_info["echo_proc"].send_signal(12)
    subprocess.run(["sudo", "-n", "ip", "neigh", "flush", "dev", outside_if], capture_output=True, timeout=5)
    subprocess.run(["ssh", "-o", "BatchMode=yes", "--", node1_ssh,
                    f"sudo -n ip neigh flush dev {n1_if} 2>/dev/null || true; "
                    f"sudo -n ip addr replace 192.168.10.250/24 dev {n1_if}"], capture_output=True, timeout=8)
    time.sleep(0.5)

    try:
        with ch2._activate_engine_host(spec, build_map, run_dir, outside_if, args.grant_ttl, pin_dir, runner, tcp_cps_rate=80) as (_p, _l, sock, lctl):
            snap_before = ch2._snapshot_host_state(spec, pin_dir, outside_if, lctl, sock, "before", run_dir=run_dir)
            svc_before = ch2._read_svc_echo_counts(env_info)

            n1_code = f"""
import concurrent.futures, json, socket, threading, time

HOST = {ch2.HOST_IP!r}
ECHO_PORT = {ch2.ECHO_PORT}
DUR_S = {float(args.duration_s)}

ALICE = "198.20.10.10"
BOT = "192.168.10.250"
DISJOINT_UDP = "198.22.10.10"
CGNAT_GOOD = "198.22.50.11"
CGNAT_NOISY = tuple(f"198.22.50.{{i}}" for i in range(12, 24))

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.settimeout(2.0); s.bind((ALICE, 0)); s.connect((HOST, ECHO_PORT)); s.sendall(b"hi"); s.recv(16)

t_end = time.monotonic() + DUR_S

def run_alice():
    ok = fail = 0
    while time.monotonic() < t_end:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(2.0); s.bind((ALICE, 0)); s.connect((HOST, ECHO_PORT))
                s.sendall(b"alice"); ok += int(s.recv(16) == b"alice")
        except Exception:
            fail += 1
        time.sleep(0.15)
    return ok, fail

def run_bot_flood():
    # Seed 1 legitimate handshake first so BOT obtains a `verified` grant, then fan out 64 threads at high CPS
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(2.0); s.bind((BOT, 0)); s.connect((HOST, ECHO_PORT)); s.sendall(b"seed"); s.recv(16)
    time.sleep(0.25)
    b_lock = threading.Lock()
    stats = [0, 0]
    def worker():
        lok = lfail = 0
        while time.monotonic() < t_end:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(0.18); s.bind((BOT, 0)); s.connect((HOST, ECHO_PORT))
                    s.sendall(b"bot"); lok += int(s.recv(16) == b"bot")
            except Exception:
                lfail += 1
            time.sleep(0.002)
        with b_lock:
            stats[0] += lok
            stats[1] += lfail
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as bpool:
        futs = [bpool.submit(worker) for _ in range(64)]
        for f in futs:
            f.result()
    return stats[0], stats[1]

def run_disjoint_udp():
    ok = fail = 0
    while time.monotonic() < t_end:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(0.8); s.bind((DISJOINT_UDP, 0)); s.sendto(b"disjoint-ok", (HOST, 9000))
                ok += int(s.recvfrom(512)[0] == b"disjoint-ok")
        except Exception:
            fail += 1
        time.sleep(0.08)
    return ok, fail

def run_cgnat_pair():
    # 12 noisy peers in 198.22.50.0/24 flood UDP concurrently while CGNAT_GOOD shares the same /24
    ok = fail = 0
    nsocks = []
    for ip in CGNAT_NOISY:
        ns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        ns.bind((ip, 0))
        nsocks.append(ns)
    try:
        nxt_good = time.monotonic()
        while time.monotonic() < t_end:
            for ns in nsocks:
                for _ in range(2):
                    try: ns.sendto(b"NOISE" * 16, (HOST, 9001))
                    except OSError: pass
            if time.monotonic() >= nxt_good:
                nxt_good = time.monotonic() + 0.08
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as gs:
                        gs.settimeout(0.5); gs.bind((CGNAT_GOOD, 0)); gs.sendto(b"cgnat-ok", (HOST, 9000))
                        ok += int(gs.recvfrom(512)[0] == b"cgnat-ok")
                except Exception:
                    fail += 1
            time.sleep(0.02)
    finally:
        for ns in nsocks:
            ns.close()
    return ok, fail

with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
    fa = ex.submit(run_alice)
    fb = ex.submit(run_bot_flood)
    fd = ex.submit(run_disjoint_udp)
    fc = ex.submit(run_cgnat_pair)
    a_ok, a_fail = fa.result()
    b_ok, b_fail = fb.result()
    d_ok, d_fail = fd.result()
    c_ok, c_fail = fc.result()

print(json.dumps({{
    "alice_ok": a_ok, "alice_fail": a_fail,
    "bot_ok": b_ok, "bot_fail": b_fail,
    "disjoint_ok": d_ok, "disjoint_fail": d_fail,
    "cgnat_good_ok": c_ok, "cgnat_good_fail": c_fail,
}}))
"""
            client_stats = _ssh_py(node1_ssh, n1_code, timeout=int(args.duration_s + 45))
            time.sleep(0.5)
            snap_after = ch2._snapshot_host_state(spec, pin_dir, outside_if, lctl, sock, "after", run_dir=run_dir)
            svc_after = ch2._read_svc_echo_counts(env_info)
    finally:
        subprocess.run(["ssh", "-o", "BatchMode=yes", "--", node1_ssh,
                        f"sudo -n ip addr del 192.168.10.250/24 dev {n1_if} 2>/dev/null || true"],
                       capture_output=True, timeout=8)

    d_snap = ch2.diff_host_snapshots(snap_before, snap_after)
    acct = ch2._drop_acct_for_engine(d_snap, spec)
    reasons = acct["policy_drops_by_reason"]
    bot_drops = sum(reasons.get(k, 0) for k in ("tcp.W_DROP_L1", "tcp.W_DROP_BLOCKED", "tcp.W_DROP_TCP_CPS", "drop_syn"))
    if spec["kind"] == "lapis" and not spec["enforce"]:
        bot_drops = 0
    bot_tot = max(1, int(client_stats["bot_ok"]) + int(client_stats["bot_fail"]))
    d_tot = max(1, int(client_stats["disjoint_ok"]) + int(client_stats["disjoint_fail"]))
    c_tot = max(1, int(client_stats["cgnat_good_ok"]) + int(client_stats["cgnat_good_fail"]))
    a_tot = max(1, int(client_stats["alice_ok"]) + int(client_stats["alice_fail"]))

    metrics = {
        "alice_false_drop_pct": round(100.0 * int(client_stats["alice_fail"]) / a_tot, 3),
        "bot_attempted": bot_tot,
        "bot_succeeded": int(client_stats["bot_ok"]),
        "bot_success_pct": round(100.0 * int(client_stats["bot_ok"]) / bot_tot, 3),
        "bot_app_conns_admitted": max(0, svc_after["attack_app_conns"] - svc_before["attack_app_conns"]),
        "bot_containment_drops": bot_drops,
        "policy_drops_total": acct["policy_drops_total"],
        "disjoint_udp_dns_sr_pct": round(100.0 * int(client_stats["disjoint_ok"]) / d_tot, 3),
        "cgnat_shared_24_sr_pct": round(100.0 * int(client_stats["cgnat_good_ok"]) / c_tot, 3),
    }
    return {"scenario": "cgnat_post_auth_containment", "engine": engine_name, "metrics": metrics,
            "evaluation": evaluate_security_scenario_gates("cgnat_post_auth_containment", metrics, spec)}


def _run_ipv6_extension_nd_guard(cfg: dict, engine_name: str, spec: dict, build_map: dict[str, Path],
                                 args: argparse.Namespace, run_dir: Path, env_info: dict, runner: lc.Runner) -> dict:
    outside_if = cfg["outside"]
    node1_ssh = cfg["node1"]
    pin_dir = Path(f"/sys/fs/bpf/lapis/sec_ipv6_guard_{engine_name}")
    p_v6_echo = None
    try:
        with _ipv6_2vm_addresses(cfg):
            p_v6_echo = _start_host_v6_udp_echo(HOST_V6_IP, 19003)
            with ch2._activate_engine_host(spec, build_map, run_dir, outside_if, args.grant_ttl, pin_dir, runner) as (_p, _l, sock, lctl):
                snap_before = ch2._snapshot_host_state(spec, pin_dir, outside_if, lctl, sock, "before", run_dir=run_dir)
                n1_code = f"""
import concurrent.futures, json, socket, struct, subprocess, time
from pathlib import Path

IFACE = {cfg['node1_iface']!r}
DST_MAC = bytes.fromhex({cfg['dst_mac']!r}.replace(":", ""))
SRC_MAC = bytes.fromhex(Path(f"/sys/class/net/{{IFACE}}/address").read_text().strip().replace(":", ""))
SRC_V6 = socket.inet_pton(socket.AF_INET6, {NODE1_V6_ATK!r})
DST_V6 = socket.inet_pton(socket.AF_INET6, {HOST_V6_IP!r})
DUR_S = {float(args.duration_s)}

def csum16(b):
    if len(b) & 1:
        b = b + b"\\x00"
    s = 0
    for i in range(0, len(b), 2):
        s += (b[i] << 8) + b[i + 1]
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff

def build_v6_udp(sport=44444, dport=19003, payload=b"V6FLOOD"*4, nh_chain=()):
    # Build IPv6 header (40B) + optional chained extension headers (8B each) + UDP
    udp = bytearray(struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload)
    pseudo = SRC_V6 + DST_V6 + struct.pack("!II", len(udp), 17)
    struct.pack_into("!H", udp, 6, csum16(pseudo + bytes(udp)) or 0xffff)
    exts = bytearray()
    for idx, nh in enumerate(nh_chain):
        nxt = nh_chain[idx + 1] if idx + 1 < len(nh_chain) else 17
        exts.extend(struct.pack("!BB6s", nxt, 0, b"\\x00" * 6))
    first_nh = nh_chain[0] if nh_chain else 17
    v6_hdr = struct.pack("!IHBB16s16s", 0x60000000, len(exts) + len(udp), first_nh, 64, SRC_V6, DST_V6)
    return DST_MAC + SRC_MAC + b"\\x86\\xdd" + v6_hdr + bytes(exts) + bytes(udp)

def build_v6_nd_badhop():
    # ICMPv6 NS (135) with invalid hop_limit=64 (< 255 -> W_DROP_SPOOF)
    target = DST_V6
    icmp = bytearray(struct.pack("!BBHI16s", 135, 0, 0, 0, target))
    pseudo = SRC_V6 + DST_V6 + struct.pack("!II", len(icmp), 58)
    struct.pack_into("!H", icmp, 2, csum16(pseudo + bytes(icmp)))
    v6_hdr = struct.pack("!IHBB16s16s", 0x60000000, len(icmp), 58, 64, SRC_V6, DST_V6)
    return DST_MAC + SRC_MAC + b"\\x86\\xdd" + v6_hdr + bytes(icmp)

def build_v6_frag():
    # Valid non-first IPv6 fragment (Next Header = 44, offset = 8, M = 0 -> LV_IPV6_FRAG / W_DROP_FRAG)
    frag_pl = b"V6FRAGPAYLOAD_16"
    frag_hdr = struct.pack("!BBHI", 17, 0, 8, 0x12345678) + frag_pl
    v6_hdr = struct.pack("!IHBB16s16s", 0x60000000, len(frag_hdr), 44, 64, SRC_V6, DST_V6)
    return DST_MAC + SRC_MAC + b"\\x86\\xdd" + v6_hdr + frag_hdr

pkt_ext = build_v6_udp(nh_chain=(0, 60, 43, 60, 43))  # 5 chained ext headers -> exceeds 4-hdr bound -> W_DROP_IPV6_EXT
pkt_nd = build_v6_nd_badhop()
pkt_frag = build_v6_frag()
pkt_udp = build_v6_udp(sport=55555, payload=b"V6UDP"*8)

raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
raw.bind((IFACE, 0))
t_end = time.monotonic() + DUR_S

def benign_v6_loop():
    ok = fail = 0
    seq = 0
    while time.monotonic() < t_end:
        seq += 1
        try:
            if seq % 3 == 0:
                r = subprocess.run(["ping", "-6", "-n", "-I", {NODE1_V6_IP!r}, "-c", "1", "-W", "2", {HOST_V6_IP!r}],
                                   capture_output=True, timeout=3)
                ok += int(r.returncode == 0); fail += int(r.returncode != 0)
            else:
                with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
                    s.settimeout(1.5)
                    s.bind(({NODE1_V6_IP!r}, 0))
                    msg = f"ben6-{{seq}}".encode()
                    s.sendto(msg, ({HOST_V6_IP!r}, 19003))
                    ok += int(s.recvfrom(512)[0] == msg)
        except Exception:
            fail += 1
        time.sleep(0.18)
    return ok, fail

with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
    fb = ex.submit(benign_v6_loop)
    ext_tx = nd_tx = frag_tx = udp_tx = 0
    while time.monotonic() < t_end:
        for _ in range(10):
            raw.send(pkt_ext); ext_tx += 1
            raw.send(pkt_nd); nd_tx += 1
        for _ in range(30):
            raw.send(pkt_frag); frag_tx += 1
        for _ in range(20):
            raw.send(pkt_udp); udp_tx += 1
        time.sleep(0.01)
    b_ok, b_fail = fb.result()
raw.close()
print(json.dumps({{"ext_tx": ext_tx, "nd_tx": nd_tx, "frag_tx": frag_tx, "udp_tx": udp_tx, "benign_ok": b_ok, "benign_fail": b_fail}}))
"""
                client_stats = _ssh_py(node1_ssh, n1_code, timeout=int(args.duration_s + 45))
                time.sleep(0.5)
                snap_after = ch2._snapshot_host_state(spec, pin_dir, outside_if, lctl, sock, "after", run_dir=run_dir)
    finally:
        if p_v6_echo is not None and p_v6_echo.poll() is None:
            p_v6_echo.terminate()
            try:
                p_v6_echo.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p_v6_echo.kill()

    d_snap = ch2.diff_host_snapshots(snap_before, snap_after)
    acct = ch2._drop_acct_for_engine(d_snap, spec)
    r = acct["policy_drops_by_reason"]
    if spec["kind"] == "lapis" and not spec["enforce"]:
        drop_ext = drop_spoof = drop_frag = drop_l4 = 0
    else:
        drop_ext = sum(v for k, v in r.items() if k.endswith(".W_DROP_IPV6_EXT"))
        drop_spoof = sum(v for k, v in r.items() if k.endswith(".W_DROP_SPOOF"))
        drop_frag = sum(v for k, v in r.items() if k.endswith(".W_DROP_FRAG"))
        # Only the L4 aggregate UDP verdict belongs in this gate. Debit every
        # submitted benign UDP probe against the count as a conservative bound.
        drop_l4 = max(0, r.get("udp.W_DROP_L4", 0) -
                      int(client_stats["benign_ok"]) - int(client_stats["benign_fail"]))
    b_tot = max(1, int(client_stats["benign_ok"]) + int(client_stats["benign_fail"]))
    metrics = {
        "atk_ext_tx": int(client_stats["ext_tx"]),
        "atk_nd_tx": int(client_stats["nd_tx"]),
        "atk_frag_tx": int(client_stats["frag_tx"]),
        "atk_udp_tx": int(client_stats["udp_tx"]),
        "benign_v6_attempted": b_tot,
        "benign_v6_succeeded": int(client_stats["benign_ok"]),
        "benign_v6_sr_pct": round(100.0 * int(client_stats["benign_ok"]) / b_tot, 3),
        "policy_drops_total": acct["policy_drops_total"],
        "drop_ipv6_ext": drop_ext,
        "drop_v6_spoof": drop_spoof,
        "drop_v6_frag": drop_frag,
        "drop_v6_l4": drop_l4,
    }
    return {"scenario": "ipv6_extension_nd_guard", "engine": engine_name, "metrics": metrics,
            "evaluation": evaluate_security_scenario_gates("ipv6_extension_nd_guard", metrics, spec)}


def _render_scenarios_md(report: dict) -> str:
    inv = report.get("environment_inventory") or {}
    lines = [
        "# LAPIS 2-VM Targeted Security Scenarios",
        "",
        f"- **Generated UTC**: `{report['generated_utc']}`",
        f"- **Overall LAPIS Status**: **{report['overall_status']}**",
        f"- **Engines**: `{', '.join(report['engines'])}`",
        f"- **Scenarios**: `{', '.join(report['scenarios'])}`",
        f"- **Host Inventory (RFC 9411 §4)**: `kernel={inv.get('kernel', '?')}`, `cpus={inv.get('cpus', '?')}`, `nic={inv.get('nic_driver', '?')} (rxq={inv.get('rx_channels', '?')})`, `git={inv.get('git_commit', '?')}`",
        "",
        "| Scenario | Engine | Status | Key Metrics |",
        "|---|---|---|---|",
    ]
    for row in report["results"]:
        m = row["metrics"]
        lines.append(f"| `{row['scenario']}` | `{row['engine']}` | **{row['evaluation']['status']}** | `{json.dumps(m)}` |")
    return "\n".join(lines) + "\n"


def build_parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--engines", nargs="+", type=engine_names.normalize_lapis_engine_name,
                   choices=ch2.HOST_ENGINE_CHOICES,
                   default=["none", "nftables", "lapis-demo-r", "lapis-prod-rf"])
    p.add_argument("--scenarios", nargs="+", choices=ALL_SCENARIOS, default=list(ALL_SCENARIOS))
    p.add_argument("--demo-build", type=Path, default=ROOT / "build")
    p.add_argument("--production-build", type=Path, default=ROOT / "build-production")
    p.add_argument("--duration-s", type=float, default=10.0)
    p.add_argument("--grant-ttl", type=int, default=15)
    p.add_argument("--detach-existing", action="store_true")
    p.add_argument("--out-dir", type=Path, default=None)
    p.add_argument("--isolated-confirmed", action="store_true")
    return p


def _engine_build_map(demo_build: Path, production_build: Path) -> dict[str, Path]:
    demo = demo_build.resolve()
    return {
        "demo": demo,
        "production": production_build.resolve(),
        "v5": demo,
    }


def _validate_engine_builds(specs: dict[str, dict], build_map: dict[str, Path]) -> None:
    needed_profiles = {spec["profile"] for spec in specs.values() if spec["kind"] == "lapis"}
    for profile in needed_profiles:
        if profile not in build_map:
            raise SystemExit(f"No build directory configured for LAPIS profile {profile!r}")
        for filename in ("lapis_run", "lapis.bpf.o", "lapisctl"):
            artifact = build_map[profile] / filename
            if not artifact.is_file():
                raise SystemExit(f"Missing {artifact}")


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
        specs = {e: ch2.resolve_engine_spec(e) for e in args.engines}
        build_map = _engine_build_map(args.demo_build, args.production_build)
        _validate_engine_builds(specs, build_map)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out_dir = (args.out_dir or (ROOT / "experiments/results" / f"host_2vm_scenarios_{stamp}")).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)

        runners = {
            "syn_evasion_tfo": _run_syn_evasion_tfo,
            "cgnat_post_auth_containment": _run_cgnat_post_auth_containment,
            "ipv6_extension_nd_guard": _run_ipv6_extension_nd_guard,
        }
        runner = lc.Runner()
        results = []
        with tempfile.TemporaryDirectory(prefix="lapis-host-sec-") as tmp:
            with ch2._host_2vm_environment(cfg, Path(tmp), args.detach_existing, build_map["demo"],
                                          tfo_echo="syn_evasion_tfo" in args.scenarios) as env_info:
                for sc in args.scenarios:
                    for eng in args.engines:
                        rdir = out_dir / sc / eng
                        rdir.mkdir(parents=True, exist_ok=True)
                        print(f"[{sc}] engine={eng}...", flush=True)
                        res = runners[sc](cfg, eng, specs[eng], build_map, args, rdir, env_info, runner)
                        results.append(res)
                        save(rdir / "scenario_result.json", res)
                        print(f"  -> {res['evaluation']['status']} metrics={json.dumps(res['metrics'])}", flush=True)

        lapis_ok = [
            r["evaluation"]["passed"]
            for r in results
            if specs[r["engine"]]["kind"] == "lapis" and specs[r["engine"]]["enforce"]
        ]
        overall_ok = bool(lapis_ok) and all(lapis_ok) if lapis_ok else all(r["evaluation"]["passed"] for r in results)
        report = {
            "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "overall_status": "LULUS" if overall_ok else "GAGAL",
            "overall_passed": overall_ok,
            "environment_inventory": ch2._collect_host_inventory(cfg["outside"]),
            "engines": list(args.engines),
            "scenarios": list(args.scenarios),
            "results": results,
        }
        save(out_dir / "scenarios_report.json", report)
        (out_dir / "scenarios_report.md").write_text(_render_scenarios_md(report))
        print(f"\nTargeted Security Scenarios complete: overall_status={report['overall_status']} -> {out_dir}")
        return 0 if overall_ok else 1
    finally:
        lock_f.close()


if __name__ == "__main__":
    sys.exit(main())

"""Validate actual systemd unit execution, $VAR argument splitting, sandbox caps, and RestartSec=5 crash recovery.

Creates a temporary isolated systemd service unit in /run/systemd/system/ derived
from build-production/lapisd.service, bound to a dedicated network namespace
(NetworkNamespacePath=/var/run/netns/lapis-sdtest) so running host services are
completely untouched. Cleans up everything on exit.

Run after `make PROFILE=production all`:
  sudo python3 tests/systemd_live.py
"""

import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import threading
import time

REPO = Path(__file__).resolve().parents[2]
BUILD = REPO / os.environ.get(
    "LAPIS_TEST_OUT",
    "build-production" if (REPO / "build-production" / "lapisd.service").exists() else "build",
)
UNIT_NAME = "lapisd-verify-test.service"
UNIT_PATH = Path("/run/systemd/system") / UNIT_NAME
NETNS = "lapis-sdtest"
PEER_NETNS = "lapis-sdtest-peer"
HOST_IP = "192.168.91.3"
PEER_IP = "192.168.91.100"


def run(*args, check=True):
    res = subprocess.run(list(map(str, args)), text=True, capture_output=True, timeout=30)
    if check and res.returncode != 0:
        raise RuntimeError(f"{' '.join(map(str, args))} failed ({res.returncode}): {res.stderr.strip()}")
    return res


def wait_for(probe, pred, desc, timeout=20.0):
    end = time.monotonic() + timeout
    last = None
    while time.monotonic() < end:
        last = probe()
        if pred(last):
            return last
        time.sleep(0.1)
    raise RuntimeError(f"Timeout waiting for {desc}: last={last!r}")


def call_ctl(sock: Path, cmd: str) -> str:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
        c.settimeout(5)
        c.connect(str(sock))
        c.sendall((cmd + "\n").encode())
        c.shutdown(socket.SHUT_WR)
        with c.makefile("r") as f:
            return f.read().strip()


def safe_call_ctl(sock: Path, cmd: str) -> str:
    if not sock.exists():
        return ""
    try:
        return call_ctl(sock, cmd)
    except OSError:
        return ""


def kv(reply: str) -> dict:
    return dict(item.split("=", 1) for item in reply.split()[1:] if "=" in item)


def main():
    if os.geteuid() != 0:
        raise RuntimeError("root required")

    src_unit = BUILD / "lapisd.service"
    if not src_unit.exists():
        raise RuntimeError(f"Missing {src_unit}; run make PROFILE=production all")

    env_file = Path("/etc/lapis/lapisd-verify-test.env")
    bin_dir = Path("/usr/local/libexec/lapis-sdtest")
    run_dir = Path("/run/lapis-sdtest")
    state_dir = Path("/var/lib/lapis-sdtest")
    log_dir = Path("/var/log/lapis-sdtest")
    pin_dir = Path("/sys/fs/bpf/lapis/abi15-sdtest")

    for d in (bin_dir, run_dir, state_dir, log_dir, Path("/etc/lapis")):
        d.mkdir(parents=True, exist_ok=True)
    if pin_dir.exists():
        shutil.rmtree(pin_dir)

    # Copy binaries outside /home so ProtectHome=yes in lapisd.service remains enforced identically to production.
    shutil.copy2(BUILD / "lapis_run", bin_dir / "lapis_run")
    os.chmod(bin_dir / "lapis_run", 0o755)
    shutil.copy2(BUILD / "lapis.bpf.o", bin_dir / "lapis.bpf.o")
    os.chmod(bin_dir / "lapis.bpf.o", 0o644)

    # Multi-word $LAPIS_TOPOLOGY_ARGS + empty optional vars + --tcp-observer-cgroup
    env_file.write_text(
        'LAPIS_TOPOLOGY_ARGS="--host laphost"\n'
        'LAPIS_XDP_MODE_ARGS=""\n'
        'LAPIS_CONFIRM_PROBE_ARGS=""\n'
        'LAPIS_TCP_OBSERVER_ARGS="--tcp-observer-cgroup /sys/fs/cgroup"\n'
        'LAPIS_EXTRA_ARGS=""\n',
        encoding="utf-8",
    )
    os.chmod(env_file, 0o640)

    # Derive temporary systemd unit preserving ALL directives from build-production/lapisd.service
    unit_text = src_unit.read_text(encoding="utf-8")
    replacements = {
        "/usr/local/sbin/lapis_run": str(bin_dir / "lapis_run"),
        "/usr/local/lib/lapis/lapis.bpf.o": str(bin_dir / "lapis.bpf.o"),
        "/etc/lapis/lapisd.env": str(env_file),
        "/run/lapis/lapisd.sock": str(run_dir / "lapisd.sock"),
        "/run/lapis/tc_lease.json": str(run_dir / "tc_lease.json"),
        "--config /var/lib/lapis/config-abi15 ": f"--config {state_dir / 'config-abi15'} ",
        "--config /var/lib/lapis/config-production ": f"--config {state_dir / 'config-production'} ",
        "--config /var/lib/lapis/config ": f"--config {state_dir / 'config'} ",
        "/var/log/lapis/lapis.jsonl": str(log_dir / "lapis.jsonl"),
        "/var/log/lapis/lapisd.audit": str(log_dir / "lapisd.audit"),
        "--pin-dir /sys/fs/bpf/lapis ": f"--pin-dir {pin_dir} ",
        "--pin-dir /sys/fs/bpf/lapis/abi15 ": f"--pin-dir {pin_dir} ",
        "--pin-dir /sys/fs/bpf/lapis/abi10-production ": f"--pin-dir {pin_dir} ",
        "--pin-dir /sys/fs/bpf/lapis/abi10 ": f"--pin-dir {pin_dir} ",
        "RuntimeDirectory=lapis": "RuntimeDirectory=lapis-sdtest",
        "StateDirectory=lapis": "StateDirectory=lapis-sdtest",
        "LogsDirectory=lapis": "LogsDirectory=lapis-sdtest",
        "--control-user lapis-webui ": "",
    }
    for old, new in replacements.items():
        unit_text = unit_text.replace(old, new)
    # Attach unit directly to isolated network namespace while keeping full systemd sandbox
    unit_text = unit_text.replace(
        "[Service]\n",
        f"[Service]\nNetworkNamespacePath=/var/run/netns/{NETNS}\n",
        1,
    )

    srv_proc = None
    cli_proc = None
    stop_traffic = threading.Event()
    traffic_thread = None

    try:
        # Setup isolated named network namespaces & veth pair
        for ns in (NETNS, PEER_NETNS):
            run("ip", "netns", "del", ns, check=False)
            run("ip", "netns", "add", ns)
        run("ip", "-n", NETNS, "link", "set", "lo", "up")
        run("ip", "netns", "exec", NETNS, "sysctl", "-w", "net.ipv4.ip_forward=0")
        run("ip", "link", "add", "laphost", "type", "veth", "peer", "name", "lappeer")
        run("ip", "link", "set", "laphost", "netns", NETNS)
        run("ip", "link", "set", "lappeer", "netns", PEER_NETNS)
        run("ip", "-n", NETNS, "addr", "add", f"{HOST_IP}/24", "dev", "laphost")
        run("ip", "-n", NETNS, "link", "set", "laphost", "up")
        run("ip", "-n", PEER_NETNS, "addr", "add", f"{PEER_IP}/24", "dev", "lappeer")
        run("ip", "-n", PEER_NETNS, "link", "set", "lappeer", "up")

        UNIT_PATH.write_text(unit_text, encoding="utf-8")
        run("systemctl", "daemon-reload")
        run("systemctl", "start", UNIT_NAME)

        sock = run_dir / "lapisd.sock"
        wait_for(
            lambda: call_ctl(sock, "STATUS") if sock.exists() else "",
            lambda r: "attached=yes" in r and "health=ready" in r,
            "systemd unit health=ready",
            timeout=20,
        )

        # Verify cmdline actually received multi-word --host laphost and omitted empty args
        main_pid = run("systemctl", "show", "-p", "MainPID", "--value", UNIT_NAME).stdout.strip()
        cmdline = Path(f"/proc/{main_pid}/cmdline").read_bytes().split(b"\0")[:-1]
        argv = [a.decode("utf-8", errors="replace") for a in cmdline]
        if "" in argv:
            raise RuntimeError(f"Empty argument leaked into systemd ExecStart argv: {argv}")
        if "--host" not in argv or argv[argv.index("--host") + 1] != "laphost":
            raise RuntimeError(f"$LAPIS_TOPOLOGY_ARGS was not split cleanly by systemd: {argv}")

        # Verify tcp-observer-cgroup worked under ProtectControlGroups=yes + unit capabilities
        obs_rep = call_ctl(sock, "GET tcp-observer")
        if "active=yes" not in obs_rep:
            raise RuntimeError(f"TCP observer failed under systemd sandbox: {obs_rep}")

        # Configure enforce policy + block port 2323 + commit + confirm
        for cmd in (
            "SET mode enforce",
            "SET flag udp-defdrop 1",
            "SET window-ms 700",
            "SET allow 1 192.168.91.0 255.255.255.0",
            f"SET service add {HOST_IP} 19002 tcp server",
        ):
            r = call_ctl(sock, cmd)
            if not r.startswith("OK"):
                raise RuntimeError(f"{cmd} failed: {r}")
        c_rep = call_ctl(sock, "COMMIT 30")
        if c_rep not in ("OK committed-confirmed", "OK preparing-commit"):
            raise RuntimeError(f"COMMIT failed: {c_rep}")
        wait_for(lambda: kv(call_ctl(sock, "GET running")).get("pending_confirm"), lambda v: v == "1", "trial pending")
        if not call_ctl(sock, "CONFIRM").startswith("OK confirmed"):
            raise RuntimeError("CONFIRM failed")
        wait_for(lambda: kv(call_ctl(sock, "GET running")).get("pending_confirm"), lambda v: v == "0", "confirm saved")
        if not call_ctl(sock, f"BLOCK-IPV4 any tcp {HOST_IP} 2323 300").startswith("OK"):
            raise RuntimeError("BLOCK-IPV4 failed")

        pre_run = kv(call_ctl(sock, "GET running"))

        # Start persistent TCP echo server in NETNS and client worker in PEER_NETNS
        srv_code = f"""
import socket, threading
def handle(c):
    with c:
        while True:
            d = c.recv(128)
            if not d: break
            c.sendall(d)
s1 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s1.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s1.bind(({HOST_IP!r}, 19002))
s1.listen(16)
s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s2.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s2.bind(({HOST_IP!r}, 2323))
s2.listen(16)
def acc(s):
    while True:
        try:
            c, _ = s.accept()
            threading.Thread(target=handle, args=(c,), daemon=True).start()
        except OSError:
            break
threading.Thread(target=acc, args=(s1,), daemon=True).start()
threading.Thread(target=acc, args=(s2,), daemon=True).start()
print('ready', flush=True)
import sys; sys.stdin.read()
"""
        srv_proc = subprocess.Popen(
            ["ip", "netns", "exec", NETNS, "/usr/bin/python3", "-c", srv_code],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )
        if srv_proc.stdout.readline().strip() != "ready":
            raise RuntimeError("server in NETNS failed")

        cli_code = f"""
import json, socket, sys, time
tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
tcp.settimeout(2.0)
tcp.connect(({HOST_IP!r}, 19002))
print('connected', flush=True)
stats = {{'tcp_sent': 0, 'tcp_ok': 0, 'forbid_sent': 0, 'forbid_leaked': 0, 'max_rtt_ms': 0.0, 'errors': []}}
seq = 0
for line in sys.stdin:
    if line.strip() == 'stop':
        break
    seq += 1
    msg = f'sd-{{seq:05d}}'.encode()
    t0 = time.monotonic()
    try:
        tcp.sendall(msg)
        if tcp.recv(len(msg)) == msg:
            stats['tcp_ok'] += 1
            rtt = (time.monotonic() - t0) * 1000.0
            if rtt > stats['max_rtt_ms']:
                stats['max_rtt_ms'] = round(rtt, 3)
        else:
            stats['errors'].append('mismatch')
    except Exception as exc:
        stats['errors'].append(str(exc))
    stats['tcp_sent'] += 1
    if seq % 5 == 0:
        stats['forbid_sent'] += 1
        fs = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        fs.settimeout(0.1)
        try:
            fs.connect(({HOST_IP!r}, 2323))
            stats['forbid_leaked'] += 1
        except (TimeoutError, OSError):
            pass
        finally:
            fs.close()
tcp.close()
print(json.dumps(stats), flush=True)
"""
        cli_proc = subprocess.Popen(
            ["ip", "netns", "exec", PEER_NETNS, "/usr/bin/python3", "-c", cli_code],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )
        if cli_proc.stdout.readline().strip() != "connected":
            raise RuntimeError(
                f"peer client failed to connect; traffic={call_ctl(sock, 'GET traffic')!r}; "
                f"mode={call_ctl(sock, 'GET mode')!r}; obs={call_ctl(sock, 'GET tcp-observer')!r}; "
                f"neigh={run('ip', '-n', NETNS, 'neigh', 'show', check=False).stdout!r}"
            )

        def pump():
            while not stop_traffic.is_set():
                try:
                    cli_proc.stdin.write("tick\n")
                    cli_proc.stdin.flush()
                except OSError:
                    break
                time.sleep(0.1)

        traffic_thread = threading.Thread(target=pump, daemon=True)
        traffic_thread.start()
        time.sleep(0.5)

        # Crash daemon via SIGKILL through systemd and measure real RestartSec=5 recovery
        t_kill = time.monotonic()
        run("systemctl", "kill", "--kill-whom=main", "--signal=SIGKILL", UNIT_NAME)
        wait_for(
            lambda: run("systemctl", "show", "-p", "NRestarts", "--value", UNIT_NAME).stdout.strip(),
            lambda v: v == "1",
            "systemd automatic restart (NRestarts=1)",
            timeout=15,
        )
        t_nrestart_ms = (time.monotonic() - t_kill) * 1000.0
        wait_for(
            lambda: safe_call_ctl(sock, "STATUS"),
            lambda r: "attached=yes" in r and "health=ready" in r,
            "systemd post-crash health=ready",
            timeout=15,
        )
        t_total_recovery_ms = (time.monotonic() - t_kill) * 1000.0

        post_run = kv(call_ctl(sock, "GET running"))
        post_blk = call_ctl(sock, "GET blocked")
        if post_run.get("running_revision") != pre_run.get("running_revision"):
            raise RuntimeError(f"revision mismatch: {post_run} vs {pre_run}")
        if post_run.get("running_gen") != pre_run.get("running_gen"):
            raise RuntimeError(f"generation mismatch: {post_run} vs {pre_run}")
        if "dport=2323" not in post_blk:
            raise RuntimeError(f"blocked port lost after systemd restart: {post_blk}")

        time.sleep(0.5)
        stop_traffic.set()
        traffic_thread.join(timeout=3)
        cli_proc.stdin.write("stop\n")
        cli_proc.stdin.flush()
        cli_proc.stdin.close()
        stats = json.loads(cli_proc.stdout.read().strip())
        cli_proc.wait(timeout=5)

        if stats["tcp_sent"] < 30 or stats["tcp_ok"] != stats["tcp_sent"] or stats["forbid_leaked"] != 0:
            raise RuntimeError(f"traffic check failed across systemd restart: {stats}")

        call_ctl(sock, "DETACH")
        run("systemctl", "stop", UNIT_NAME)

        print(json.dumps({
            "ok": True,
            "unit": UNIT_NAME,
            "argv": argv,
            "tcp_observer": obs_rep,
            "systemd_nrestarts_ms": round(t_nrestart_ms, 1),
            "systemd_total_recovery_ms": round(t_total_recovery_ms, 1),
            "traffic": stats,
        }, indent=2), flush=True)
    finally:
        stop_traffic.set()
        if cli_proc and cli_proc.poll() is None:
            cli_proc.kill()
            cli_proc.wait(timeout=3)
        if srv_proc and srv_proc.poll() is None:
            srv_proc.kill()
            srv_proc.wait(timeout=3)
        run("systemctl", "stop", UNIT_NAME, check=False)
        if UNIT_PATH.exists():
            UNIT_PATH.unlink()
        run("systemctl", "daemon-reload", check=False)
        for ns in (NETNS, PEER_NETNS):
            run("ip", "netns", "del", ns, check=False)
        for p in (pin_dir, bin_dir, run_dir, state_dir, log_dir):
            if p.exists():
                shutil.rmtree(p, ignore_errors=True)
        if env_file.exists():
            env_file.unlink()


if __name__ == "__main__":
    main()

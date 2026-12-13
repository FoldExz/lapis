"""Validate automatic daemon restart after crash in a private namespace.

Pass criteria include:
  1. Recovery time (socket ready and health=ready) after SIGKILL + restart.
  2. Legitimate traffic continuity (persistent TCP session + periodic UDP)
     with zero dropped sessions/packets across crash and restart.
  3. Forbidden traffic remains 100% blocked before, during, and after restart.
  4. Policy state (revision, generation, enforce mode, rules, blocks) matches
     pre-crash configuration, and a SIGKILL during TX_PENDING safely rolls back.

Run after `make all`:
  sudo unshare --mount --net --propagation private python3 tests/live_netns/restart_recovery_live.py
"""

import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests" / "harness"))
from live_harness import (
    BUILD, HOST, IP, PEER, peer_run, require, run, setup_network, wait_for, wait_for_commit,
)


def _start_host_daemon(root: Path, bpffs: Path, *, append: bool = False):
    pins = bpffs / "lapis"
    sock = root / "control"
    log = root / "daemon.stderr"
    lease = root / "tc_lease.json"
    cmd = [
        str(BUILD / "lapis_run"),
        str(BUILD / "lapis.bpf.o"),
        *(["--standby"] if append else ["--host", "laphost"]),
        str(root / "events.jsonl"),
        "--append-log" if append else "--replace-log",
        "--control-socket", str(sock),
        "--config", str(root / "config"),
        "--audit", str(root / "audit"),
        "--pin-dir", str(pins),
        "--tc-lease", str(lease),
    ]
    with log.open("a") as fh:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=fh)
    return proc, sock, pins, log


def _call(sock: Path, command: str) -> str:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(5)
        client.connect(str(sock))
        client.sendall((command + "\n").encode())
        client.shutdown(socket.SHUT_WR)
        with client.makefile("r") as reply:
            return reply.read().strip()


def _wait_status(sock: Path, proc: subprocess.Popen, log: Path, predicate, desc: str, timeout: float = 15.0):
    def probe():
        require(proc.poll() is None, f"daemon exited unexpectedly:\n{log.read_text()}")
        try:
            return _call(sock, "STATUS")
        except (FileNotFoundError, ConnectionRefusedError, TimeoutError, OSError):
            return ""
    return wait_for(probe, predicate, desc, timeout=timeout)


def _kv(reply: str) -> dict:
    return dict(item.split("=", 1) for item in reply.split()[1:] if "=" in item)


class TrafficProbeThread:
    """Continuously exercises an established TCP stream, allowed UDP, and forbidden TCP/UDP."""

    def __init__(self, peer_proc: subprocess.Popen):
        self.peer_proc = peer_proc
        self.stop_ev = threading.Event()
        self.lock = threading.Lock()
        self.errors = []
        self.tcp_sent = 0
        self.tcp_ok = 0
        self.tcp_max_rtt_ms = 0.0
        self.udp_sent = 0
        self.udp_ok = 0
        self.forbid_udp_sent = 0
        self.forbid_udp_leaked = 0
        self.forbid_tcp_sent = 0
        self.forbid_tcp_leaked = 0
        self._server = None
        self._thread = None

    def start(self):
        srv_code = """
import socket, threading
def handle_tcp(conn):
    with conn:
        while True:
            data = conn.recv(256)
            if not data:
                break
            conn.sendall(data)

tcp_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
tcp_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
tcp_srv.bind(('192.168.10.3', 19002))
tcp_srv.listen(8)

tcp_forbid = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
tcp_forbid.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
tcp_forbid.bind(('192.168.10.3', 2323))
tcp_forbid.listen(8)

udp_srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp_srv.bind(('192.168.10.3', 19001))

udp_forbid = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp_forbid.bind(('192.168.10.3', 19999))

def tcp_accept(s):
    while True:
        try:
            c, _ = s.accept()
            threading.Thread(target=handle_tcp, args=(c,), daemon=True).start()
        except OSError:
            break

def udp_echo(s):
    while True:
        try:
            data, addr = s.recvfrom(256)
            s.sendto(data, addr)
        except OSError:
            break

for fn, arg in ((tcp_accept, tcp_srv), (tcp_accept, tcp_forbid), (udp_echo, udp_srv), (udp_echo, udp_forbid)):
    threading.Thread(target=fn, args=(arg,), daemon=True).start()

print('servers-ready', flush=True)
try:
    import sys
    sys.stdin.read()
finally:
    for s in (tcp_srv, tcp_forbid, udp_srv, udp_forbid):
        s.close()
"""
        self._server = subprocess.Popen(
            ["/usr/bin/python3", "-c", srv_code],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )
        line = self._server.stdout.readline().strip()
        require(line == "servers-ready", f"host test servers failed to start: {line}")

        # Establish a persistent TCP connection from peer namespace BEFORE crash.
        peer_code = f"""
import json, socket, sys, time
tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
tcp.settimeout(2.0)
tcp.connect(({HOST!r}, 19002))
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(0.15)
print('peer-connected', flush=True)

stats = {{
    'tcp_sent': 0, 'tcp_ok': 0, 'tcp_max_rtt_ms': 0.0,
    'udp_sent': 0, 'udp_ok': 0,
    'forbid_udp_sent': 0, 'forbid_udp_leaked': 0,
    'forbid_tcp_sent': 0, 'forbid_tcp_leaked': 0,
    'errors': []
}}
seq = 0
for cmd in sys.stdin:
    cmd = cmd.strip()
    if cmd == 'stop':
        break
    seq += 1
    msg = f'ping-{{seq:06d}}'.encode()
    t0 = time.monotonic()
    try:
        tcp.sendall(msg)
        echo = tcp.recv(len(msg))
        rtt = (time.monotonic() - t0) * 1000.0
        stats['tcp_sent'] += 1
        if echo == msg:
            stats['tcp_ok'] += 1
            if rtt > stats['tcp_max_rtt_ms']:
                stats['tcp_max_rtt_ms'] = rtt
        else:
            stats['errors'].append(f'tcp mismatch at {{seq}}')
    except Exception as exc:
        stats['tcp_sent'] += 1
        stats['errors'].append(f'tcp error at {{seq}}: {{exc}}')

    stats['udp_sent'] += 1
    try:
        udp.sendto(msg, ({HOST!r}, 19001))
        if udp.recvfrom(256)[0] == msg:
            stats['udp_ok'] += 1
        else:
            stats['errors'].append(f'udp mismatch at {{seq}}')
    except Exception as exc:
        stats['errors'].append(f'udp error at {{seq}}: {{exc}}')

    if seq % 3 == 0:
        stats['forbid_udp_sent'] += 1
        try:
            udp.sendto(b'forbid', ({HOST!r}, 19999))
            udp.recvfrom(256)
            stats['forbid_udp_leaked'] += 1
        except TimeoutError:
            pass

        stats['forbid_tcp_sent'] += 1
        ft = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ft.settimeout(0.12)
        try:
            ft.connect(({HOST!r}, 2323))
            stats['forbid_tcp_leaked'] += 1
        except (TimeoutError, OSError):
            pass
        finally:
            ft.close()

tcp.close()
udp.close()
print(json.dumps(stats), flush=True)
"""
        self._peer_worker = subprocess.Popen(
            ["/usr/bin/nsenter", f"--net=/proc/{self.peer_proc.pid}/ns/net", "--", "/usr/bin/python3", "-c", peer_code],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )
        peer_ready = self._peer_worker.stdout.readline().strip()
        require(peer_ready == "peer-connected", f"peer client failed to connect: {peer_ready}")

        def pump():
            while not self.stop_ev.is_set():
                try:
                    self._peer_worker.stdin.write("tick\n")
                    self._peer_worker.stdin.flush()
                except OSError:
                    break
                time.sleep(0.05)

        self._thread = threading.Thread(target=pump, daemon=True)
        self._thread.start()

    def stop_and_collect(self) -> dict:
        self.stop_ev.set()
        if self._thread:
            self._thread.join(timeout=3)
        try:
            self._peer_worker.stdin.write("stop\n")
            self._peer_worker.stdin.flush()
            self._peer_worker.stdin.close()
        except OSError:
            pass
        out = self._peer_worker.stdout.read().strip()
        self._peer_worker.wait(timeout=5)
        try:
            self._server.stdin.close()
        except OSError:
            pass
        self._server.wait(timeout=5)
        require(out, "peer worker produced no stats")
        return json.loads(out)


def run_restart_scenarios(root: Path, bpffs: Path, peer_proc: subprocess.Popen):
    proc, sock, pins, log = _start_host_daemon(root, bpffs, append=False)
    try:
        _wait_status(sock, proc, log, lambda r: "attached=yes" in r and "health=ready" in r, "initial host attach")

        # Configure enforce mode, explicit service ports, and a forbidden TCP port block.
        require(_call(sock, "SET mode enforce").startswith("OK"), "SET mode enforce failed")
        require(_call(sock, "SET flag udp-defdrop 1").startswith("OK"), "SET udp-defdrop failed")
        require(_call(sock, "SET window-ms 700").startswith("OK"), "SET window-ms failed")
        require(_call(sock, f"SET service add {HOST} 19001 udp server").startswith("OK"), "SET service udp failed")
        require(_call(sock, f"SET service add {HOST} 19002 tcp server").startswith("OK"), "SET service tcp failed")
        commit_reply = _call(sock, "COMMIT 30 PERSIST restart-init")
        require(commit_reply.startswith(("OK committed-confirmed", "OK preparing-commit")), f"COMMIT failed: {commit_reply}")
        wait_for_commit(lambda c: _call(sock, c))
        confirm_reply = _call(sock, "CONFIRM PERSIST restart-init")
        require(confirm_reply.startswith("OK confirmed"), f"CONFIRM failed: {confirm_reply}")
        wait_for(lambda: _kv(_call(sock, "GET running")).get("pending_confirm"),
                 lambda v: v == "0", "confirmation persistence completed")
        blk_reply = _call(sock, f"BLOCK-IPV4 any tcp {HOST} 2323 300")
        require(blk_reply.startswith("OK"), f"BLOCK-IPV4 failed: {blk_reply}")

        pre_run = _kv(_call(sock, "GET running"))
        pre_blk = _call(sock, "GET blocked")
        require(pre_run.get("mode") == "enforce", f"expected enforce mode: {pre_run}")
        require(pre_run.get("window_ms") == "700", f"expected window_ms=700: {pre_run}")
        require("dport=2323" in pre_blk, f"expected blocked port 2323: {pre_blk}")

        # Start continuous legitimate + forbidden traffic across crash & restart.
        probe = TrafficProbeThread(peer_proc)
        probe.start()
        time.sleep(0.4)

        # 1. Sudden crash (SIGKILL) while active TCP session and traffic are running.
        t_kill = time.monotonic()
        proc.send_signal(signal.SIGKILL)
        proc.wait(timeout=5)
        require((pins / "links/xdp").exists(), "XDP link pin did not survive SIGKILL")
        require((pins / "links/egress").exists(), "TCX egress link pin did not survive SIGKILL")

        # Simulate brief systemd RestartSec delay while daemon is down; traffic must keep flowing.
        time.sleep(0.5)

        # 2. Automatic restart with --append-log and identical paths.
        t_spawn = time.monotonic()
        proc, sock, pins, log = _start_host_daemon(root, bpffs, append=True)
        _wait_status(sock, proc, log, lambda r: "running=yes" in r and "attached=yes" in r, "socket recovery")
        t_socket_ms = (time.monotonic() - t_spawn) * 1000.0

        _wait_status(sock, proc, log, lambda r: "health=ready" in r, "health=ready recovery")
        t_ready_ms = (time.monotonic() - t_spawn) * 1000.0
        total_recovery_ms = (time.monotonic() - t_kill) * 1000.0

        post_run = _kv(_call(sock, "GET running"))
        post_blk = _call(sock, "GET blocked")
        require(post_run.get("running_revision") == pre_run.get("running_revision"),
                f"revision mismatch after restart: {post_run} vs {pre_run}")
        require(post_run.get("running_gen") == pre_run.get("running_gen"),
                f"generation mismatch after restart: {post_run} vs {pre_run}")
        require(post_run.get("mode") == "enforce" and post_run.get("window_ms") == "700",
                f"policy mismatch after restart: {post_run}")
        require("dport=2323" in post_blk, f"port block lost after restart: {post_blk}")

        # Continue traffic briefly after recovery, then collect stats.
        time.sleep(0.5)
        stats = probe.stop_and_collect()

        require(stats["tcp_sent"] >= 15 and stats["tcp_ok"] == stats["tcp_sent"],
                f"TCP session impact during crash/restart: {stats}")
        require(stats["udp_sent"] >= 15 and stats["udp_ok"] == stats["udp_sent"],
                f"UDP traffic impact during crash/restart: {stats}")
        require(stats["forbid_udp_sent"] >= 3 and stats["forbid_udp_leaked"] == 0,
                f"forbidden UDP leaked during crash/restart: {stats}")
        require(stats["forbid_tcp_sent"] >= 3 and stats["forbid_tcp_leaked"] == 0,
                f"forbidden TCP leaked during crash/restart: {stats}")

        # 3. SIGKILL during unconfirmed TX_PENDING trial -> restart after expiry must restore confirmed policy.
        require(_call(sock, "SET window-ms 1200").startswith("OK"), "SET window-ms 1200 failed")
        trial_reply = _call(sock, "COMMIT 2 PERSIST restart-trial")
        require(trial_reply.startswith(("OK committed-confirmed", "OK preparing-commit")), f"COMMIT 2 failed: {trial_reply}")
        wait_for_commit(lambda c: _call(sock, c))
        proc.send_signal(signal.SIGKILL)
        proc.wait(timeout=5)
        time.sleep(2.3)

        t_spawn2 = time.monotonic()
        proc, sock, pins, log = _start_host_daemon(root, bpffs, append=True)
        _wait_status(sock, proc, log, lambda r: "health=ready" in r, "TX_PENDING rollback recovery")
        t_trial_recovery_ms = (time.monotonic() - t_spawn2) * 1000.0
        rb_run = _kv(_call(sock, "GET running"))
        require(rb_run.get("pending_confirm") == "0", f"expected pending_confirm=0 after rollback: {rb_run}")
        require(rb_run.get("window_ms") == "700", f"expected rollback to window_ms=700: {rb_run}")

        require(_call(sock, "DETACH").startswith("OK"), "DETACH failed")
        proc.terminate()
        proc.wait(timeout=5)

        report = {
            "ok": True,
            "build_dir": str(BUILD),
            "socket_ready_ms": round(t_socket_ms, 1),
            "health_ready_ms": round(t_ready_ms, 1),
            "total_recovery_ms_incl_500ms_downtime": round(total_recovery_ms, 1),
            "tx_pending_rollback_recovery_ms": round(t_trial_recovery_ms, 1),
            "traffic": stats,
        }
        print(json.dumps(report, indent=2), flush=True)
    finally:
        if proc and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def main():
    require(os.geteuid() == 0, "root is required for Host attachment and network namespaces")
    for kind in ("mnt", "net"):
        require(os.readlink(f"/proc/self/ns/{kind}") != os.readlink(f"/proc/1/ns/{kind}"),
                "run with unshare --mount --net --propagation private")
    Path("/proc/sys/net/ipv4/ip_forward").write_text("0\n")
    with tempfile.TemporaryDirectory(prefix="lapis-restart-live-") as tmp:
        root = Path(tmp)
        bpffs = root / "bpf"
        bpffs.mkdir()
        run("/usr/bin/mount", "-t", "bpf", "bpf", bpffs)
        peer = subprocess.Popen(["/usr/bin/unshare", "--net", "/bin/sleep", "180"])
        try:
            setup_network(peer)
            run_restart_scenarios(root, bpffs, peer)
        finally:
            peer.terminate()
            peer.wait(timeout=5)
            run("/usr/bin/umount", bpffs)


if __name__ == "__main__":
    main()

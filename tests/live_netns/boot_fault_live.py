"""Isolated VM-reboot, corrupt-config, storage-unavailable, and power-loss simulation.

Tests (inside private mount + network namespaces):
  1. Cold boot sequence: fresh bpffs + fresh /run, persisted config + --append-log
     recovers confirmed enforce policy, services, and traffic filtering.
  2. Corrupt config at boot: malformed syntax, out-of-range value, and embedded NUL
     are rejected cleanly as a whole (fail-closed, non-zero exit, no partial policy).
  3. Storage / mount unavailable at boot:
     - bpffs not mounted at --pin-dir -> clean startup rejection.
     - read-only /var/lib/lapis or /var/log/lapis mount -> clean startup rejection.
  4. Power-loss simulation:
     - Sudden SIGKILL + volatile bpffs/run wipe + truncated JSONL tail in event log:
       reboot recovers policy, repairs JSONL newline boundary, and enforces rules.
     - Power loss during unconfirmed TX_PENDING trial:
       reboot restores the last confirmed policy (not the unconfirmed trial).

Run after `make all`:
  sudo unshare --mount --net --propagation private python3 tests/live_netns/boot_fault_live.py
"""

import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests" / "harness"))
from live_harness import BUILD, HOST, PEER, require, run, setup_network, wait_for, wait_for_commit


def _call(sock: Path, command: str) -> str:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(5)
        client.connect(str(sock))
        client.sendall((command + "\n").encode())
        client.shutdown(socket.SHUT_WR)
        with client.makefile("r") as reply:
            return reply.read().strip()


def _kv(reply: str) -> dict:
    return dict(item.split("=", 1) for item in reply.split()[1:] if "=" in item)


def _spawn_daemon(run_dir: Path, lib_dir: Path, log_dir: Path, bpffs: Path, *, append: bool = True):
    pins = bpffs / "lapis"
    sock = run_dir / "lapisd.sock"
    stderr_log = run_dir / "daemon.stderr"
    cmd = [
        str(BUILD / "lapis_run"),
        str(BUILD / "lapis.bpf.o"),
        "--host", "laphost",
        str(log_dir / "lapis.jsonl"),
        "--append-log" if append else "--replace-log",
        "--control-socket", str(sock),
        "--config", str(lib_dir / "config"),
        "--audit", str(log_dir / "lapisd.audit"),
        "--pin-dir", str(pins),
        "--tc-lease", str(run_dir / "tc_lease.json"),
    ]
    with stderr_log.open("a") as fh:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=fh)
    return proc, sock, pins, stderr_log


def _wait_ready(sock: Path, proc: subprocess.Popen, stderr_log: Path, timeout: float = 15.0):
    def probe():
        require(proc.poll() is None, f"daemon exited unexpectedly:\n{stderr_log.read_text()}")
        try:
            return _call(sock, "STATUS")
        except (FileNotFoundError, ConnectionRefusedError, TimeoutError, OSError):
            return ""
    wait_for(probe, lambda r: "attached=yes" in r and "health=ready" in r, "boot health=ready", timeout=timeout)


def _simulate_reboot_volatile_wipe(run_dir: Path, bpffs: Path):
    """Simulate a VM reboot by unmounting/remounting bpffs and clearing /run."""
    run("/usr/bin/umount", bpffs)
    run("/usr/bin/mount", "-t", "bpf", "bpf", bpffs)
    for child in run_dir.iterdir():
        if child.is_dir():
            shutil.rmtree(child)
        else:
            child.unlink()


def _udp_probe(peer_proc: subprocess.Popen, port: int, expect_reply: bool) -> bool:
    srv_code = f"""
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(1.5)
    s.bind(({HOST!r}, {port}))
    print('ready', flush=True)
    try:
        d, a = s.recvfrom(128)
        s.sendto(d, a)
    except TimeoutError:
        pass
"""
    cli_code = f"""
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(0.3)
    s.sendto(b'boot-probe', ({HOST!r}, {port}))
    try:
        print('ok' if s.recvfrom(128)[0] == b'boot-probe' else 'bad')
    except TimeoutError:
        print('timeout')
"""
    with subprocess.Popen(["/usr/bin/python3", "-c", srv_code], stdout=subprocess.PIPE, text=True) as srv:
        require(srv.stdout.readline().strip() == "ready", "probe server did not start")
        res = subprocess.run(
            ["/usr/bin/nsenter", f"--net=/proc/{peer_proc.pid}/ns/net", "--", "/usr/bin/python3", "-c", cli_code],
            capture_output=True, text=True, check=True, timeout=5,
        ).stdout.strip()
        srv.wait(timeout=4)
    return (res == "ok") == expect_reply


def test_corrupt_configs_rejected(run_dir: Path, lib_dir: Path, log_dir: Path, bpffs: Path):
    cfg_path = lib_dir / "config"
    backup = cfg_path.read_bytes()
    try:
        for label, bad_bytes in (
            ("invalid_syntax", b"version=10\nmode=enforce\ngarbage_key_without_equals\n"),
            ("out_of_range", b"version=10\nmode=enforce\nwindow_ms=99999999\n"),
            ("embedded_nul", b"version=10\nmode=enforce\nwindow_ms=700\x00extra=1\n"),
        ):
            cfg_path.write_bytes(bad_bytes)
            proc, _, pins, _ = _spawn_daemon(run_dir, lib_dir, log_dir, bpffs, append=True)
            rc = proc.wait(timeout=10)
            require(rc != 0, f"corrupt config ({label}) was accepted at boot!")
            require(not (pins / "links/xdp").exists(), f"corrupt config ({label}) left XDP pins behind")
    finally:
        cfg_path.write_bytes(backup)


def test_storage_unavailable(run_dir: Path, lib_dir: Path, log_dir: Path, bpffs: Path, root: Path):
    # 1. bpffs not mounted (plain directory on tmpfs instead of bpf filesystem)
    unmounted_bpf = root / "unmounted_bpf"
    unmounted_bpf.mkdir(exist_ok=True)
    proc, _, _, _ = _spawn_daemon(run_dir, lib_dir, log_dir, unmounted_bpf, append=True)
    rc = proc.wait(timeout=10)
    require(rc != 0, "daemon started even though bpffs was not mounted at --pin-dir")

    # 2. Read-only storage mount for log_dir
    ro_mount = root / "ro_logs"
    ro_mount.mkdir(exist_ok=True)
    run("/usr/bin/mount", "-t", "tmpfs", "-o", "size=4M", "tmpfs", ro_mount)
    try:
        run("/usr/bin/mount", "-o", "remount,ro", ro_mount)
        proc, _, _, _ = _spawn_daemon(run_dir, lib_dir, ro_mount, bpffs, append=True)
        rc = proc.wait(timeout=10)
        require(rc != 0, "daemon started with read-only log storage")
    finally:
        run("/usr/bin/umount", ro_mount)


def run_scenarios(root: Path, bpffs: Path, peer_proc: subprocess.Popen):
    run_dir = root / "run"
    lib_dir = root / "var_lib"
    log_dir = root / "var_log"
    for d in (run_dir, lib_dir, log_dir):
        d.mkdir()

    # Initial setup: configure enforce policy, confirm, and verify traffic.
    proc, sock, _, stderr_log = _spawn_daemon(run_dir, lib_dir, log_dir, bpffs, append=False)
    try:
        _wait_ready(sock, proc, stderr_log)
        require(_call(sock, "SET mode enforce").startswith("OK"), "SET mode enforce failed")
        require(_call(sock, "SET flag udp-defdrop 1").startswith("OK"), "SET udp-defdrop failed")
        require(_call(sock, "SET window-ms 700").startswith("OK"), "SET window-ms failed")
        require(_call(sock, f"SET service add {HOST} 19001 udp server").startswith("OK"), "SET service failed")
        c_rep = _call(sock, "COMMIT 30 PERSIST boot-init")
        require(c_rep.startswith(("OK committed-confirmed", "OK preparing-commit")), f"COMMIT failed: {c_rep}")
        wait_for_commit(lambda c: _call(sock, c))
        require(_call(sock, "CONFIRM PERSIST boot-init").startswith("OK confirmed"), "CONFIRM failed")
        wait_for(lambda: _kv(_call(sock, "GET running")).get("pending_confirm"),
                 lambda v: v == "0", "initial confirm persistence")

        pre_rev = _kv(_call(sock, "GET running")).get("running_revision")
        require(_call(sock, "DETACH").startswith("OK"), "DETACH failed")
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        raise

    # Scenario A: Cold reboot (wipe volatile bpffs + /run) -> must recover persisted policy.
    _simulate_reboot_volatile_wipe(run_dir, bpffs)
    proc, sock, _, stderr_log = _spawn_daemon(run_dir, lib_dir, log_dir, bpffs, append=True)
    try:
        _wait_ready(sock, proc, stderr_log)
        boot_run = _kv(_call(sock, "GET running"))
        require(boot_run.get("running_revision") == pre_rev, f"revision lost across reboot: {boot_run}")
        require(boot_run.get("mode") == "enforce" and boot_run.get("window_ms") == "700",
                f"policy lost across reboot: {boot_run}")
        require(_udp_probe(peer_proc, 19001, True), "allowed UDP service failed after cold reboot")
        require(_udp_probe(peer_proc, 19999, False), "forbidden UDP leaked after cold reboot")
        require(_call(sock, "DETACH").startswith("OK"), "DETACH failed")
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        raise

    # Scenario B: Corrupt config & unavailable storage at boot.
    _simulate_reboot_volatile_wipe(run_dir, bpffs)
    test_corrupt_configs_rejected(run_dir, lib_dir, log_dir, bpffs)
    test_storage_unavailable(run_dir, lib_dir, log_dir, bpffs, root)

    # Scenario C: Power-loss simulation (SIGKILL during TX_PENDING + truncated JSONL tail + volatile wipe).
    proc, sock, _, stderr_log = _spawn_daemon(run_dir, lib_dir, log_dir, bpffs, append=True)
    try:
        _wait_ready(sock, proc, stderr_log)
        require(_call(sock, "SET window-ms 1500").startswith("OK"), "SET window-ms 1500 failed")
        t_rep = _call(sock, "COMMIT 30 PERSIST boot-trial")
        require(t_rep.startswith(("OK committed-confirmed", "OK preparing-commit")), f"COMMIT failed: {t_rep}")
        wait_for_commit(lambda c: _call(sock, c))
        # Sudden power cut: SIGKILL + truncated unterminated JSON line in event log + wipe volatile bpffs/run.
        proc.send_signal(signal.SIGKILL)
        proc.wait(timeout=5)
    except Exception:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        raise

    with (log_dir / "lapis.jsonl").open("ab") as fh:
        fh.write(b'{"ev":"window","truncated_power_loss":1')  # no trailing newline

    _simulate_reboot_volatile_wipe(run_dir, bpffs)
    proc, sock, _, stderr_log = _spawn_daemon(run_dir, lib_dir, log_dir, bpffs, append=True)
    try:
        _wait_ready(sock, proc, stderr_log)
        rec_run = _kv(_call(sock, "GET running"))
        require(rec_run.get("running_revision") == pre_rev, f"power-loss restored wrong revision: {rec_run}")
        require(rec_run.get("window_ms") == "700", f"power-loss kept unconfirmed trial: {rec_run}")
        require(rec_run.get("mode") == "enforce", f"power-loss lost enforce mode: {rec_run}")
        require(_udp_probe(peer_proc, 19001, True), "allowed UDP failed after power-loss reboot")
        require(_udp_probe(peer_proc, 19999, False), "forbidden UDP leaked after power-loss reboot")

        # Verify subsequent JSONL records after truncated tail are valid JSON on their own line.
        lines = (log_dir / "lapis.jsonl").read_text(encoding="utf-8", errors="replace").splitlines()
        last_line = lines[-1]
        parsed = json.loads(last_line)
        require(isinstance(parsed, dict) and "ev" in parsed, f"post-recovery JSONL line invalid: {last_line}")

        require(_call(sock, "DETACH").startswith("OK"), "DETACH failed")
        proc.terminate()
        proc.wait(timeout=5)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)

    print(json.dumps({
        "ok": True,
        "scope_note": "Simulated in private mount+net namespaces on single kernel (not physical power loss or VM reboot)",
        "build_dir": str(BUILD),
        "volatile_wipe_restart_recovery": "PASS",
        "corrupt_config_startup_rejection": "PASS",
        "storage_unavailable_startup_rejection": "PASS",
        "sigkill_truncated_log_recovery": "PASS",
    }, indent=2), flush=True)


def main():
    require(os.geteuid() == 0, "root is required for Host attachment and network namespaces")
    for kind in ("mnt", "net"):
        require(os.readlink(f"/proc/self/ns/{kind}") != os.readlink(f"/proc/1/ns/{kind}"),
                "run with unshare --mount --net --propagation private")
    Path("/proc/sys/net/ipv4/ip_forward").write_text("0\n")
    with tempfile.TemporaryDirectory(prefix="lapis-boot-fault-") as tmp:
        root = Path(tmp)
        bpffs = root / "bpf"
        bpffs.mkdir()
        run("/usr/bin/mount", "-t", "bpf", "bpf", bpffs)
        peer = subprocess.Popen(["/usr/bin/unshare", "--net", "/bin/sleep", "180"])
        try:
            setup_network(peer)
            run_scenarios(root, bpffs, peer)
        finally:
            peer.terminate()
            peer.wait(timeout=5)
            run("/usr/bin/umount", bpffs)


if __name__ == "__main__":
    main()

"""Exercise real private-tmpfs exhaustion and scoped EDQUOT fault injection."""
import errno
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests" / "harness"))
from live_harness import require, run, wait_for
from soak_live import receive, stop


def exercise(kind, state, config, proc, children, client, call, commit, udp, snapshot, argv, env):
    fillers = []
    failures = []
    quota = kind.startswith("quota")
    readonly = kind == "read-only"
    trigger = state / "quota-trigger"

    def exhaust():
        if readonly:
            # Per-mount read-only transition: existing logs stay on their
            # separate writable mount; new policy writes must receive EROFS.
            run('/usr/bin/mount', '--bind', config.parent, config.parent)
            run('/usr/bin/mount', '-o', 'remount,bind,ro', config.parent)
            require(os.statvfs(config.parent).f_flag & os.ST_RDONLY, "mount remained writable")
        elif quota:
            trigger.touch()
        elif kind == "inodes":
            for number in range(1024):
                path = config.parent / f"fill-{number}"
                try:
                    path.touch(exist_ok=False)
                    fillers.append(path)
                except OSError as error:
                    require(error.errno == errno.ENOSPC, "unexpected inode exhaustion error")
                    break
            else:
                raise RuntimeError("inode limit was not reached")
        else:
            path = config.parent / "fill-bytes"
            fillers.append(path)
            try:
                with path.open("wb", buffering=0) as stream:
                    for _ in range(32):
                        stream.write(b"x" * (1024 * 1024))
            except OSError as error:
                require(error.errno == errno.ENOSPC, "unexpected byte exhaustion error")
            else:
                raise RuntimeError("byte limit was not reached")
        fs = os.statvfs(config.parent)
        if kind == "inodes":
            require(fs.f_favail == 0 and fs.f_bavail > 0, "did not isolate inode exhaustion")
        if kind == "bytes":
            require(fs.f_bavail == 0 and fs.f_favail > 0, "did not isolate byte exhaustion")
        if quota:
            require(fs.f_bavail > 0 and fs.f_favail > 0, "quota case cannot have a full filesystem")
        return {"available_bytes": fs.f_bavail * fs.f_frsize, "available_inodes": fs.f_favail}

    def release():
        if readonly:
            run('/usr/bin/umount', config.parent)
        trigger.unlink(missing_ok=True)
        while fillers:
            fillers.pop().unlink()

    def running():
        return dict(item.split("=", 1) for item in call("GET running").split()[1:])

    def probes(label, allow):
        require(udp(9000) == allow and not udp(9999), f"{label}: policy changed unexpectedly")
        client.stdin.write(json.dumps({"mode": "enforce", "phase": label, "seconds": 2}) + "\n")
        client.stdin.flush()
        require(receive(client, timeout=10)["phase_done"] == "enforce", "HTTP/DNS workload failed")

    def failure_snapshot(label):
        time.sleep(1.2)  # Let filesystem sampling complete; errno must survive retries.
        data = snapshot()
        (state / f"{label}-snapshot.json").write_text(json.dumps(data, indent=2) + "\n")
        require(data["storage"]["config"]["state"] == "error", "WebUI hid configuration write failure")
        expected = errno.EROFS if readonly else errno.EDQUOT if quota else errno.ENOSPC
        require(data["storage"]["config"].get("persistence_errno") == expected,
                "configuration persistence errno was lost")
        failures.append(data)
        return data

    old = config.read_bytes()
    old_generation = running()["running_gen"]
    call("SET service delete 192.168.20.3 9000 udp")
    call("SET window-ms 1200")
    first_limits = exhaust()
    began = time.monotonic()
    commit(30, confirm=False, await_activation=False)
    commit_ack_s = time.monotonic() - began
    failed = wait_for(running, lambda row: row.get("commit_preparation") == "failed", "failed COMMIT journal")
    require(failed["running_gen"] == old_generation and failed["pending_confirm"] == "0",
            "failed journal changed generation or started a trial")
    require(config.read_bytes() == old, "failed COMMIT replaced running config")
    failure_snapshot("commit-failed")
    probes("commit-failed", True)
    release()

    commit(30, confirm=False)
    active_generation = running()["running_gen"]
    require(active_generation != old_generation and not udp(9000), "explicit retry did not activate candidate")
    second_limits = exhaust()
    began = time.monotonic()
    reply = call("CONFIRM")
    confirm_ack_s = time.monotonic() - began
    require("persistence=pending" in reply, "CONFIRM hid asynchronous persistence")
    wait_for(running, lambda row: row.get("persistence") == "retrying", "confirmation persistence retry")
    pending = failure_snapshot("confirm-retrying")
    require(pending["status"]["pending_confirm"] and pending["status"]["confirm_recovery"] == "saving",
            "WebUI reported saved while persistence failed")
    require(config.read_bytes() == old, "failed CONFIRM replaced running file")
    probes("confirm-retrying", False)
    require(running()["pending_confirm"] == "1", "persistence completed while failure remained")
    release()
    saved = wait_for(running, lambda row: row.get("pending_confirm") == "0" and row.get("persistence") == "idle",
                     "automatic confirmation persistence recovery")
    require(saved["running_gen"] == active_generation and config.read_bytes() != old,
            "recovered save has the wrong policy")
    recovered = wait_for(snapshot, lambda data: data["storage"]["config"].get("persistence_errno") == 0 and
                         data["storage"]["config"]["state"] != "error", "storage error cleared after successful save")
    probes("recovered", False)

    proc.send_signal(signal.SIGKILL)
    proc.wait(timeout=5)
    with (state / "restarted.stderr").open("w") as log:
        restarted = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=env)
    children.append(restarted)

    def restored():
        require(restarted.poll() is None, "restart after storage recovery failed")
        try:
            return running()
        except RuntimeError:
            return {}

    wait_for(restored, lambda row: row.get("mode") == "enforce" and row.get("window_ms") == "1200" and
             row.get("pending_confirm") == "0", "saved policy after restart")
    probes("restarted", False)
    stop(restarted)
    transactions = [json.loads(line) for line in (state / "transactions.jsonl").read_text().splitlines()]
    require(transactions and all(row["ok"] for row in transactions), "legitimate transaction or deny probe failed")
    report = {"status": "PASS", "scenario": kind, "commit_ack_s": commit_ack_s, "confirm_ack_s": confirm_ack_s,
              "commit_failed_without_activation": True, "confirmed_policy_preserved_while_retrying": True,
              "saved_policy_restart_verified": True, "commit_limits": first_limits, "confirmation_limits": second_limits,
              "http_success": sum(row["kind"] == "http" for row in transactions),
              "dns_success": sum(row["kind"] == "dns" for row in transactions),
              "failure_snapshots": [row["storage"]["config"] for row in failures],
              "recovered_storage": recovered["storage"]["config"],
              "limitation": ("Read-only bind remount of a private configuration volume; logs remain writable. No physical disk or power-loss test." if readonly else
                             "Private 16 MiB tmpfs for real inode/byte exhaustion; EDQUOT is simulated at create or fsync, not a configured per-user quota. Native XDP on veth.")}
    (state / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report), flush=True)

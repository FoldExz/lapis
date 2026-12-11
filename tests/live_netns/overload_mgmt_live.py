"""Exercise overload telemetry and the management reserve with a benign TCP echo."""

import json
from pathlib import Path
import socket
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests" / "harness"))
from live_harness import HOST, NSENTER, PEER, require, run_isolated, wait_for


def exchange(listener, peer):
    listener.settimeout(4)
    command = """
import socket, sys
with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=3) as conn:
    conn.sendall(b'lapis-management')
    assert conn.makefile('rb').readline() == b'lapis-ok\\n'
"""
    argv = [NSENTER, f"--net=/proc/{peer.pid}/ns/net", "--", "/usr/bin/python3", "-c", command,
            HOST, str(listener.getsockname()[1])]
    with subprocess.Popen(argv, stderr=subprocess.PIPE, text=True) as client:
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(3)
            require(conn.makefile("rb").read(len(b"lapis-management")) == b"lapis-management", "missing request")
            conn.sendall(b"lapis-ok\n")
        _, err = client.communicate(timeout=4)
        require(client.returncode == 0, f"management client failed: {err}")


def evidence(instance, gen):
    rows = [json.loads(line) for line in (instance.root / "events").read_text().splitlines(keepends=True)
            if line.endswith("\n")]
    reserved = max((row.get("mgmt_pass", 0) for row in rows if row.get("ev") == "verdict"), default=0)
    sampled = any(row.get("ev") == "window" and row.get("window_gen_id") == gen and row.get("valid") == 1 and
                  row.get("sketch_factor") == 4 and row.get("sampled_cpus", 0) > 0 and row.get("macro_engine") == "r-plus"
                  for row in rows)
    return reserved, sampled


def scenarios(instance, peer):
    lease = instance.root / "tc_lease.json"
    instance.start("--enforce", "--tc-lease", lease, host="laphost")
    instance.ready()
    with socket.create_server((HOST, 0)) as listener:
        port = listener.getsockname()[1]
        for cmd in ("SET flag challenge 0", "SET reserve tcp 0", "SET gcra l3 tcp 1 1", "SET gcra l4 tcp 1 1",
                    "SET overload 1 4", f"SET management {PEER} {HOST} {port} 1000 20"):
            instance.expect(cmd, "OK candidate changed")
        instance.commit(60)
        instance.confirm()
        gen = instance.tx()["active_gen_id"]
        instance.ready()
        exchange(listener, peer)
        wait_for(lambda: evidence(instance, gen), lambda result: result[0] > 0 and result[1],
                 "reserved TCP packets and sampled window")
    print("PASS management TCP echo completed with a one-packet ordinary burst", flush=True)
    print("PASS window telemetry recorded factor 4 and the LAPIS-R fallback", flush=True)


if __name__ == "__main__":
    run_isolated(scenarios)

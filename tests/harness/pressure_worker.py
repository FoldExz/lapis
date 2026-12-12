"""Bounded pressure workers for soak_live.py, exclusively in isolated netns.

State injection tests real kernel LRU behavior. It bypasses packet admission and
does not establish that a remote attacker can create those entries.
"""

import argparse
import ctypes
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import socket
import struct
import sys
import time

_LIVE_NETNS = str(Path(__file__).resolve().parents[1] / "live_netns")
if _LIVE_NETNS not in sys.path:
    sys.path.insert(0, _LIVE_NETNS)

from live_harness import BPFTOOL, PROTECTED, require, run
from soak_live import PAYLOAD, emit


def ramp_pressure():
    profile = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("192.168.10.101", 0))
        for rate in (100, 200, 300, 400, 500, 550, 650, 950, 1200):
            started = time.monotonic()
            sent = 0
            while time.monotonic() < started + 5:
                due = started + sent / rate
                if due > time.monotonic():
                    time.sleep(due - time.monotonic())
                if time.monotonic() >= started + 5:
                    break
                sock.sendto(b"LAPIS isolated unmatched UDP ramp".ljust(64, b"."), (PROTECTED, 9999))
                sent += 1
            elapsed = time.monotonic() - started
            require(sent >= rate * elapsed * 0.9, "generator did not achieve the prescribed ramp")
            profile.append({"requested_pps": rate, "sent": sent, "elapsed_s": elapsed})
    emit({"status": "ready", "kind": "network_ramp", "source": "192.168.10.101",
          "destination": f"{PROTECTED}:9999", "profile": profile,
          "limits": "Unmatched UDP attempts are already denied by service policy. This is not an evasion demonstration."})
    require(sys.stdin.readline().strip() == "stop", "missing ramp completion command")
    emit({"status": "released"})


def session_pressure():
    connections = []
    started = time.monotonic()
    try:
        for _ in range(64):
            connection = HTTPConnection(PROTECTED, 8080, timeout=2)
            connections.append(connection)
            connection.request("GET", "/held-session")
            response = connection.getresponse()
            require(response.status == 200 and response.read() == PAYLOAD, "held HTTP session failed")
            time.sleep(0.2)
        emit({"status": "ready", "kind": "sessions", "established_http_sessions": len(connections),
              "setup_s": time.monotonic() - started, "new_connections_per_second_max": 5,
              "workload": "HTTP/1.1 sessions held open after one valid response"})
        require(sys.stdin.readline().strip() == "stop", "missing session release command")
        emit({"status": "released", "elapsed_s": time.monotonic() - started})
    finally:
        for connection in connections:
            connection.close()


def owned_maps(pid):
    require(os.readlink(f"/proc/{pid}/ns/net") == os.readlink("/proc/self/ns/net"),
            "state worker and daemon must share the isolated router namespace")
    command = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
    require(b"--pin-dir" not in command and b"lapout" in command and b"lapin" in command,
            "state pressure requires an unpinned isolated inline test daemon")
    found = {}
    for info in Path(f"/proc/{pid}/fdinfo").iterdir():
        try:
            lines = info.read_text().splitlines()
        except FileNotFoundError:
            continue  # A control connection can close while descriptors are enumerated.
        fields = dict(line.split(":", 1) for line in lines if ":" in line)
        if "map_id" not in fields or fields.get("map_type", "").strip() != "9":
            continue
        metadata = json.loads(run(BPFTOOL, "-j", "map", "show", "id", fields["map_id"].strip()))
        if metadata["name"] in ("tcp_flow", "udp_assoc"):
            found[metadata["name"]] = metadata
    require(set(found) == {"tcp_flow", "udp_assoc"}, "could not identify both test-owned LRU maps")
    return found


def state_pressure(pid):
    lib = ctypes.CDLL("libbpf.so.1", use_errno=True)
    lib.bpf_map_get_fd_by_id.argtypes = [ctypes.c_uint32]
    lib.bpf_map_get_fd_by_id.restype = ctypes.c_int
    lib.bpf_map_update_elem.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64]
    lib.bpf_map_lookup_elem.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
    lib.bpf_map_get_next_key.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
    started = time.monotonic()
    results = {}
    for name, metadata in owned_maps(pid).items():
        expected_key = 12 if name == "tcp_flow" else 16
        require(metadata["type"] == "lru_hash" and metadata["bytes_key"] == expected_key and metadata["bytes_value"] == 8,
                f"unexpected map schema: {metadata}")
        capacity = metadata["max_entries"]
        require(0 < capacity <= 131072, "unexpected pressure map capacity")
        fd = lib.bpf_map_get_fd_by_id(metadata["id"])
        require(fd >= 0, "cannot open test-owned map")
        try:
            deadline = ctypes.c_uint64(time.monotonic_ns() + 300_000_000_000)

            def key(index, sentinel=False):
                # Only benchmarking/documentation address ranges. These entries
                # authorize no real client tuple used by the live probes.
                remote = 0xC613FFFF if sentinel else 0xC6120000 + index % 131072
                port = 65535 if sentinel else 10000 + index // 131072
                if name == "tcp_flow":
                    return ctypes.create_string_buffer(struct.pack("!IIHH", remote, 0xC0000201, port, 8080))
                return ctypes.create_string_buffer(struct.pack("!IIHHB3x", remote, 0xC0000201, port, 9000, 17))

            sentinel = key(0, sentinel=True)
            require(lib.bpf_map_update_elem(fd, sentinel, ctypes.byref(deadline), 0) == 0, "cannot seed LRU sentinel")
            inserted = 2 * capacity + 512
            for index in range(inserted):
                require(lib.bpf_map_update_elem(fd, key(index), ctypes.byref(deadline), 0) == 0,
                        f"LRU update failed: errno={ctypes.get_errno()}")
            value = ctypes.c_uint64()
            evicted = lib.bpf_map_lookup_elem(fd, sentinel, ctypes.byref(value)) != 0
            require(evicted, "pressure did not evict the cold sentinel")
            current = None
            count = 0
            while count <= 2 * capacity:
                following = ctypes.create_string_buffer(expected_key)
                if lib.bpf_map_get_next_key(fd, current, following):
                    break
                current = following
                count += 1
            require(capacity * 0.95 <= count <= capacity, f"unexpected map occupancy: {count}/{capacity}")
            results[name] = {"map_id": metadata["id"], "capacity": capacity, "observed_entries": count,
                             "successful_synthetic_updates": inserted, "cold_sentinel_evicted": evicted}
        finally:
            os.close(fd)
    emit({"status": "ready", "kind": "synthetic_state", "maps": results,
          "setup_s": time.monotonic() - started,
          "limits": "Direct writes to test-owned maps bypass packet admission. No remote exploitability claim."})
    require(sys.stdin.readline().strip() == "stop", "missing state worker completion command")
    emit({"status": "released", "elapsed_s": time.monotonic() - started,
          "state": "synthetic entries retained until test daemon teardown"})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("sessions", "state", "ramp"))
    parser.add_argument("--daemon-pid", type=int, required=True)
    args = parser.parse_args()
    require(os.geteuid() == 0 and os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net"),
            "pressure workers require a private network namespace")
    if args.kind == "sessions":
        session_pressure()
    elif args.kind == "ramp":
        ramp_pressure()
    else:
        state_pressure(args.daemon_pid)

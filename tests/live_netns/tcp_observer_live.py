"""Check TCP establishment telemetry against live Linux sockets.

Run after make all:
    sudo unshare --mount --net --propagation private python3 tests/live_netns/tcp_observer_live.py
"""

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests" / "harness"))
from live_harness import (
    IP, NSENTER, PROTECTED, Instance, peer_run, require, run, scoped_ipv4, wait_for,
)

HOST_IP = "192.168.10.2"
HOST_ALIAS = "192.168.10.99"
PEER_IP = "192.168.10.1"


def count(instance):
    reply = instance.expect("GET tcp-observer", "OK active=yes ")
    return int(reply.split("sk_established_cnt=", 1)[1])


def setup_host_network(peer):
    wait_for(lambda: os.readlink(f"/proc/{peer.pid}/ns/net"),
             lambda ns: ns != os.readlink("/proc/self/ns/net"), "peer namespace")
    run(IP, "link", "add", "laphost", "type", "veth", "peer", "name", "lappeer")
    run(IP, "link", "set", "lappeer", "netns", str(peer.pid))
    run(IP, "addr", "add", f"{HOST_IP}/24", "dev", "laphost")
    run(IP, "link", "set", "laphost", "up")
    peer_run(peer, IP, "addr", "add", f"{PEER_IP}/24", "dev", "lappeer")
    peer_run(peer, IP, "link", "set", "lappeer", "up")


def connect(listener, client, server_ip=PROTECTED, client_ip="127.0.0.1"):
    listener.settimeout(5)
    listener.bind((server_ip, 0))
    listener.listen()
    client.settimeout(5)
    client.bind((client_ip, 0))
    client.connect(listener.getsockname())


def peer_connect(peer, target_ip, target_port, *, defer_payload=False):
    script = f"""
import socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.settimeout(5)
    s.bind(({PEER_IP!r}, 0))
    s.connect(({target_ip!r}, {target_port}))
    print("connected", flush=True)
    if {defer_payload!r}:
        sys.stdin.readline()
        s.sendall(b"r")
    s.recv(1)
"""
    proc = subprocess.Popen(
        [NSENTER, f"--net=/proc/{peer.pid}/ns/net", "--", "/usr/bin/python3", "-c", script],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    line = proc.stdout.readline().strip()
    if line != "connected":
        err = proc.stderr.read()
        proc.kill()
        proc.wait(timeout=5)
        raise RuntimeError(f"peer connect to {target_ip}:{target_port} failed: {err}")
    return proc


def host_scenarios(instance, peer):
    instance.start("--tcp-observer-cgroup", "/sys/fs/cgroup", host="laphost")
    instance.ready()
    wait_for(lambda: scoped_ipv4(instance), lambda addrs: HOST_IP in addrs,
             "host address in local_scope_map")
    require(count(instance) == 0, "new host observer has a nonzero count")

    # H1: passive IPv4 connection to host interface IP (non-default 192.168.10.2)
    with socket.socket() as listener:
        listener.settimeout(5)
        listener.bind((HOST_IP, 0))
        listener.listen()
        port = listener.getsockname()[1]
        cproc = peer_connect(peer, HOST_IP, port)
        try:
            conn, _ = listener.accept()
            with conn:
                wait_for(lambda: count(instance), lambda v: v == 1, "host passive IPv4 establishment")
                conn.sendall(b"x")
        finally:
            cproc.wait(timeout=5)
    print("PASS Host mode counted passive IPv4 TCP establishment on non-default IP", flush=True)

    # H2: passive TCP_DEFER_ACCEPT in Host mode
    with socket.socket() as listener:
        listener.setsockopt(socket.IPPROTO_TCP, socket.TCP_DEFER_ACCEPT, 20)
        listener.bind((HOST_IP, 0))
        listener.listen()
        port = listener.getsockname()[1]
        cproc = peer_connect(peer, HOST_IP, port, defer_payload=True)
        try:
            listener.settimeout(0.25)
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                pass
            else:
                conn.close()
                raise RuntimeError("host listener accepted deferred connection before payload")
            require(count(instance) == 1, "host deferred ACK counted before TCP_ESTABLISHED")
            cproc.stdin.write("\n")
            cproc.stdin.flush()
            listener.settimeout(5)
            conn, _ = listener.accept()
            with conn:
                require(conn.recv(1) == b"r", "host listener did not receive deferred payload")
                wait_for(lambda: count(instance), lambda v: v == 2, "host deferred TCP establishment")
                conn.sendall(b"x")
        finally:
            cproc.wait(timeout=5)
    print("PASS Host mode counted TCP_DEFER_ACCEPT only after payload completed establishment", flush=True)

    # H3: dual-stack AF_INET6 listener receiving IPv4 client connection
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        listener.settimeout(5)
        listener.bind(("", 0))
        listener.listen()
        port = listener.getsockname()[1]
        cproc = peer_connect(peer, HOST_IP, port)
        try:
            conn, _ = listener.accept()
            with conn:
                wait_for(lambda: count(instance), lambda v: v == 3, "host dual-stack IPv4-mapped establishment")
                conn.sendall(b"x")
        finally:
            cproc.wait(timeout=5)
    print("PASS Host mode counted dual-stack AF_INET6 IPv4-mapped establishment", flush=True)

    # H4: loopback connection to default PROTECTED IP (on lo, not laphost) must not be counted
    with socket.socket() as listener, socket.socket() as client:
        connect(listener, client, server_ip=PROTECTED, client_ip=PROTECTED)
        conn, _ = listener.accept()
        with conn:
            time.sleep(0.2)
            require(count(instance) == 3, "host observer counted out-of-scope loopback IP")
    print("PASS Host mode ignored TCP connection on non-attached loopback IP", flush=True)

    # H5: dynamic IP alias added to laphost via Netlink local_scope_map update
    run(IP, "addr", "add", f"{HOST_ALIAS}/24", "dev", "laphost")
    wait_for(lambda: scoped_ipv4(instance), lambda addrs: HOST_ALIAS in addrs,
             "dynamic host alias in local_scope_map")
    with socket.socket() as listener:
        listener.settimeout(5)
        listener.bind((HOST_ALIAS, 0))
        listener.listen()
        port = listener.getsockname()[1]
        cproc = peer_connect(peer, HOST_ALIAS, port)
        try:
            conn, _ = listener.accept()
            with conn:
                wait_for(lambda: count(instance), lambda v: v == 4, "host dynamic alias establishment")
                conn.sendall(b"x")
        finally:
            cproc.wait(timeout=5)
    print("PASS Host mode counted TCP establishment on dynamically added IP alias", flush=True)


def scenarios(instance):
    require(count(instance) == 0, "new observer has a nonzero count")
    with socket.socket() as listener, socket.socket() as client:
        connect(listener, client)
        peer, _ = listener.accept()
        with peer:
            wait_for(lambda: count(instance), lambda value: value == 1, "idle TCP establishment")
    print("PASS an idle accepted TCP connection counted once", flush=True)

    with socket.socket() as listener, socket.socket() as client:
        listener.setsockopt(socket.IPPROTO_TCP, socket.TCP_DEFER_ACCEPT, 20)
        connect(listener, client)
        listener.settimeout(0.25)
        try:
            peer, _ = listener.accept()
        except TimeoutError:
            pass
        else:
            peer.close()
            raise RuntimeError("listener accepted the connection before payload")
        require(count(instance) == 1, "deferred ACK counted before TCP_ESTABLISHED")

        listener.settimeout(5)
        client.sendall(b"r")
        peer, _ = listener.accept()
        with peer:
            require(peer.recv(1) == b"r", "listener did not receive the payload")
            wait_for(lambda: count(instance), lambda value: value == 2, "deferred TCP establishment")
    print("PASS TCP_DEFER_ACCEPT counted only after payload completed establishment", flush=True)

    with socket.socket() as listener, socket.socket() as client:
        connect(listener, client, server_ip="127.0.0.1", client_ip=PROTECTED)
        peer, _ = listener.accept()
        with peer:
            wait_for(lambda: count(instance), lambda value: value == 3, "active TCP establishment")
    print("PASS active TCP establishment counted only the scoped client socket", flush=True)


def main():
    require(os.geteuid() == 0, "root is required for isolated networking and cgroup BPF")
    for kind in ("mnt", "net"):
        require(os.readlink(f"/proc/self/ns/{kind}") != os.readlink(f"/proc/1/ns/{kind}"),
                "run this test with unshare --mount --net --propagation private")
    run(IP, "link", "set", "lo", "up")
    run(IP, "address", "add", f"{PROTECTED}/32", "dev", "lo")
    with tempfile.TemporaryDirectory(prefix="lapis-tcp-observer-live-") as tmp:
        root = Path(tmp)
        bpffs = root / "bpf"
        bpffs.mkdir()
        run("/usr/bin/mount", "-t", "bpf", "bpf", bpffs)
        instance = Instance(root, bpffs)
        try:
            instance.start("--tcp-observer-cgroup", "/sys/fs/cgroup")
            scenarios(instance)
        finally:
            try:
                instance.stop()
            finally:
                run("/usr/bin/umount", bpffs)

    Path("/proc/sys/net/ipv4/ip_forward").write_text("0\n")
    with tempfile.TemporaryDirectory(prefix="lapis-tcp-observer-host-") as tmp:
        root = Path(tmp)
        bpffs = root / "bpf"
        bpffs.mkdir()
        run("/usr/bin/mount", "-t", "bpf", "bpf", bpffs)
        instance = Instance(root, bpffs)
        peer = subprocess.Popen(["/usr/bin/unshare", "--net", "/bin/sleep", "180"])
        try:
            setup_host_network(peer)
            host_scenarios(instance, peer)
        finally:
            try:
                instance.stop()
            finally:
                peer.terminate()
                peer.wait(timeout=5)
                run("/usr/bin/umount", bpffs)


if __name__ == "__main__":
    main()

"""Verify post-verification SYN containment + RFC 6269 CGNAT session survival + /24 L2 scaling.

Run after make all:
    sudo timeout 45 unshare --mount --net --propagation private python3 tests/live_netns/post_auth_cgnat_live.py
"""

import json
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import threading
import time

_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_ROOT / "tests" / "harness"))
sys.path.insert(0, str(_ROOT / "experiments" / "testbed" / "common"))
from live_harness import (
    BUILD, BPFTOOL, HOST, IP, NSENTER, PEER, peer_run, require, run, run_isolated, wait_for,
)
from bpf_metrics import parse_why_lookup

PEER_OTHER24 = "198.18.0.10"


def cls_why(instance, cls_name: str) -> dict[str, int]:
    raw = json.loads(run(BPFTOOL, "-j", "map", "lookup", "pinned", instance.pins / "maps/why_cnt",
                         "key", "hex", "00", "00", "00", "00"))
    return parse_why_lookup(raw).get(cls_name, {})


def checksum16(data: bytes) -> int:
    if len(data) & 1:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_syn(dst_mac: bytes, src_mac: bytes, src_ip: str, dst_ip: str, sport: int, dport: int) -> bytes:
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 1, 0x4000, 64, socket.IPPROTO_TCP, 0,
                         socket.inet_aton(src_ip), socket.inet_aton(dst_ip))
    ip_hdr = ip_hdr[:10] + struct.pack("!H", checksum16(ip_hdr)) + ip_hdr[12:]
    tcp_hdr = struct.pack("!HHIIBBHHH", sport, dport, 0x11223344, 0, 0x50, 0x02, 64240, 0, 0)
    pseudo = struct.pack("!4s4sBBH", socket.inet_aton(src_ip), socket.inet_aton(dst_ip), 0, socket.IPPROTO_TCP, 20)
    tcp_hdr = tcp_hdr[:16] + struct.pack("!H", checksum16(pseudo + tcp_hdr)) + tcp_hdr[18:]
    return dst_mac + src_mac + struct.pack("!H", 0x0800) + ip_hdr + tcp_hdr


def build_udp(dst_mac: bytes, src_mac: bytes, src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes) -> bytes:
    udp_len = 8 + len(payload)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + udp_len, 1, 0x4000, 64, socket.IPPROTO_UDP, 0,
                         socket.inet_aton(src_ip), socket.inet_aton(dst_ip))
    ip_hdr = ip_hdr[:10] + struct.pack("!H", checksum16(ip_hdr)) + ip_hdr[12:]
    udp_hdr = struct.pack("!HHHH", sport, dport, udp_len, 0)
    pseudo = struct.pack("!4s4sBBH", socket.inet_aton(src_ip), socket.inet_aton(dst_ip), 0, socket.IPPROTO_UDP, udp_len)
    udp_hdr = udp_hdr[:6] + struct.pack("!H", checksum16(pseudo + udp_hdr + payload))
    return dst_mac + src_mac + struct.pack("!H", 0x0800) + ip_hdr + udp_hdr + payload


def send_raw(peer, frames: list[bytes]):
    payload = "\n".join(f.hex() for f in frames)
    script = """
import socket, sys
frames = [bytes.fromhex(line) for line in sys.stdin.read().splitlines() if line]
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800)) as s:
    s.bind(("lappeer", 0x0800))
    for frame in frames:
        s.send(frame)
"""
    proc = subprocess.run(
        [NSENTER, f"--net=/proc/{peer.pid}/ns/net", "--", "/usr/bin/python3", "-c", script],
        input=payload, capture_output=True, text=True, timeout=10,
    )
    require(proc.returncode == 0, f"raw burst failed: {proc.stderr.strip()}")


def start_servers():
    stop_ev = threading.Event()
    tcp_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp_srv.bind((HOST, 0))
    tcp_srv.listen(64)
    tcp_srv.settimeout(0.2)

    udp_srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    udp_srv.bind((HOST, 9000))

    def handle_tcp(conn):
        with conn:
            conn.settimeout(8.0)
            while not stop_ev.is_set():
                try:
                    data = conn.recv(4096)
                except TimeoutError:
                    continue
                if not data:
                    break
                conn.sendall(data)

    def tcp_loop():
        while not stop_ev.is_set():
            try:
                conn, _ = tcp_srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=handle_tcp, args=(conn,), daemon=True).start()

    def udp_loop():
        while not stop_ev.is_set():
            try:
                ready, _, _ = select.select([udp_srv], [], [], 0.2)
                if not ready:
                    continue
                data, addr = udp_srv.recvfrom(2048)
                if data.startswith(b"benign-"):
                    udp_srv.sendto(data, addr)
            except OSError:
                if stop_ev.is_set():
                    break

    t1 = threading.Thread(target=tcp_loop, daemon=True)
    t2 = threading.Thread(target=udp_loop, daemon=True)
    t1.start()
    t2.start()
    return tcp_srv, udp_srv, stop_ev, (t1, t2)


def scenarios(instance, peer):
    peer_run(peer, IP, "addr", "add", f"{PEER_OTHER24}/24", "dev", "lappeer")
    run(IP, "route", "add", "198.18.0.0/24", "via", PEER, "dev", "laphost")
    peer_run(peer, IP, "link", "set", "dev", "lappeer", "xdpdrv",
             "obj", str(BUILD / "xdp_pass.bpf.o"), "sec", "xdp")

    host_mac = bytes.fromhex(json.loads(run(IP, "-j", "link", "show", "dev", "laphost"))[0]["address"].replace(":", ""))
    peer_mac = bytes.fromhex(json.loads(peer_run(peer, IP, "-j", "link", "show", "dev", "lappeer"))[0]["address"].replace(":", ""))

    tcp_srv, udp_srv, stop_ev, threads = start_servers()
    try:
        tcp_port = tcp_srv.getsockname()[1]
        lease = instance.root / "tc_lease.json"
        instance.start("--enforce", "--window-ms", "500", "--tc-lease", lease, host="laphost")
        instance.ready()
        instance.expect(f"SET service add {HOST} 9000 udp server", "OK candidate changed")
        instance.commit(60)
        instance.confirm()
        instance.ready()

        # A4-1: Alice establishes a legitimate TCP session from PEER (192.168.10.100)
        # and sends a small clean warmup (> MACRO_MIN_PKTS) so the baseline window initializes.
        alice_code = f"""
import socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.settimeout(5)
    s.bind(({PEER!r}, 0))
    s.connect(({HOST!r}, {tcp_port}))
    for idx in range(3):
        msg = f"alice-warm-{{idx}}\\n".encode()
        s.sendall(msg)
        assert s.recv(64) == msg
    s.sendall(b"alice-1\\n")
    assert s.recv(64) == b"alice-1\\n"
    print("alice_established", flush=True)
    cmd = sys.stdin.readline().strip()
    assert cmd == "ping"
    s.sendall(b"alice-2\\n")
    assert s.recv(64) == b"alice-2\\n"
    print("alice_survived", flush=True)
"""
        alice = subprocess.Popen(
            [NSENTER, f"--net=/proc/{peer.pid}/ns/net", "--", "/usr/bin/python3", "-c", alice_code],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            line = alice.stdout.readline().strip()
            if line != "alice_established":
                err = alice.stderr.read()
                raise RuntimeError(f"Alice initial handshake failed: {err}")
            # Allow Alice's clean warmup window (window_ms=500) to close before Bot Bob floods.
            time.sleep(0.55)

            # Bot Bob behind the SAME IP (192.168.10.100) launches a sustained post-verification SYN flood.
            burst1 = [build_syn(host_mac, peer_mac, PEER, HOST, 50000 + i, tcp_port) for i in range(2300)]
            for _ in range(5):
                t0 = time.monotonic()
                send_raw(peer, burst1)
                if "class=tcp mode=ATTACK" in instance.call("GET mode"):
                    break
                time.sleep(max(0.05, 0.48 - (time.monotonic() - t0)))

            w_l1 = wait_for(lambda: cls_why(instance, "tcp"),
                            lambda w: w.get("W_DROP_L1", 0) >= 1200,
                            "post-verification SYN flood contained by L1u")
            wait_for(lambda: instance.call("GET mode"),
                     lambda m: "class=tcp mode=ATTACK" in m,
                     "C_TCP escalates to M_ATTACK from post-verification SYN abuse")
            # Wait one timer cycle so ph_block() finishes inserting PEER into blocked.
            time.sleep(0.65)
            probe_syns = [build_syn(host_mac, peer_mac, PEER, HOST, 53000 + i, tcp_port) for i in range(25)]
            send_raw(peer, probe_syns)
            w_blk = wait_for(lambda: cls_why(instance, "tcp"),
                             lambda w: w.get("W_DROP_BLOCKED", 0) >= 20,
                             "post-verification abuser auto-blocked for new SYNs")
            flow_before = w_blk.get("W_PASS_FLOW", 0)

            # While PEER is actively auto-blocked, Alice's established tcp_flow session must survive.
            alice.stdin.write("ping\n")
            alice.stdin.flush()
            out, err = alice.communicate(timeout=5)
            require(alice.returncode == 0 and out.strip() == "alice_survived",
                    f"Alice CGNAT session failed under auto-block: rc={alice.returncode} out={out!r} err={err!r}")
            w_flow = wait_for(lambda: cls_why(instance, "tcp"),
                              lambda w: w.get("W_PASS_FLOW", 0) > flow_before,
                              "Alice CGNAT traffic rode tcp_flow during block")
            print(f"PASS A4-1 post-verif SYN flood contained (W_DROP_L1={w_l1.get('W_DROP_L1')}) + "
                  f"auto-blocked (W_DROP_BLOCKED={w_blk.get('W_DROP_BLOCKED')}) while Alice session survived "
                  f"(W_PASS_FLOW={w_flow.get('W_PASS_FLOW')})", flush=True)
        finally:
            if alice.poll() is None:
                alice.kill()
                alice.wait(timeout=5)

        # A4-2: Volumetric /24 UDP flood drives C_UDP to M_ATTACK; L2 scaling protects disjoint /24 (198.18.0.10).
        for base_sport in (30000, 31000, 32000):
            udp_flood = [
                build_udp(host_mac, peer_mac, f"192.168.10.{150 + (i % 100)}", HOST,
                          base_sport + i, 9000, b"flood-udp")
                for i in range(700)
            ]
            send_raw(peer, udp_flood)
            if "class=udp mode=ATTACK" in instance.call("GET mode"):
                break
            time.sleep(0.55)
        wait_for(lambda: instance.call("GET mode"),
                 lambda m: "class=udp mode=ATTACK" in m,
                 "C_UDP reaches M_ATTACK")
        time.sleep(0.8)  # Allow M_NORMAL ramp debt on L3 to drain before steady-state M_ATTACK check.

        udp_before = cls_why(instance, "udp")
        l2_0 = udp_before.get("W_DROP_L2", 0)
        # 150 packets spread over 50 IPs in 192.168.10.0/24 (3/IP, below L1u burst 40) -> stopped at L2!
        l2_flood = [
            build_udp(host_mac, peer_mac, f"192.168.10.{150 + (i % 50)}", HOST, 35000 + i, 9000, b"sub-l2")
            for i in range(150)
        ]
        send_raw(peer, l2_flood)
        udp_after = wait_for(lambda: cls_why(instance, "udp"),
                             lambda w: w.get("W_DROP_L2", 0) > l2_0,
                             "attacking /24 throttled by scaled L2")
        time.sleep(0.25)

        ok_cmd = f"""
import socket, time
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(1.0)
    s.bind(({PEER_OTHER24!r}, 0))
    ok = 0
    for i in range(20):
        msg = f"benign-{{i}}".encode()
        s.sendto(msg, ({HOST!r}, 9000))
        if s.recvfrom(128)[0] == msg:
            ok += 1
        time.sleep(0.01)
    assert ok == 20, f"only {{ok}}/20 succeeded"
print("udp_other24_ok")
"""
        proc = subprocess.run(
            [NSENTER, f"--net=/proc/{peer.pid}/ns/net", "--", "/usr/bin/python3", "-c", ok_cmd],
            capture_output=True, text=True, timeout=10,
        )
        require(proc.returncode == 0 and proc.stdout.strip() == "udp_other24_ok",
                f"disjoint /24 UDP failed: {proc.stderr.strip()} | udp_why={cls_why(instance, 'udp')}")
        print(f"PASS A4-2 attacking /24 contained at L2 (W_DROP_L2 +{udp_after.get('W_DROP_L2', 0) - l2_0}) "
              f"and 20/20 probes from disjoint /24 {PEER_OTHER24} succeeded", flush=True)
    finally:
        stop_ev.set()
        tcp_srv.close()
        udp_srv.close()
        for t in threads:
            t.join(timeout=2)


if __name__ == "__main__":
    run_isolated(scenarios)

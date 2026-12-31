"""Verify A3: tcp_challenge() stops SYN-payload/IPv4-option evasion and preserves TFO/IP_OPTIONS clients.

Run after make all:
    sudo timeout 45 unshare --mount --net --propagation private python3 tests/live_netns/challenge_evasion_live.py
"""

import json
import socket
from pathlib import Path
import struct
import subprocess
import sys
import threading
import time

_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_ROOT / "tests" / "harness"))
sys.path.insert(0, str(_ROOT / "experiments" / "testbed" / "common"))
from live_harness import (
    BPFTOOL, BUILD, HOST, IP, NSENTER, PEER, peer_run, require, run, run_isolated, wait_for,
)
from bpf_metrics import parse_why_lookup

PEER_OPT = "192.168.10.102"


def tcp_why(instance):
    raw = json.loads(run(BPFTOOL, "-j", "map", "lookup", "pinned", instance.pins / "maps/why_cnt",
                         "key", "hex", "00", "00", "00", "00"))
    return parse_why_lookup(raw).get("tcp", {})


def checksum16(data: bytes) -> int:
    if len(data) & 1:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_syn_frame(dst_mac: bytes, src_mac: bytes, src_ip: str, dst_ip: str,
                    sport: int, dport: int, *, ip_opts: bytes = b"", payload: bytes = b"") -> bytes:
    assert len(ip_opts) % 4 == 0
    ihl_words = 5 + len(ip_opts) // 4
    tot_len = ihl_words * 4 + 20 + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        (4 << 4) | ihl_words, 0, tot_len, 1, 0x4000, 64, socket.IPPROTO_TCP, 0,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    ) + ip_opts
    ip_csum = checksum16(ip_hdr)
    ip_hdr = ip_hdr[:10] + struct.pack("!H", ip_csum) + ip_hdr[12:]

    tcp_hdr = struct.pack("!HHIIBBHHH", sport, dport, 0x10203040, 0, 0x50, 0x02, 64240, 0, 0)
    pseudo = struct.pack("!4s4sBBH", socket.inet_aton(src_ip), socket.inet_aton(dst_ip), 0, socket.IPPROTO_TCP,
                         20 + len(payload))
    tcp_csum = checksum16(pseudo + tcp_hdr + payload)
    tcp_hdr = tcp_hdr[:16] + struct.pack("!H", tcp_csum) + tcp_hdr[18:]
    return dst_mac + src_mac + struct.pack("!H", 0x0800) + ip_hdr + tcp_hdr + payload


def send_raw_syns(peer, frames: list[bytes]):
    hex_frames = [f.hex() for f in frames]
    script = f"""
import socket
frames = [bytes.fromhex(h) for h in {hex_frames!r}]
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800)) as s:
    s.bind(("lappeer", 0x0800))
    for frame in frames:
        s.send(frame)
"""
    proc = subprocess.run(
        [NSENTER, f"--net=/proc/{peer.pid}/ns/net", "--", "/usr/bin/python3", "-c", script],
        capture_output=True, text=True, timeout=10,
    )
    require(proc.returncode == 0, f"raw SYN burst failed: {proc.stderr.strip()}")


def run_peer_client(peer, script: str, timeout: int = 8) -> str:
    proc = subprocess.run(
        [NSENTER, f"--net=/proc/{peer.pid}/ns/net", "--", "/usr/bin/python3", "-c", script],
        capture_output=True, text=True, timeout=timeout,
    )
    require(proc.returncode == 0, f"peer client failed: {proc.stderr.strip()}")
    return proc.stdout.strip()


def start_tfo_echo_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.setsockopt(socket.IPPROTO_TCP, socket.TCP_FASTOPEN, 16)
    srv.bind((HOST, 0))
    srv.listen(64)
    srv.settimeout(0.2)
    stop_ev = threading.Event()

    def handle(conn):
        with conn:
            conn.settimeout(3.0)
            data = conn.recv(4096)
            if data:
                conn.sendall(data)

    def loop():
        while not stop_ev.is_set():
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    thread = threading.Thread(target=loop, daemon=True)
    thread.start()
    return srv, stop_ev, thread


def scenarios(instance, peer):
    run("/bin/sh", "-c", "echo 3 > /proc/sys/net/ipv4/tcp_fastopen")
    peer_run(peer, "/bin/sh", "-c", "echo 3 > /proc/sys/net/ipv4/tcp_fastopen")
    peer_run(peer, IP, "addr", "add", f"{PEER_OPT}/24", "dev", "lappeer")
    peer_run(peer, IP, "link", "set", "dev", "lappeer", "xdpdrv",
             "obj", str(BUILD / "xdp_pass.bpf.o"), "sec", "xdp")

    host_mac = bytes.fromhex(json.loads(run(IP, "-j", "link", "show", "dev", "laphost"))[0]["address"].replace(":", ""))
    peer_mac = bytes.fromhex(json.loads(peer_run(peer, IP, "-j", "link", "show", "dev", "lappeer"))[0]["address"].replace(":", ""))

    srv, stop_ev, srv_thread = start_tfo_echo_server()
    try:
        port = srv.getsockname()[1]

        # Warm up a real Linux kernel TFO cookie for PEER -> HOST before starting LAPIS.
        warm = run_peer_client(peer, f"""
import socket
TCP_FASTOPEN_CONNECT = getattr(socket, "TCP_FASTOPEN_CONNECT", 30)
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.settimeout(3)
    s.setsockopt(socket.IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1)
    s.bind(({PEER!r}, 0))
    s.connect(({HOST!r}, {port}))
    s.sendall(b"warmup\\n")
    assert s.recv(64) == b"warmup\\n"
print("ok")
""")
        require(warm == "ok", f"TFO warmup failed: {warm}")

        lease = instance.root / "tc_lease.json"
        instance.start("--enforce", "--window-ms", "500", "--tc-lease", lease, host="laphost")
        instance.ready()
        instance.expect("SET gcra l3 tcp 20 40", "OK candidate changed")
        instance.expect("SET floor tcp 50", "OK candidate changed")
        instance.commit(60)
        instance.confirm()
        instance.ready()

        # Drive C_TCP into M_ATTACK organically with 1-byte payload SYNs (would bypass old tcp_challenge).
        # Use RFC 5737 TEST-NET-2 (198.51.100.0/24) so the ramp flood does not exhaust the
        # per-/24 challenge_classified_ok() GCRA bucket shared by legitimate PEER / PEER_OPT clients.
        ramp_frames = [
            build_syn_frame(host_mac, peer_mac, f"198.51.100.{150 + i}", HOST, 42000 + i, port, payload=b"x")
            for i in range(80)
        ]
        for _ in range(3):
            send_raw_syns(peer, ramp_frames)
            if "class=tcp mode=ATTACK" in instance.call("GET mode"):
                break
            time.sleep(0.55)
        wait_for(lambda: instance.call("GET mode"), lambda m: "class=tcp mode=ATTACK" in m,
                 "C_TCP reaches M_ATTACK under payload-SYN flood")

        base_why = tcp_why(instance)
        tx0 = base_why.get("W_CHALLENGE_TX", 0)
        ok0 = base_why.get("W_CHALLENGE_OK", 0)

        # L1: 20 spoofed SYN+1B-payload + 20 spoofed SYN+4B-IPv4-NOP frames from distinct /24s must all get challenged.
        evasion_frames = [
            build_syn_frame(host_mac, peer_mac, f"203.0.{10 + i}.10", HOST, 43000 + i, port, payload=b"E")
            for i in range(20)
        ] + [
            build_syn_frame(host_mac, peer_mac, f"203.0.{40 + i}.10", HOST, 44000 + i, port,
                            ip_opts=b"\x01\x01\x01\x00")
            for i in range(20)
        ]
        send_raw_syns(peer, evasion_frames)
        w1 = wait_for(lambda: tcp_why(instance),
                      lambda w: w.get("W_CHALLENGE_TX", 0) - tx0 >= 40,
                      "A3 evasion SYNs challenged via XDP_TX")
        tx1 = w1.get("W_CHALLENGE_TX", 0)
        print(f"PASS L1 challenged 40 evasion SYNs (payload + IPv4 options): W_CHALLENGE_TX +{tx1 - tx0}", flush=True)

        # L2: Legitimate RFC 7413 TFO client (with cached cookie) completes handshake + echo under M_ATTACK.
        res_tfo = run_peer_client(peer, f"""
import socket
TCP_FASTOPEN_CONNECT = getattr(socket, "TCP_FASTOPEN_CONNECT", 30)
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.settimeout(5)
    s.setsockopt(socket.IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1)
    s.bind(({PEER!r}, 0))
    s.connect(({HOST!r}, {port}))
    s.sendall(b"tfo-under-attack\\n")
    data = b""
    while not data.endswith(b"\\n"):
        chunk = s.recv(64)
        if not chunk:
            break
        data += chunk
    assert data == b"tfo-under-attack\\n", f"unexpected echo: {{data!r}}"
print("tfo_ok")
""")
        require(res_tfo == "tfo_ok", f"TFO echo failed: {res_tfo}")
        w2 = wait_for(lambda: tcp_why(instance),
                      lambda w: w.get("W_CHALLENGE_TX", 0) > tx1 and w.get("W_CHALLENGE_OK", 0) > ok0,
                      "TFO client completed challenge proof")
        tx2 = w2.get("W_CHALLENGE_TX", 0)
        ok2 = w2.get("W_CHALLENGE_OK", 0)
        print(f"PASS L2 RFC 7413 TFO client succeeded under M_ATTACK (W_CHALLENGE_OK +{ok2 - ok0})", flush=True)

        # L3: Legitimate IPv4 IP_OPTIONS (4B NOP) client completes challenge + handshake under M_ATTACK.
        res_opt = run_peer_client(peer, f"""
import socket
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.settimeout(5)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_OPTIONS, b"\\x01\\x01\\x01\\x00")
    s.bind(({PEER_OPT!r}, 0))
    s.connect(({HOST!r}, {port}))
    s.sendall(b"ipopt-under-attack\\n")
    data = b""
    while not data.endswith(b"\\n"):
        chunk = s.recv(64)
        if not chunk:
            break
        data += chunk
    assert data == b"ipopt-under-attack\\n", f"unexpected echo: {{data!r}}"
print("opt_ok")
""")
        require(res_opt == "opt_ok", f"IP_OPTIONS echo failed: {res_opt}")
        w3 = wait_for(lambda: tcp_why(instance),
                      lambda w: w.get("W_CHALLENGE_TX", 0) > tx2 and w.get("W_CHALLENGE_OK", 0) > ok2,
                      "IP_OPTIONS client completed challenge proof")
        print(f"PASS L3 IPv4 IP_OPTIONS client succeeded under M_ATTACK (W_CHALLENGE_OK +{w3.get('W_CHALLENGE_OK', 0) - ok2})",
              flush=True)
    finally:
        stop_ev.set()
        srv.close()
        srv_thread.join(timeout=2)


if __name__ == "__main__":
    run_isolated(scenarios)

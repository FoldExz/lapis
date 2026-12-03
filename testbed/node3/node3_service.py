#!/usr/bin/env python3
"""Node3 victim-side services for the LAPIS lab, with per-peer counters and kernel TCP/UDP telemetry.

Serves what the benign probes in benign/probes.py expect:
  UDP echo        9000, 9001, 9002  (reply == payload, 4 MiB SO_RCVBUF)
  DNS (UDP)       53   A record for *.lab.test -> the bind address (TTL 30, exact byte layout;
                       also supports EDNS0 OPT records per RFC 6891)
  HTTP/1.1        8080 /small.bin 1024 B, /medium.bin 16384 B, /large.bin 65536 B (body is 'B')
  HTTPS           8443 same paths, when --cert/--key are given
SSH is the host's sshd and is not managed here. Stop any older echo/DNS units on the same ports first.

Counters (per peer IP, bounded to MAX_PEERS) are written atomically to --state every second, on
SIGUSR1 and on exit. SIGUSR2 resets per-peer service counters between runs without restarting sockets.
For UDP ports the kernel receive-queue drop counter (/proc/net/udp "drops") and actual socket receive
buffer size are included; for TCP, kernel SNMP/Netstat counters (PassiveOpens, AttemptFails,
EstabResets, ListenOverflows, ListenDrops, SyncookiesSent/Recv/Failed) are recorded.
The service never changes routes, firewall rules or sysctls.
"""
import argparse
import asyncio
from collections import defaultdict
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import struct
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "common"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import env as _env  # noqa: E402
from labutil import read_proc_loadavg, read_proc_meminfo, read_proc_stat, read_proc_tcp_mib, read_proc_tree_stats, read_proc_udp_drops, save

MAX_PEERS = 4096
TARGET_SO_RCVBUF = 4 * 1024 * 1024
ECHO_PORTS = (9000, 9001, 9002)
FILES = {"/tiny.bin": 64, "/small.bin": 1024, "/medium.bin": 16384, "/large.bin": 65536}
ZONE = b"\x03lab\x04test\0"


def dns_reply(data, address):
    """Authoritative A answer for <label>.lab.test; None for anything else (silently ignored).
    Supports both standard queries (ar == 0, exact byte layout for benign/probes.py) and
    EDNS0 queries (ar == 1, RFC 6891 OPT pseudo-RR type 41).
    """
    if len(data) < 17:
        return None
    ident, flags, qd, an, ns, ar = struct.unpack("!6H", data[:12])
    if flags & 0xF800 or qd != 1 or an or ns or ar not in (0, 1):
        return None
    n = 12
    while n < len(data) and n - 12 < 128:
        length = data[n]
        if length & 0xC0 or length > 63 or n + 1 + length > len(data):
            return None
        n += length + 1
        if not length:
            break
    else:
        return None
    if n + 4 > len(data):
        return None
    name = data[12:n].lower()
    if not name.endswith(ZONE) or len(name) <= len(ZONE):
        return None
    qtype, qclass = struct.unpack_from("!HH", data, n)
    if qtype != 1 or qclass != 1:
        return None
    opt = b""
    if ar == 0:
        if n + 4 != len(data):
            return None
    else:
        # RFC 6891 EDNS0 OPT record: root domain (0x00) + type 41 (0x0029) + min 11 bytes
        if len(data) < n + 4 + 11 or data[n + 4:n + 7] != b"\x00\x00\x29":
            return None
        rdlen = struct.unpack_from("!H", data, n + 4 + 9)[0]
        if len(data) != n + 4 + 11 + rdlen:
            return None
        opt = b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0)
    question = data[12:n + 4]
    return (struct.pack("!6H", ident, 0x8500, 1, 1, 0, int(bool(opt))) + question + b"\xc0\x0c" +
            struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton(address) + opt)


def kernel_udp_drops(port):
    """Sum the 'drops' column of /proc/net/udp for sockets bound to this local port."""
    return read_proc_udp_drops(port, default=None)


def kernel_tcp_stats():
    """Read key victim-side TCP MIB counters from /proc/net/snmp and /proc/net/netstat (RFC 4987 / RFC 9411)."""
    return read_proc_tcp_mib()


def tune_udp_socket(transport, target_bytes=TARGET_SO_RCVBUF):
    """Enlarge UDP socket receive buffer to reduce kernel socket drops during observe-mode bursts."""
    sock = transport.get_extra_info("socket")
    if sock is None:
        return None
    for size in (target_bytes, 1024 * 1024, 512 * 1024):
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, size)
            break
        except OSError:
            continue
    try:
        return sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
    except OSError:
        return None


class Counters:
    def __init__(self):
        self.t = defaultdict(lambda: defaultdict(int))
        self.peers = defaultdict(set)
        self.resets = 0

    def add(self, svc, peer, **kv):
        known = self.peers[svc]
        key = peer if (peer in known or len(known) < MAX_PEERS) else "_overflow"
        known.add(key)
        for k, v in kv.items():
            self.t[svc][(key, k)] += v

    def reset(self):
        self.t.clear()
        self.peers.clear()
        self.resets += 1

    def snapshot_counters(self):
        """Lightweight in-memory copy of counters for off-loop serialization."""
        out = {}
        for svc, rows in self.t.items():
            per = defaultdict(dict)
            for (peer, k), v in rows.items():
                per[peer][k] = v
            out[svc] = dict(per)
        return out, self.resets

    def snapshot(self, udp_ports, rcvbuf_by_port=None):
        services, resets = self.snapshot_counters()
        return _build_snapshot_payload(services, resets, udp_ports, rcvbuf_by_port)


def _build_snapshot_payload(services, resets, udp_ports, rcvbuf_by_port=None):
    return dict(
        wall_ns=time.time_ns(),
        mono_ns=time.monotonic_ns(),
        resets=resets,
        services=services,
        kernel_udp_drops={str(p): kernel_udp_drops(p) for p in udp_ports},
        socket_rcvbuf_bytes={str(p): (rcvbuf_by_port or {}).get(p) for p in udp_ports},
        kernel_tcp_stats=kernel_tcp_stats(),
        cpu=read_proc_stat(),
        mem=read_proc_meminfo(),
        loadavg=read_proc_loadavg(),
        service_proc=read_proc_tree_stats(os.getpid()),
    )


def _write_state_file(path, record, *, mode=0o644):
    """Atomic tmpfs-friendly JSON state writer (mode 0644, no per-second fsync on /run tmpfs)."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", dir=p.parent, prefix=f".{p.name}.", suffix=".tmp",
        delete=False, encoding="utf-8",
    ) as f:
        tmp = Path(f.name)
        try:
            json.dump(record, f, separators=(",", ":"), sort_keys=True)
            f.write("\n")
            f.flush()
            os.fchmod(f.fileno(), mode)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    os.replace(tmp, p)


def _flush_state_sync(path, services, resets, udp_ports, rcvbuf_by_port, final=False):
    payload = _build_snapshot_payload(services, resets, udp_ports, rcvbuf_by_port)
    if final:
        payload["final"] = True
    _write_state_file(path, payload)


class UdpService(asyncio.DatagramProtocol):
    def __init__(self, name, counters, address, dns):
        self.name, self.c, self.address, self.dns = name, counters, address, dns

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        peer = addr[0]
        reply = dns_reply(data, self.address) if self.dns else data
        if reply is None:
            self.c.add(self.name, peer, rejected=1)
            return
        self.c.add(self.name, peer, received=1)
        try:
            self.transport.sendto(reply, addr)
            self.c.add(self.name, peer, replied=1)
        except OSError:
            self.c.add(self.name, peer, send_errors=1)


async def http_client(reader, writer, name, counters):
    peer = "unknown"
    try:
        peer_info = writer.get_extra_info("peername")
        if peer_info:
            peer = peer_info[0]
        counters.add(name, peer, connections=1)
        for _ in range(32):
            try:
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
            except asyncio.IncompleteReadError as exc:
                if not exc.partial:
                    break
                raise
            lines = head.decode("ascii", "replace").split("\r\n")
            line = lines[0].split()
            conn_close = any(
                h.lower().startswith("connection:") and h.split(":", 1)[1].strip().lower() == "close"
                for h in lines[1:]
            )
            if len(line) != 3 or line[0] != "GET" or line[1] not in FILES:
                writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                await asyncio.wait_for(writer.drain(), 10)
                counters.add(name, peer, rejected=1)
                break
            size = FILES[line[1]]
            conn_hdr = b"close" if conn_close else b"keep-alive"
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n"
                         b"Connection: %s\r\n\r\n" % (size, conn_hdr) + b"B" * size)
            await asyncio.wait_for(writer.drain(), 10)
            counters.add(name, peer, served=1)
            if conn_close:
                break
    except (asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError,
            ConnectionError, ssl.SSLError):
        counters.add(name, peer, aborted=1)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except (OSError, ssl.SSLError):
            pass


async def serve(args, ready=None, stopping=None):
    loop = asyncio.get_running_loop()
    counters = Counters()
    transports, servers, udp_ports = [], [], []
    rcvbuf_by_port = {}
    for port in args.echo_ports:
        t, _ = await loop.create_datagram_endpoint(lambda p=port: UdpService(f"udp/{p}", counters, args.bind, False),
                                                   local_addr=(args.bind, port))
        transports.append(t)
        actual_port = t.get_extra_info("sockname")[1]
        udp_ports.append(actual_port)
        rcvbuf_by_port[actual_port] = tune_udp_socket(t)
    if args.dns_port is not None:   # 0 = ephemeral port (tests); None = DNS disabled
        t, _ = await loop.create_datagram_endpoint(lambda: UdpService("dns", counters, args.bind, True),
                                                   local_addr=(args.bind, args.dns_port))
        transports.append(t)
        actual_port = t.get_extra_info("sockname")[1]
        udp_ports.append(actual_port)
        rcvbuf_by_port[actual_port] = tune_udp_socket(t)
    servers.append(await asyncio.start_server(lambda r, w: http_client(r, w, "http", counters),
                                              args.bind, args.http_port, limit=8192, backlog=256))
    if args.cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(args.cert, args.key)
        servers.append(await asyncio.start_server(lambda r, w: http_client(r, w, "https", counters),
                                                  args.bind, args.https_port, ssl=ctx, limit=8192, backlog=256))
    flush_now = asyncio.Event()
    reset_now = asyncio.Event()
    stopping = stopping or asyncio.Event()
    if threading_main():
        loop.add_signal_handler(signal.SIGUSR1, flush_now.set)
        loop.add_signal_handler(signal.SIGUSR2, reset_now.set)
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, stopping.set)
    if ready:
        ready(dict(udp_ports=udp_ports, tcp_ports=[s.sockets[0].getsockname()[1] for s in servers]))
    last = 0.0
    write_task = None
    while not stopping.is_set():
        await asyncio.sleep(0.05)
        if reset_now.is_set():
            reset_now.clear()
            counters.reset()
            flush_now.set()
        if flush_now.is_set() or time.monotonic() - last >= 1.0:
            if write_task is None or write_task.done():
                if write_task is not None:
                    try:
                        write_task.result()
                    except Exception:
                        pass
                flush_now.clear()
                services, resets = counters.snapshot_counters()
                write_task = asyncio.create_task(
                    asyncio.to_thread(_flush_state_sync, args.state, services, resets, list(udp_ports), dict(rcvbuf_by_port), False)
                )
                last = time.monotonic()
    if write_task is not None:
        try:
            await write_task
        except Exception:
            pass
    for t in transports:
        t.close()
    for s in servers:
        s.close()
    services, resets = counters.snapshot_counters()
    await asyncio.to_thread(_flush_state_sync, args.state, services, resets, list(udp_ports), dict(rcvbuf_by_port), True)


def threading_main():
    import threading
    return threading.current_thread() is threading.main_thread()


def _find_running_instances():
    my_pids = {os.getpid(), os.getppid()}
    targets = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid in my_pids:
            continue
        try:
            cmdline = (entry / "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", "replace")
            comm = (entry / "comm").read_text().strip()
        except OSError:
            continue
        if "node3_service.py" in cmdline and comm.startswith("python"):
            targets.append(pid)
    return targets


def signal_running_instances(sig):
    """Deliver a control signal (SIGUSR1 flush / SIGUSR2 reset) to running node3_service.py daemons."""
    sent = 0
    for pid in _find_running_instances():
        try:
            os.kill(pid, sig)
            sent += 1
        except OSError:
            pass
    return sent


def stop_existing_instances(timeout=3.0):
    """Terminate any older node3_service.py instances so ports can be rebound cleanly."""
    targets = _find_running_instances()
    for pid in targets:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    deadline = time.monotonic() + timeout
    while targets and time.monotonic() < deadline:
        targets = [pid for pid in targets if Path(f"/proc/{pid}").exists()]
        if targets:
            time.sleep(0.05)
    for pid in targets:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def main(argv=None):
    default_cert = _env.get_env("LAPIS_NODE3_CERT")
    default_key = _env.get_env("LAPIS_NODE3_KEY")
    if not (default_cert and default_key and Path(default_cert).is_file() and Path(default_key).is_file()):
        default_cert = default_key = None
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--bind", default=_env.get_env("LAPIS_PROTECTED_IP", "192.168.20.3"))
    p.add_argument("--state", default=_env.get_env("LAPIS_NODE3_STATE", "/run/lapis-node3.json"))
    p.add_argument("--echo-ports", type=int, nargs="+",
                   default=[int(port) for port in _env.get_env_list("LAPIS_UDP_ECHO_PORTS", [str(x) for x in ECHO_PORTS])])
    p.add_argument("--dns-port", type=int, default=_env.get_env_int("LAPIS_DNS_PORT", 53))
    p.add_argument("--no-dns", action="store_true", help="do not start the DNS responder")
    p.add_argument("--http-port", type=int, default=_env.get_env_int("LAPIS_HTTP_PORT", 8080))
    p.add_argument("--https-port", type=int, default=_env.get_env_int("LAPIS_HTTPS_PORT", 8443))
    p.add_argument("--cert", default=default_cert)
    p.add_argument("--key", default=default_key)
    p.add_argument("--stop", action="store_true", help="stop existing node3_service.py instances and exit")
    p.add_argument("--flush", action="store_true", help="send SIGUSR1 to flush state JSON and exit")
    p.add_argument("--reset", action="store_true", help="send SIGUSR2 to reset per-peer counters and exit")
    p.add_argument("--daemon", action="store_true", help="detach into background after stopping older instances")
    a = p.parse_args(argv)
    if a.stop:
        stop_existing_instances()
        return 0
    if a.flush:
        signal_running_instances(signal.SIGUSR1)
        return 0
    if a.reset:
        signal_running_instances(signal.SIGUSR2)
        return 0
    if bool(a.cert) != bool(a.key):
        p.error("--cert and --key go together")
    socket.inet_aton(a.bind)
    if a.no_dns:
        a.dns_port = None
    stop_existing_instances()
    if a.daemon:
        if os.fork() > 0:
            return 0
        os.setsid()
        if os.fork() > 0:
            os._exit(0)
        devnull = os.open(os.devnull, os.O_RDWR)
        for fd in (0, 1, 2):
            try:
                os.dup2(devnull, fd)
            except OSError:
                pass
        if devnull > 2:
            os.close(devnull)
    asyncio.run(serve(a))
    return 0


if __name__ == "__main__":
    sys.exit(main())

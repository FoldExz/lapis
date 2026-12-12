"""Shared kernel-namespace, veth topology, and daemon test harness for live BPF/XDP suites."""

import json
import os
from pathlib import Path
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time


REPO = Path(__file__).resolve().parents[2]
BUILD = (REPO / os.environ.get("LAPIS_TEST_OUT", "build")).resolve()
IP = "/usr/sbin/ip"
BPFTOOL = "/usr/sbin/bpftool"
TC = "/usr/sbin/tc"
NSENTER = "/usr/bin/nsenter"
OUTSIDE = "192.168.10.100"
PROTECTED = "192.168.20.3"
HOST = "192.168.10.3"
ALIAS = "192.168.10.4"
PEER = "192.168.10.100"
ETH_IPV4 = 0x0800
TX_CONFIRMED, TX_PENDING, TX_EXPIRED = 1, 2, 3


def run(*args):
    """Execute a subprocess command and raise on non-zero exit."""
    result = subprocess.run(args, text=True, capture_output=True, timeout=10)
    if result.returncode:
        raise RuntimeError(f"{' '.join(map(str, args))}: {result.stderr.strip()}")
    return result.stdout


def require(condition, message):
    """Raise RuntimeError with diagnostic context when a live assertion fails."""
    if not condition:
        raise RuntimeError(message)


def wait_for(probe, accept, description, timeout=15):
    """Poll probe() at 50 ms cadence until accept(observation) holds."""
    end = time.monotonic() + timeout
    last = None
    while time.monotonic() < end:
        last = probe()
        if accept(last):
            return last
        time.sleep(0.05)
    raise RuntimeError(f"{description}: last observation was {last!r}")


def wait_for_commit(call, timeout=15):
    """Wait until confirmed-commit preparation transitions to active trial or fails."""
    def active():
        reply = call("GET running")
        fields = dict(item.split("=", 1) for item in reply.split()[1:])
        if fields.get("commit_preparing", "0") == "0" and fields.get("commit_preparation") in ("failed", "cancelled", "timeout"):
            raise RuntimeError(f"commit preparation ended without activation: {reply}")
        return fields.get("pending_confirm") == "1"
    wait_for(active, bool, "durable journal and active trial", timeout=timeout)


class Instance:
    """Managed lapis_run daemon instance scoped to a temporary runtime directory and bpffs."""

    def __init__(self, root, bpffs):
        self.root = root
        self.pins = bpffs / "lapis"
        self.sock = root / "control"
        self.log = root / "daemon.stderr"
        self.proc = None
        self.persist_id = None

    def call(self, command):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(5)
            client.connect(str(self.sock))
            client.sendall((command + "\n").encode())
            client.shutdown(socket.SHUT_WR)
            with client.makefile("r") as reply:
                return reply.read().strip()

    def expect(self, command, expected):
        reply = self.call(command)
        require(reply.startswith(expected), f"{command}: {reply}")
        return reply

    def start(self, *args, preload=None, host=None, standby=False):
        env = {**os.environ, "LAPIS_UDP_ECHO_PORTS": "9000,9001"}
        if preload:
            env["LD_PRELOAD"] = str(preload)
        if "--tc-lease" not in args:
            args = (*args, "--tc-lease", self.root / "tc_lease.json")
        retained_inline = any((self.pins / name).exists() for name in ("inline_links", "inline_links_staging"))
        mode = ["--standby"] if standby else ["--host", host] if host else ["lapout", "lapin"] if retained_inline else ["--standby"]
        with self.log.open("a") as log:
            self.proc = subprocess.Popen(
                [BUILD / "lapis_run", BUILD / "lapis.bpf.o", *mode,
                 self.root / "events", "--replace-log", "--control-socket", self.sock,
                 "--config", self.root / "config", "--audit", self.root / "audit",
                 "--pin-dir", self.pins, *args],
                stdout=subprocess.DEVNULL, stderr=log,
                env=env,
            )

        def status():
            require(self.proc.poll() is None, f"daemon exited:\n{self.log.read_text()}")
            try:
                return self.call("STATUS")
            except (FileNotFoundError, ConnectionRefusedError):
                return ""

        expected = "attached=yes" if host or retained_inline else "attached=no"
        wait_for(status, lambda reply: expected in reply, "daemon startup")
        require(not (self.pins / "progs/lapis_admin").exists(), "lapis_admin is pinned")

    def stop(self, signum=signal.SIGTERM):
        if self.proc is None or self.proc.poll() is not None:
            return
        self.proc.send_signal(signum)
        if signum == signal.SIGTERM:
            self.proc.send_signal(signal.SIGCONT)
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)
            raise

    def tx(self):
        path = self.pins / "maps/tx_ctrl"
        data = json.loads(run(BPFTOOL, "-j", "map", "lookup", "pinned", path,
                              "key", "hex", "00", "00", "00", "00"))
        record = data.get("formatted", {}).get("value", data.get("value"))
        require(isinstance(record, dict) and "state" in record,
                f"bpftool did not decode tx_ctrl: {data}")
        return record

    def attach(self):
        if "attached=yes" in self.call("STATUS"):
            self.ready()
            return
        self.expect("ATTACH lapout lapin generic", "OK attached")
        self.ready()

    def ready(self):
        wait_for(lambda: self.call("STATUS"), lambda reply: "health=ready" in reply,
                 "healthy timer windows")

    def commit(self, seconds):
        def try_commit():
            reply = self.call(f"COMMIT {seconds} PERSIST")
            if reply == "ERR invalid timer windows observed":
                return reply
            require(reply.startswith(("OK committed-confirmed", "OK preparing-commit")),
                    f"COMMIT {seconds} PERSIST: {reply}")
            match = re.search(r"(?:^|\s)persist_id=([A-Za-z0-9._-]{1,32})(?:\s|$)", reply)
            require(match is not None, f"persistent COMMIT omitted its persist-id: {reply}")
            self.persist_id = match.group(1)
            return reply

        wait_for(try_commit, lambda reply: reply.startswith(("OK committed-confirmed", "OK preparing-commit")),
                 "commit after the timer settled")
        wait_for_commit(self.call)

    def confirm(self):
        require(self.persist_id is not None, "no persistent commit token is available")
        reply = self.expect(f"CONFIRM PERSIST {self.persist_id}", "OK confirmed")
        self.persist_id = None
        return reply

    def rollback(self):
        require(self.persist_id is not None, "no persistent commit token is available")
        reply = self.expect(f"ROLLBACK PERSIST {self.persist_id}", "OK rolled back")
        self.persist_id = None
        return reply


def configure_router():
    """Set up an inline two-veth routed test topology inside a private network namespace."""
    for link, peer, address in (
        ("lapout", "lapoutpeer", "192.168.10.1/24"),
        ("lapin", "lapinpeer", "192.168.20.1/24"),
    ):
        run(IP, "link", "add", link, "type", "veth", "peer", "name", peer)
        run(IP, "address", "add", address, "dev", link)
        run(IP, "link", "set", link, "up")
        run(IP, "link", "set", peer, "up")
    Path("/proc/sys/net/ipv4/ip_forward").write_text("1\n")
    addresses = {
        link: json.loads(run(IP, "-j", "link", "show", "dev", link))[0]["address"]
        for link in ("lapout", "lapoutpeer", "lapin", "lapinpeer")
    }
    run(IP, "neigh", "replace", OUTSIDE, "lladdr", addresses["lapoutpeer"],
        "nud", "permanent", "dev", "lapout")
    run(IP, "neigh", "replace", PROTECTED, "lladdr", addresses["lapinpeer"],
        "nud", "permanent", "dev", "lapin")
    return {link: bytes.fromhex(mac.replace(":", "")) for link, mac in addresses.items()}


def checksum(header):
    """Compute an RFC 1071 16-bit ones-complement checksum over an even-length buffer."""
    total = sum(struct.unpack(f"!{len(header) // 2}H", header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def icmp_packet(kind, code, rest):
    """Build an ICMPv4 message with valid RFC 792 checksum."""
    icmp = struct.pack("!BBH", kind, code, 0) + rest
    return icmp[:2] + struct.pack("!H", checksum(icmp)) + icmp[4:]


def ipv4_frame(dst_mac, src_mac, source, target, proto, payload, *, df=False):
    """Build an Ethernet + IPv4 raw frame."""
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1,
                     0x4000 if df else 0, 64, proto, 0, socket.inet_aton(source), socket.inet_aton(target))
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return dst_mac + src_mac + struct.pack("!H", ETH_IPV4) + ip + payload


def probe_udp(addresses, dport=9000, *, reverse=False):
    """Send a routed UDP probe across the inline veth pair and check forwarding."""
    if reverse:
        ingress, sender, receiver = "lapin", "lapinpeer", "lapoutpeer"
        source, target, sport = PROTECTED, OUTSIDE, 9001
    else:
        ingress, sender, receiver = "lapout", "lapoutpeer", "lapinpeer"
        source, target, sport = OUTSIDE, PROTECTED, 41001
    payload = b"LAPIS probe " + os.urandom(16)
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    frame = ipv4_frame(addresses[ingress], addresses[sender], source, target, socket.IPPROTO_UDP, udp)
    return probe_routed(frame, sender, receiver, 42, payload)


def probe_routed(frame, sender, receiver, offset, payload):
    """Transmit raw Ethernet frame on sender and check forwarded TTL-decremented payload on receiver."""
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_IPV4)) as tx, \
         socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_IPV4)) as rx:
        rx.bind((receiver, ETH_IPV4))
        tx.bind((sender, ETH_IPV4))
        require(tx.send(frame) == len(frame), "short veth send")
        end = time.monotonic() + 0.8
        while time.monotonic() < end:
            rx.settimeout(max(end - time.monotonic(), 0.001))
            try:
                forwarded = rx.recv(2048)
            except TimeoutError:
                break
            if forwarded[offset:offset + len(payload)] == payload:
                require(forwarded[22] == 63, "received probe did not traverse IPv4 routing")
                return True
    return False


def drop_count(instance):
    """Query cumulative XDP drop verdict counter from daemon control socket."""
    reply = instance.expect("GET traffic", "OK ")
    return int(dict(field.split("=", 1) for field in reply.split()[1:])["drop"])


def peer_run(peer, *args):
    """Run a command inside the isolated peer network namespace."""
    return run(NSENTER, f"--net=/proc/{peer.pid}/ns/net", "--", *args)


def setup_network(peer):
    """Create host-mode laphost/lappeer veth pair bridged into peer netns."""
    wait_for(lambda: os.readlink(f"/proc/{peer.pid}/ns/net"),
             lambda ns: ns != os.readlink("/proc/self/ns/net"), "peer namespace")
    run(IP, "link", "add", "laphost", "type", "veth", "peer", "name", "lappeer")
    run(IP, "link", "set", "lappeer", "netns", str(peer.pid))
    run(IP, "addr", "add", f"{HOST}/24", "dev", "laphost")
    run(IP, "link", "set", "laphost", "up")
    peer_run(peer, IP, "addr", "add", f"{PEER}/24", "dev", "lappeer")
    peer_run(peer, IP, "link", "set", "lappeer", "up")


def udp_reply(peer, source):
    """Verify host-initiated UDP request and peer-namespace echo reply."""
    echo = """
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(3)
    sock.bind(('192.168.10.100', 19001))
    print('ready', flush=True)
    payload, address = sock.recvfrom(256)
    sock.sendto(payload, address)
"""
    with subprocess.Popen([NSENTER, f"--net=/proc/{peer.pid}/ns/net", "--", "/usr/bin/python3", "-c", echo],
                          stdout=subprocess.PIPE, text=True) as proc:
        require(proc.stdout.readline().strip() == "ready", "peer UDP socket did not start")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((source, 0))
            sock.settimeout(0.6)
            sock.sendto(b"lapis-host", (PEER, 19001))
            try:
                return sock.recvfrom(256)[0] == b"lapis-host"
            except TimeoutError:
                return False
            finally:
                proc.wait(timeout=4)


def scoped_addresses(instance, family, af):
    """Dump local_scope_map snapshot addresses for AF_INET or AF_INET6."""
    raw = json.loads(run(BPFTOOL, "-j", "map", "lookup", "pinned", instance.pins / "maps/local_scope_map",
                         "key", "hex", "00", "00", "00", "00"))
    map_id = raw.get("inner_map_id") or int.from_bytes(bytes(int(n, 16) for n in raw["value"]), sys.byteorder)
    result = subprocess.run([BPFTOOL, "-j", "map", "dump", "id", str(map_id)],
                            check=False, text=True, capture_output=True, timeout=10)
    if result.returncode and "No such file" in result.stderr:
        return set()  # Snapshot replaced between reading its ID and opening its FD.
    result.check_returncode()
    size = 4 if af == socket.AF_INET else 16
    keys = (bytes(int(n, 16) for n in row["key"]) for row in json.loads(result.stdout))
    return {socket.inet_ntop(af, key[4:4 + size]) for key in keys
            if int.from_bytes(key[:4], sys.byteorder) == family}


def scoped_ipv4(instance):
    """Return active IPv4 addresses in local_scope_map."""
    return scoped_addresses(instance, 1, socket.AF_INET)


def run_isolated(scenario, prefix="lapis-host-live-"):
    """Mount isolated bpffs, create host/peer namespaces, execute scenario(instance, peer), and clean up."""
    require(os.geteuid() == 0, "root is required for Host attachment and network namespaces")
    for kind in ("mnt", "net"):
        require(os.readlink(f"/proc/self/ns/{kind}") != os.readlink(f"/proc/1/ns/{kind}"),
                "run with unshare --mount --net --propagation private")
    # Set the Host topology precondition before creating the test interfaces.
    Path("/proc/sys/net/ipv4/ip_forward").write_text("0\n")
    with tempfile.TemporaryDirectory(prefix=prefix) as tmp:
        root = Path(tmp)
        bpffs = root / "bpf"
        bpffs.mkdir()
        run("/usr/bin/mount", "-t", "bpf", "bpf", bpffs)
        instance = Instance(root, bpffs)
        peer = subprocess.Popen(["/usr/bin/unshare", "--net", "/bin/sleep", "180"])
        try:
            setup_network(peer)
            scenario(instance, peer)
        finally:
            try:
                instance.stop()
            finally:
                peer.terminate()
                peer.wait(timeout=5)
                run("/usr/bin/umount", bpffs)

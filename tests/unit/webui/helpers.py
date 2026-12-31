# SPDX-License-Identifier: BSD-2-Clause
"""Shared fixtures and mock daemon helpers for WebUI unit and browser tests.

Zero external dependencies (Python 3 stdlib only). Spins up an in-process
mock LAPIS Unix socket + ThreadingHTTPServer so tests run deterministically in CI
and on developer hosts without touching live XDP or requiring root privileges.
"""

import http.client
import http.server
import json
import pathlib
import re
import socket
import sys
import tempfile
import threading

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
BACKEND_DIR = str(ROOT / "src" / "webui" / "backend")
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import os  # noqa: E402
import lapis_webui  # noqa: E402
from lapis_ui import daemon_client, daemon_manager, telemetry_log, server as web_server  # noqa: E402
from lapis_ui import telemetry_hub  # noqa: E402


MOCK_RESPONSES = {
    "STATUS\n": "OK running=yes attached=yes out=ens18 in=ens20 pending_confirm=0 health=ready version=0.1.0\n",
    "GET running\n": (
        "OK running_revision=15 running_parent_revision=13 running_tree_id=13a candidate_base_revision=15 mode=observe window_ms=1000 flags=56 "
        "pending_confirm=0 confirm_remaining_s=0.0 running_gen=99 confirm_probe=ready confirm_recovery=none\n"
    ),
    "GET config\n": (
        "OK revision=15 generation=900 parent_revision=13 tree_id=13a version=0.1.0 mode=observe window_ms=1000 settle_ms=2 flags=56 "
        "ttl_ver=60 block0=10 blockmax=300 probation=30 flow_idle=3600 escalate=2 hh_mult=2 protected=192.168.20.3 gateway=192.168.10.2\n"
        "class=0 model=0 floor=200 hh_min=20 l3=20 l4=200 reserve=100 rule=4000,2000,-1,-1,900,600\n"
        "class=1 model=0 floor=200 hh_min=50 l3=200 l4=2000 reserve=500 rule=4000,2000,-1,-1,900,600\n"
        "class=2 model=6 floor=500 hh_min=50 l3=1000 l4=20000 reserve=5000 rule=4000,2000,300,600,-1,-1\n"
        "class=3 model=0 floor=300 hh_min=50 l3=1000 l4=50000 reserve=10000 rule=4000,2000,-1,-1,900,600\n"
        "class=4 model=0 floor=100 hh_min=50 l3=100 l4=2000 reserve=500 rule=-1,-1,500,800,-1,-1\n"
    ),
    "GET interfaces json\n": (
        'OK [{"name":"ens18","ifindex":2,"state":"UP","mtu":1500,"mac":"52:54:00:aa:bb:01",'
        '"ipv4":"192.168.10.2","prefix":24,"driver":"virtio_net","xdp_attached":true,'
        '"xdp_prog_id":5712,"default_route":false,"role":"attached_outside"}]\n'
    ),
    "GET blocked\n": "OK\nip=203.0.113.10 class=tcp ttl_rem_s=45 strikes=3\n",
    "GET blocked-count\n": "OK 1\n",
    "GET traffic\n": "OK attachment=123.000000000 sample_ns=123000000000 rx=512 pass=412 drop=100\n",
    "GET storage json\n": (
        'OK {"state":"ok","event":{"state":"ok","write_errors":0,"reopen_errors":0,"dropped_records":0,"rotations":1,'
        '"bytes":1000,"available_bytes":8000,"total_bytes":10000,"available_inodes":80,"total_inodes":100},'
        '"audit":{"state":"ok","write_errors":0,"available_bytes":8000,"total_bytes":10000},'
        '"config":{"state":"ok","available_bytes":8000,"total_bytes":10000}}\n'
    ),
    "GET services\n": "OK ip=192.168.20.3 port=53 proto=udp role=server\n",
    "REVISIONS\n": "OK revisions=15:1700000500:observe,14:1700000100:enforce,13:1699999000:observe\n",
    "GET revisions json\n": (
        'OK {"current_revision":15,"current_tree_id":"13a","candidate_base_revision":15,"candidate_base_tree_id":"13a","retention_limit":64,"revisions":['
        '{"rev":15,"parent_rev":13,"mtime":1700000500,"tree_id":"13a","mode":"observe","label":"Tighten UDP"},'
        '{"rev":14,"parent_rev":13,"mtime":1700000100,"tree_id":"14","mode":"enforce","label":"Enforce trunk","deletable":true},'
        '{"rev":13,"parent_rev":0,"mtime":1699999000,"tree_id":"13","mode":"observe","label":"Baseline"}'
        ']}\n'
    ),
    "GET revision 13\n": (
        "OK revision=13 generation=900 parent_revision=0 tree_id=13 version=0.1.0 mode=observe window_ms=1000 settle_ms=2 flags=56 "
        "ttl_ver=60 block0=10 blockmax=300 probation=30 flow_idle=3600 escalate=2 hh_mult=2 protected=192.168.20.3 gateway=192.168.10.2\n"
        "class=0 model=0 floor=200 hh_min=20 l3=20 l4=200 reserve=100 rule=4000,2000,-1,-1,900,600\n"
        "class=1 model=0 floor=200 hh_min=50 l3=200 l4=2000 reserve=500 rule=4000,2000,-1,-1,900,600\n"
        "class=2 model=6 floor=500 hh_min=50 l3=1000 l4=20000 reserve=5000 rule=4000,2000,300,600,-1,-1\n"
        "class=3 model=0 floor=300 hh_min=50 l3=1000 l4=50000 reserve=10000 rule=4000,2000,-1,-1,900,600\n"
        "class=4 model=0 floor=100 hh_min=50 l3=100 l4=2000 reserve=500 rule=-1,-1,500,800,-1,-1\n"
    ),
    "GET revision-services 13\n": "OK ip=192.168.20.3 port=53 proto=udp role=server\n",
    "GET revision 999\n": "ERR saved revision not found\n",
    "GET mode\n": (
        "OK\n"
        "class=arp mode=NORMAL baseline_pps=12 streak_atk=0 stable=1 since_epoch=1\n"
        "class=tcp mode=ATTACK baseline_pps=5400 streak_atk=4 stable=0 since_epoch=12\n"
    ),
    "VALIDATE\n": "OK valid\n",
}


MOCK_RESPONSES["GET running-config\n"] = MOCK_RESPONSES["GET config\n"]
MOCK_RESPONSES["GET candidate-services\n"] = MOCK_RESPONSES["GET services\n"]


def _proc_stat_line(name, start_ticks, state="S"):
    return f"42 ({name}) {state} {'0 ' * 18}{start_ticks} 0\n"


class _MockDaemon:
    def __init__(self, sock_path: str):
        self.sock_path = sock_path
        self._stop = threading.Event()
        self.seen_cmds = []
        self._thread = None

    def start(self):
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(self.sock_path)
        self._srv.listen(16)
        self._srv.settimeout(0.1)
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                buf = b""
                while True:
                    chunk = conn.recv(1024)
                    if not chunk:
                        break
                    buf += chunk
                    if b"\n" in buf:
                        break
                cmd = buf.decode("utf-8", errors="replace")
                self.seen_cmds.append(cmd.strip())
                resp = MOCK_RESPONSES.get(cmd)
                if resp is None:
                    m_with = re.match(r"^(?:@actor=\S+ )?WITH [0-9a-f]{32} [0-9a-f]{32} (.+)$", cmd, re.DOTALL)
                    if m_with:
                        resp = MOCK_RESPONSES.get(m_with.group(1))
                if resp is None:
                    resp = "OK candidate changed\n"
                if callable(resp):
                    resp = resp()
                # Split into 2 chunks to verify EOF multi-line framing
                mid = max(1, len(resp) // 2)
                conn.sendall(resp[:mid].encode("utf-8"))
                conn.sendall(resp[mid:].encode("utf-8"))

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)
        self._srv.close()
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)


class _QuietHandler(lapis_webui.LapisHandler):
    log_lines = []

    def log_message(self, fmt, *args):
        msg = fmt % args
        msg = re.sub(r"([?&]token=)[^&\s\"']+", r"\1[REDACTED]", msg)
        self.log_lines.append(msg)


class WebUITestMixin:
    """Plain mixin providing an in-process mock daemon and WebUI HTTP server."""

    SERVER_TYPE = http.server.ThreadingHTTPServer

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.sock_path = os.path.join(cls._tmp.name, "lapisd.sock")
        cls.missing_sock = os.path.join(cls._tmp.name, "missing.sock")
        cls.token = "a1b2c3d4" * 8
        cls.daemon = _MockDaemon(cls.sock_path)
        cls.daemon.start()

        class _Handler(_QuietHandler):
            CLI_BINARY = str(pathlib.Path(__file__).resolve().parents[3] /
                             os.environ.get("LAPIS_TEST_OUT", "build") / "lapisctl")
            TOKEN = cls.token
            SOCK_PATH = cls.sock_path
            log_lines = []

        cls.handler_cls = _Handler
        cls.server = cls.SERVER_TYPE(("127.0.0.1", 0), _Handler)
        cls.port = cls.server.server_address[1]
        cls._srv_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls._srv_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.daemon.stop()
        cls._tmp.cleanup()

    def setUp(self):
        self.handler_cls.login_attempts.clear()
        self.handler_cls.sampler_cache.clear()
        self.handler_cls.OPERATIONS = None
        if getattr(self.handler_cls, "MUTATION_RATE_LIMITER", None) is not None:
            self.handler_cls.MUTATION_RATE_LIMITER.reset()

    def _op(self, action, arguments, headers=None, *, instance="a" * 32, op_id=None):
        import secrets
        from lapis_ui.operations import OperationsStore
        if op_id is None:
            op_id = secrets.token_hex(16)
        body = {"id": op_id, "action": action, "instance": instance, "arguments": arguments}
        if self.handler_cls.OPERATIONS is None:
            self.handler_cls.OPERATIONS = OperationsStore(pathlib.Path(self._tmp.name) / "default-ops.sqlite3")
        return self._req("POST", "/api/v1/operations", headers=headers, body=body)

    def _req(self, method, path, headers=None, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        h = dict(headers or {})
        if body is not None and not isinstance(body, (bytes, bytearray)):
            body = json.dumps(body).encode("utf-8")
            h.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=body, headers=h)
        resp = conn.getresponse()
        data = resp.read()
        hdrs = dict(resp.getheaders())
        conn.close()
        return resp.status, hdrs, data

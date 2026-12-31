# SPDX-License-Identifier: BSD-2-Clause
"""HTTP/TLS exporter server, remote node SSH poller, and CLI entrypoint."""

import argparse
import gzip
import http.server
import ipaddress
import json
import os
import pathlib
import re
import socket
import socketserver
import ssl
import stat
import subprocess
import threading

_MAX_STATIC_JSON_BYTES = 16 * 1024 * 1024


def _read_regular_file_bounded(path, max_bytes=_MAX_STATIC_JSON_BYTES, *, max_age=None):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        if max_age is not None and not 0 <= time.time() - st.st_mtime <= max_age:
            return None
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)
import time
import urllib.parse

from .eval_collect import _facade_attr, collect_eval_dataset
from .state import MODEL_NAMES, LapisMetricsState, _parse_meminfo_lines, _parse_proc_cpu_line
from .tailer import DEFAULT_WATCH_PATTERN, replay_worker, tail_worker

TLS_HARDENED_CIPHERS = (
    "ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:"
    "!aNULL:!eNULL:!MD5:!RC4:!DES:!3DES:!CBC"
)


def _is_loopback_host(host):
    if not isinstance(host, str):
        return False
    cleaned = host.strip().strip("[]").lower()
    if not cleaned:
        return False
    if cleaned == "localhost":
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def _extract_peer_identities(cert):
    identities = set()
    if not isinstance(cert, dict):
        return identities
    for rdn in cert.get("subject", ()):
        for key, value in rdn:
            if key == "commonName" and value:
                identities.add(str(value))
    for san_type, value in cert.get("subjectAltName", ()):
        if san_type in ("DNS", "IP Address", "URI") and value:
            identities.add(str(value))
    return identities


def _build_mtls_context(tls_cert, tls_key, tls_client_ca, tls_crl=None):
    tls_context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
    tls_context.verify_mode = ssl.CERT_REQUIRED
    tls_context.options |= getattr(ssl, "OP_NO_RENEGOTIATION", 0)
    tls_context.options |= getattr(ssl, "OP_NO_COMPRESSION", 0)
    try:
        tls_context.set_ciphers(TLS_HARDENED_CIPHERS)
    except ssl.SSLError:
        pass
    tls_context.load_cert_chain(tls_cert, tls_key, password="")
    tls_context.load_verify_locations(cafile=tls_client_ca)
    if tls_crl:
        tls_context.load_verify_locations(cafile=tls_crl)
        tls_context.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    return tls_context


_LATENCY_BUCKET_METRIC = rb"lapis_daemon_latency_seconds_bucket"
_LATENCY_BUCKET = re.compile(
    _LATENCY_BUCKET_METRIC + rb'\{source="(passive|active)",le="(\d+(?:\.\d+)?|\+Inf)"\} (\d{1,24})'
)


def _valid_latency_metrics(data):
    """Accept the Prometheus text counter family emitted by the WebUI archive."""
    if not data or not data.endswith(b"\n"):
        return False
    headers = set()
    last = {}
    for line in data[:-1].split(b"\n"):
        if line.startswith(b"# HELP " + _LATENCY_BUCKET_METRIC + b" "):
            kind = b"HELP"
            if any(byte < 32 or byte > 126 for byte in line):
                return False
        elif line == b"# TYPE " + _LATENCY_BUCKET_METRIC + b" counter":
            kind = b"TYPE"
        else:
            match = _LATENCY_BUCKET.fullmatch(line)
            if match is None:
                return False
            source, raw_bound, raw_count = match.groups()
            bound = float(raw_bound)
            if bound == float("inf") and raw_bound != b"+Inf":
                return False
            count = int(raw_count)
            if source in last and (bound <= last[source][0] or count < last[source][1]):
                return False
            last[source] = (bound, count)
            continue
        if kind in headers or last:
            return False
        headers.add(kind)
    return all(bound == float("inf") for bound, _ in last.values())


def make_handler(state, latency_metrics_file=None):
    class Handler(http.server.BaseHTTPRequestHandler):
        timeout = 15

        def _send_bytes(self, status, content_type, body):
            try:
                accept_enc = self.headers.get("Accept-Encoding", "")
                use_gzip = "gzip" in accept_enc.lower() and len(body) >= 512
                out = gzip.compress(body, compresslevel=4) if use_gzip else body
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                if use_gzip:
                    self.send_header("Content-Encoding", "gzip")
                    self.send_header("Vary", "Accept-Encoding")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)
            except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
                return

        def do_GET(self):
            req_path = urllib.parse.urlsplit(self.path).path
            if req_path == "/metrics":
                body = state.render_prometheus().encode("utf-8")
                if latency_metrics_file:
                    latency = _read_regular_file_bounded(latency_metrics_file, 16 * 1024, max_age=60)
                    if _valid_latency_metrics(latency):
                        body = body.rstrip(b"\n") + b"\n" + latency
                self._send_bytes(200, "text/plain; version=0.0.4; charset=utf-8", body)
            elif req_path == "/healthz":
                with state.lock:
                    model_name = state.model_name or (
                        MODEL_NAMES[state.model_id]
                        if 0 <= state.model_id < len(MODEL_NAMES)
                        else str(state.model_id)
                    )
                    payload = json.dumps({
                        "status": "ok",
                        "active_run": state.active_run,
                        "model": model_name,
                        "epoch": state.epoch,
                        "events_processed": state.events_processed,
                        "health": state.health_state,
                    }).encode("utf-8")
                self._send_bytes(200, "application/json", payload)
            elif req_path == "/dashboard.json":
                dash_path = pathlib.Path(__file__).resolve().parent.parent / "grafana_lapis_dashboard.json"
                body = _read_regular_file_bounded(dash_path)
                if body is not None:
                    self._send_bytes(200, "application/json", body)
                else:
                    self.send_response(404)
                    self.end_headers()
            elif req_path in ("/all_steps_eval_complete.json", "/eval-summary.json"):
                if state.eval_dir:
                    static_path = state.eval_dir / "all_steps_eval_complete.json"
                    body = _read_regular_file_bounded(static_path)
                    if body is None:
                        body = state.cached_eval_dataset_json()
                    self._send_bytes(200, "application/json", body)
                else:
                    self.send_response(404)
                    self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format, *args):
            return

    return Handler


def _poll_remote_node(ssh_target):
    if not isinstance(ssh_target, str) or not ssh_target or ssh_target.startswith("-"):
        return None, None
    key_args = []
    user_ssh = pathlib.Path.home() / ".ssh"
    id_key = user_ssh / "id_ed25519"
    known_hosts = user_ssh / "known_hosts"
    if id_key.is_file():
        key_args.extend(["-i", str(id_key)])
    if known_hosts.is_file():
        key_args.extend(["-o", f"UserKnownHostsFile={known_hosts}"])
    cmd = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=2",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "ControlMaster=no",
        "-o", "ControlPath=none",
        *key_args,
        "--",
        ssh_target,
        "head -n1 /proc/stat && grep -E '^(MemTotal|MemAvailable|MemFree):' /proc/meminfo",
    ]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=4.0, check=False)
    except (OSError, subprocess.SubprocessError):
        return None, None
    if res.returncode != 0 or not res.stdout:
        return None, None
    lines = res.stdout.splitlines()
    cpu_sample = _parse_proc_cpu_line(lines[0]) if lines else None
    mem_ratio = _parse_meminfo_lines(lines[1:]) if len(lines) > 1 else None
    return cpu_sample, mem_ratio


def remote_host_worker(state, stop_event, targets, poll_s=2.0):
    """Periodically poll /proc/stat & /proc/meminfo from Node 1 and Node 3 over SSH."""
    while not stop_event.is_set():
        for node_name, ssh_target in targets.items():
            if stop_event.is_set():
                break
            if not ssh_target:
                continue
            cpu_sample, mem_ratio = _poll_remote_node(ssh_target)
            if cpu_sample is not None or mem_ratio is not None:
                state.update_host_sample(node_name, cpu_sample, mem_ratio)
        stop_event.wait(max(0.5, poll_s))


class ReusableThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    max_workers = 12
    request_queue_size = 16
    request_timeout = 15
    handshake_timeout = 5

    def __init__(self, *args, tls_context=None, allowed_clients=(), **kwargs):
        self._tls_context = tls_context
        self._allowed_clients = frozenset(c for c in allowed_clients if c)
        self._active_requests = {}
        self._requests_lock = threading.Lock()
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        wrapped = request
        with self._requests_lock:
            if len(self._active_requests) >= self.max_workers:
                self.shutdown_request(request)
                return
            try:
                request.settimeout(self.request_timeout)
                if self._tls_context:
                    wrapped = self._tls_context.wrap_socket(
                        request, server_side=True, do_handshake_on_connect=False
                    )
            except BaseException:
                self.shutdown_request(wrapped)
                if wrapped is not request:
                    self.shutdown_request(request)
                return
            self._active_requests[wrapped] = time.monotonic() + self.request_timeout
        try:
            super().process_request(wrapped, client_address)
        except BaseException:
            with self._requests_lock:
                self._active_requests.pop(wrapped, None)
            self.shutdown_request(wrapped)
            raise

    def process_request_thread(self, request, client_address):
        handed_off = False
        try:
            if self._tls_context:
                try:
                    request.settimeout(min(self.handshake_timeout, self.request_timeout))
                    request.do_handshake()
                    if self._allowed_clients:
                        peer_ids = _extract_peer_identities(request.getpeercert())
                        if not (peer_ids & self._allowed_clients):
                            return
                    request.settimeout(self.request_timeout)
                except OSError:
                    return
            handed_off = True
            super().process_request_thread(request, client_address)
        finally:
            with self._requests_lock:
                self._active_requests.pop(request, None)
            if not handed_off:
                self.shutdown_request(request)

    def service_actions(self):
        now = time.monotonic()
        with self._requests_lock:
            for request, deadline in self._active_requests.items():
                if deadline is not None and now >= deadline:
                    # Free the socket I/O, retaining the slot until the worker exits.
                    self._active_requests[request] = None
                    try:
                        request.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass


def build_parser():
    p = argparse.ArgumentParser(description="LAPIS Prometheus Exporter (zero-dependency stdlib)")
    p.add_argument("--host", default="127.0.0.1", help="Metrics bind IP (default: loopback)")
    p.add_argument("--port", type=int, default=9108, help="Listen port (default: 9108)")
    p.add_argument("--tls-cert", help="PEM server certificate chain for mutual TLS")
    p.add_argument("--tls-key", help="PEM server private key")
    p.add_argument("--tls-client-ca", help="PEM CA bundle that authorizes scrape clients")
    p.add_argument("--tls-crl", help="Optional PEM CRL file to check revoked client certificates")
    p.add_argument(
        "--tls-allowed-client",
        action="append",
        default=[],
        help="Allowed client certificate CN or SAN (DNS/IP/URI) for mTLS (repeatable)",
    )
    p.add_argument(
        "--allow-insecure-plaintext",
        action="store_true",
        help="Explicitly allow unencrypted HTTP on a non-loopback --host bind",
    )
    p.add_argument("--watch-dir", help="Directory to follow the newest LAPIS JSONL file (up to two levels deep)")
    p.add_argument(
        "--watch-pattern",
        default=DEFAULT_WATCH_PATTERN,
        help="Filename glob inside --watch-dir (default: %(default)s)",
    )
    p.add_argument("--eval-dir", help="Optional directory tree of completed evaluation summaries")
    p.add_argument(
        "--dump-json",
        default=None,
        help="Write consolidated multi-step evaluation JSON to PATH and exit",
    )
    p.add_argument("--jsonl", default=None, help="Explicit live lapis-events.jsonl path to tail")
    p.add_argument("--latency-metrics-file", help="Read-only aggregate bucket file from LAPIS WebUI")
    p.add_argument("--state-file", help="Checkpoint the live JSONL offset across exporter restarts")
    p.add_argument("--replay", default=None, help="Recorded lapis-events.jsonl to replay epoch-by-epoch")
    p.add_argument("--speed", type=float, default=1.0, help="Replay speed multiplier (default: 1.0)")
    p.add_argument("--no-loop", action="store_true", help="Do not loop when using --replay")
    p.add_argument(
        "--ifaces",
        nargs="+",
        default=[],
        help="Interfaces to export (default: discover local interfaces except lo)",
    )
    p.add_argument(
        "--node1-ssh",
        default=os.environ.get("LAPIS_NODE1_SSH", ""),
        help="Optional testbed SSH target for generator CPU and memory",
    )
    p.add_argument(
        "--node3-ssh",
        default=os.environ.get("LAPIS_NODE3_SSH", ""),
        help="Optional testbed SSH target for server CPU and memory",
    )
    p.add_argument("--remote-poll-s", type=float, default=2.0, help="Remote node polling interval in seconds")
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.watch_pattern or pathlib.Path(args.watch_pattern).name != args.watch_pattern:
        parser.error("--watch-pattern must be a filename glob")
    if args.watch_pattern != DEFAULT_WATCH_PATTERN and (not args.watch_dir or args.jsonl or args.replay):
        parser.error("--watch-pattern requires live --watch-dir mode")
    if args.state_file and (args.replay or args.dump_json or not (args.jsonl or args.watch_dir)):
        parser.error("--state-file requires live --jsonl or --watch-dir mode")
    if args.state_file and args.jsonl and pathlib.Path(args.state_file).resolve() == pathlib.Path(args.jsonl).resolve():
        parser.error("--state-file and --jsonl must refer to different files")
    if args.dump_json:
        if not (args.eval_dir or args.watch_dir):
            parser.error("--dump-json requires --eval-dir or --watch-dir")
        collect_fn = _facade_attr("collect_eval_dataset", collect_eval_dataset)
        dataset, rows = collect_fn(args.eval_dir or args.watch_dir, include_compare_detail=True)
        out_path = pathlib.Path(args.dump_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(dataset, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {len(rows)} evaluation runs across {len(dataset['steps'])} steps to {out_path}", flush=True)
        return 0
    tls_context = None
    tls_args = (args.tls_cert, args.tls_key, args.tls_client_ca)
    if any(tls_args) or args.tls_crl or args.tls_allowed_client:
        if not all(tls_args):
            parser.error("mutual TLS requires --tls-cert, --tls-key and --tls-client-ca")
        try:
            tls_context = _build_mtls_context(
                args.tls_cert, args.tls_key, args.tls_client_ca, tls_crl=args.tls_crl
            )
        except (OSError, ValueError) as error:
            parser.error(f"cannot initialize mutual TLS: {error}")
    if tls_context is None and not _is_loopback_host(args.host) and not args.allow_insecure_plaintext:
        parser.error(
            f"plaintext metrics on non-loopback host {args.host!r} requires "
            "--tls-cert/--tls-key/--tls-client-ca or --allow-insecure-plaintext"
        )
    allowed_clients = []
    for item in args.tls_allowed_client:
        allowed_clients.extend(part.strip() for part in item.split(",") if part.strip())
    watch_dir = None if (args.jsonl or args.replay) else args.watch_dir
    state = LapisMetricsState(ifaces=args.ifaces, watch_dir=watch_dir, eval_dir=args.eval_dir)
    server = ReusableThreadingHTTPServer(
        (args.host, args.port),
        make_handler(state, args.latency_metrics_file),
        tls_context=tls_context,
        allowed_clients=allowed_clients,
    )
    stop_event = threading.Event()
    if args.replay:
        worker = threading.Thread(
            target=replay_worker,
            args=(state, stop_event, args.replay),
            kwargs={"speed": args.speed, "loop": not args.no_loop},
            daemon=True,
        )
    else:
        worker = threading.Thread(
            target=tail_worker,
            args=(state, stop_event),
            kwargs={
                "jsonl_path": args.jsonl,
                "watch_dir": watch_dir,
                "watch_pattern": args.watch_pattern,
                "state_file": args.state_file,
            },
            daemon=True,
        )
    worker.start()
    remote_targets = {
        k: v for k, v in (("node1", args.node1_ssh), ("node3", args.node3_ssh)) if v
    }
    if remote_targets:
        remote_thread = threading.Thread(
            target=remote_host_worker,
            args=(state, stop_event, remote_targets),
            kwargs={"poll_s": args.remote_poll_s},
            daemon=True,
        )
        remote_thread.start()
    scheme = "https" if tls_context else "http"
    print(f"LAPIS Prometheus exporter listening on {scheme}://{args.host}:{server.server_port}/metrics", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        server.server_close()
        worker.join(timeout=2)
    return 0


def _terminate(_signum, _frame):
    raise SystemExit(0)

#!/usr/bin/env python3
"""Separate HTTP/TLS processes and C UDP/DNS receivers; SSH stays system-owned."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.server
import json
import multiprocessing as mp
import os
from pathlib import Path
import signal
import socket
import socketserver
import ssl
import subprocess
import threading
import time

from common import ROOT, digest


def identity():
    return {p: digest(ROOT/p) for p in ('server.py', 'datagram.c', 'common.py', 'build/datagram')}


class Web(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def do_GET(self):
        sizes = {'/small.bin': 1024, '/medium.bin': 16384, '/large.bin': 65536}
        if self.path in ('/health', '/snapshot'):
            value = dict(service='ddos-next-01', code=identity(), pid=os.getpid(), receivers={})
            value['resource'] = dict(cpu=Path('/proc/stat').read_text().splitlines(),
                snmp=Path('/proc/net/snmp').read_text().splitlines(),
                netstat=Path('/proc/net/netstat').read_text().splitlines())
            requested = time.monotonic_ns() if self.path == '/snapshot' else 0
            if requested:
                for k in ('udp', 'dns'):
                    info = json.loads((self.server.state/f'{k}.json').read_text())
                    os.kill(info['pid'], signal.SIGUSR1)
            for k in ('udp', 'dns'):
                p = self.server.state/f'{k}.json'
                if p.exists():
                    value['receivers'][k] = json.loads(p.read_text())
                    deadline = time.monotonic()+1
                    while requested and value['receivers'][k]['monotonic_ns'] < requested:
                        if time.monotonic() > deadline:
                            self.send_error(503)
                            return
                        time.sleep(.01)
                        value['receivers'][k] = json.loads(p.read_text())
            body = json.dumps(value).encode()
        elif self.path in sizes:
            body = b'B'*sizes[self.path]
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def log_message(self, *_):
        pass


class BoundedWeb(http.server.HTTPServer):
    request_queue_size = 64
    allow_reuse_address = True

    def __init__(self, *args, **kwargs):
        self.slots = threading.BoundedSemaphore(32)
        self.pool = ThreadPoolExecutor(max_workers=32)
        super().__init__(*args, **kwargs)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        self.pool.submit(self.process, request, address)

    def process(self, request, address):
        try:
            if self.tls:
                request.settimeout(3)
                request = self.tls.wrap_socket(request, server_side=True)
            self.finish_request(request, address)
        except (OSError, ssl.SSLError):
            pass
        finally:
            self.shutdown_request(request)
            self.slots.release()


def web(args, https):
    server = BoundedWeb((args.bind, args.https_port if https else args.http_port), Web)
    server.state = args.state
    server.tls = None
    if https:
        server.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.tls.load_cert_chain(args.cert, args.key)
    server.timeout = .2
    running = True

    def stop(*_):
        nonlocal running
        running = False
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        while running:
            server.handle_request()
    finally:
        server.server_close()
        server.pool.shutdown(wait=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bind', default='192.168.20.3', choices=['192.168.20.3', '127.0.0.1'])
    p.add_argument('--cert', type=Path, required=True)
    p.add_argument('--key', type=Path, required=True)
    p.add_argument('--state', type=Path, required=True)
    for name, port in [('http',8080), ('https',8443), ('dns',53), ('udp',9000)]:
        p.add_argument(f'--{name}-port', type=int, default=port)
    args = p.parse_args()
    args.state.mkdir(parents=True, exist_ok=True)
    for k in ('udp', 'dns'):
        (args.state/f'{k}.json').unlink(missing_ok=True)
    children = []
    running = True

    def stop(*_):
        nonlocal running
        running = False
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    ctx = mp.get_context('spawn')
    try:
        for k in ('udp', 'dns'):
            children.append(subprocess.Popen([str(ROOT/'build/datagram'), k, args.bind,
                       str(getattr(args, k+'_port')), str(args.state/f'{k}.json')]))
        for https in (False, True):
            child = ctx.Process(target=web, args=(args, https))
            child.start()
            children.append(child)
        while running:
            if any((c.poll() is not None if isinstance(c, subprocess.Popen) else not c.is_alive()) for c in children):
                raise RuntimeError('A service child exited; restart entire service with fresh counters')
            time.sleep(.2)
    finally:
        for child in children:
            if isinstance(child, subprocess.Popen):
                if child.poll() is None:
                    child.terminate()
            elif child.is_alive():
                child.terminate()
        for child in children:
            if isinstance(child, subprocess.Popen):
                try:
                    child.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
            else:
                child.join(timeout=8)
                if child.is_alive():
                    child.kill()
                    child.join()


if __name__ == '__main__':
    main()

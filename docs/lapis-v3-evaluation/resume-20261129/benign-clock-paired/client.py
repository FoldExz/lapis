
import concurrent.futures
import http.client
import json
import socket
import struct
import subprocess
import sys
import time

first, duration = map(int, sys.argv[1:])
target = '192.168.20.3'
source = '192.168.10.100'
def request(service, i):
    if service == 'icmp':
        probe = subprocess.run(['ping', '-n', '-I', source, '-W', '0.4', '-c', '1', target],
                               capture_output=True, timeout=0.65)
        return probe.returncode == 0, 56
    if service == 'http':
        conn = http.client.HTTPConnection(target, 8080, timeout=0.6, source_address=(source, 0))
        try:
            conn.request('GET', '/small.bin')
            response = conn.getresponse()
            size = len(response.read())
            return response.status == 200 and size == 1024, size
        finally:
            conn.close()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(0.6)
        sock.bind((source, 0))
        sock.connect((target, 53 if service == 'dns' else 9000))
        if service == 'dns':
            payload = struct.pack('!6H', i, 0x0100, 1, 0, 0, 0)
            payload += bytes.fromhex('0161036c616204746573740000010001')
        else:
            payload = f'lapis-v3-benign-{i:05}'.encode()
        sock.send(payload)
        reply = sock.recv(65535)
    good = (len(reply) >= 12 and reply[:2] == payload[:2] and bool(reply[2] & 128)
            if service == 'dns' else reply == payload)
    return good, len(reply)

def run(service):
    for i in range(duration):
        due = first + i * 10**9 + 350_000_000
        time.sleep(max(0, (due - time.monotonic_ns()) / 10**9))
        start = time.monotonic_ns()
        size, error = 0, None
        if start > due + 200_000_000:
            outcome = 'missed'
        else:
            try:
                ok, size = request(service, i)
                outcome = 'success' if ok else 'failure'
            except (OSError, ValueError, http.client.HTTPException, subprocess.TimeoutExpired) as exc:
                outcome, error = 'failure', str(exc)
        end = time.monotonic_ns()
        print(json.dumps(dict(id=f'{service}/{i}', service=service, scheduled_ns=due,
                              start_ns=start, end_ns=end, outcome=outcome,
                              response_bytes=size if outcome == 'success' else 0,
                              latency_ns=end-start, error=error)), flush=True)
with concurrent.futures.ThreadPoolExecutor() as workers:
    list(workers.map(run, ('udp', 'dns', 'http', 'icmp')))

#!/usr/bin/env python3
"""Controlled authoritative DNS reflection inside node1 namespaces only.

No public resolver, Internet target or recursive lookup is supported. Routes
are explicit lab additions. Setup delegates to reflector_lifecycle.py with
tokened ownership and atomic journaling.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import random
import signal
import socket
import struct
import sys as _sys
import time

_sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "common"))
_sys.path.insert(0, str(Path(__file__).resolve().parent))
import env as _env  # noqa: E402
from labutil import ROOT, run, save, stamp  # noqa: E402
from frames import checksum  # noqa: E402

sys = _sys
VICTIM = _env.get_env('LAPIS_PROTECTED_IP', '192.168.20.3')
ZONE = b'\x03amp\x03lab\x04test\0'
REFLECTORS = tuple(_env.get_env_list(
    'LAPIS_REFLECTOR_IPS',
    ('198.18.200.2', '198.18.200.6', '198.18.200.10', '198.18.200.14'),
))
PROBE_SPECS = (
    ('web', 1),
    ('sz128', 16),
    ('sz256', 16),
    ('sz400', 16),
    ('sz650', 16),
    ('web', 16),
)
STIM_TXT_SUBDOMAINS = (b'', b'\x05sz256', b'\x05sz512', b'\x05sz768')


def _build_txt_rdata(target_len):
    target_len = max(32, min(969, int(target_len)))
    out = bytearray()
    rem = target_len
    while rem > 0:
        if rem == 1:
            out.append(0)
            break
        chunk = min(255, rem - 1)
        out.append(chunk)
        out.extend(b'R' * chunk)
        rem -= chunk + 1
    return bytes(out)


def _parse_txt_size(qname_wire):
    labels = []
    pos = 0
    while pos < len(qname_wire):
        ln = qname_wire[pos]
        if ln == 0:
            break
        labels.append(qname_wire[pos + 1:pos + 1 + ln].decode('ascii', errors='replace'))
        pos += 1 + ln
    for lbl in labels[:2]:
        if lbl.startswith('sz') and lbl[2:].isdigit():
            return int(lbl[2:])
    return 969


def answer(data):
    if len(data) < 12:
        return None
    ident, bits, qd, _, _, ar = struct.unpack('!6H', data[:12])
    if bits & 0xf800 or qd != 1:
        return None
    n = 12
    while n < len(data) and n - 12 < 128:
        length = data[n]
        if length & 192 or length > 63 or n + 1 + length > len(data):
            return None
        n += length + 1
        if not length:
            break
    else:
        return None
    if n + 4 > len(data) or not data[12:n].lower().endswith(ZONE):
        return None
    qtype, qclass = struct.unpack_from('!HH', data, n)
    if qtype not in (1, 16) or qclass != 1:
        return None
    if qtype == 1:
        rdata = socket.inet_aton(VICTIM)
    else:
        rdata = _build_txt_rdata(_parse_txt_size(data[12:n]))
    question = data[12:n + 4]
    opt = b''
    limit = 512
    if ar == 1 and len(data) == n + 4 + 11 and data[n + 4:n + 7] == b'\0\0\x29':
        limit = max(512, struct.unpack('!H', data[n + 7:n + 9])[0])
        limit = min(limit, 1232)
        opt = b'\0' + struct.pack('!HHIH', 41, 1232, 0, 0)
    elif ar or len(data) != n + 4:
        return None
    reply = (struct.pack('!6H', ident, 0x8400, 1, 1, 0, int(bool(opt))) + question
             + b'\xc0\x0c' + struct.pack('!HHIH', qtype, 1, 30, len(rdata)) + rdata + opt)
    if len(reply) > limit:
        reply = struct.pack('!6H', ident, 0x8600, 1, 0, 0, int(bool(opt))) + question + opt
    token = data[13:13 + data[12]].decode('ascii', errors='replace')
    return token, reply


def serve(index):
    if not 0 <= index < len(REFLECTORS):
        raise ValueError('Four fixed namespaces only')
    address = REFLECTORS[index]
    path = ROOT / 'reflector-state' / f'server-{index}.json'
    stats = {'boot': stamp(), 'pid': os.getpid(), 'address': address, 'batches': {}, 'rx': 0, 'tx': 0,
             'send_errors': 0, 'qtypes': [1, 16],
             'code_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    running = True

    def stop(*_):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, stop)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
        sock.bind((address, 53))
        sock.settimeout(.2)
        save(path, stats)
        last = time.monotonic()
        dirty = False
        while running:
            try:
                data, peer = sock.recvfrom(2048)
                if peer[0] != VICTIM:
                    continue
                parsed = answer(data)
                if parsed is None:
                    continue
                token, reply = parsed
                if token not in stats['batches'] and len(stats['batches']) >= 64:
                    del stats['batches'][next(iter(stats['batches']))]
                batch = stats['batches'].setdefault(
                    token, {'query_packets': 0, 'query_dns_bytes': 0, 'response_packets': 0, 'response_dns_bytes': 0})
                stats['rx'] += 1
                batch['query_packets'] += 1
                batch['query_dns_bytes'] += len(data)
                try:
                    sent = sock.sendto(reply, peer)
                    if sent != len(reply):
                        raise OSError('Short datagram send')
                    stats['tx'] += 1
                    batch['response_packets'] += 1
                    batch['response_dns_bytes'] += sent
                except OSError:
                    stats['send_errors'] += 1
                dirty = True
                now = time.monotonic()
                if now - last >= 1.0:
                    save(path, stats)
                    last = now
                    dirty = False
            except socket.timeout:
                if dirty:
                    save(path, stats)
                    last = time.monotonic()
                    dirty = False
        save(path, stats)


def setup():
    from reflector_lifecycle import setup as owned_setup
    return owned_setup(ROOT, stamp()['boot_id'], run, Path(__file__).resolve())


def routes(node):
    # Explicit separate invocation on node2/node3; does not alter default route.
    ref_cidr = f"{REFLECTORS[0].rsplit('.', 1)[0]}.0/24"
    if node == 'node2':
        argv = ['ip', 'route', 'add', ref_cidr,
                'via', _env.get_env('LAPIS_NODE1_OUTBOUND_IP', '192.168.10.1'),
                'dev', _env.get_env('LAPIS_NODE2_OUTSIDE_IF', '')]
    else:
        argv = ['ip', 'route', 'add', ref_cidr,
                'via', _env.get_env('LAPIS_NODE2_INSIDE_IP', '192.168.20.2'),
                'dev', _env.get_env('LAPIS_NODE3_IFACE', '')]
    run(argv)


def remove():
    from reflector_lifecycle import remove as owned_remove
    return owned_remove(ROOT, stamp()['boot_id'], run)


def collect_reflector_batches(reflection, root=ROOT):
    """Read per-reflector batch statistics from reflector-state/server-{i}.json if available."""
    indices = reflection.get('reflector_indices', [])
    segments = reflection.get('segments', [reflection])
    batches = []
    by_segment = [[] for _ in segments]
    for index in indices:
        state_file = Path(root) / 'reflector-state' / f'server-{index}.json'
        if not state_file.is_file():
            return None
        try:
            data = json.loads(state_file.read_text()).get('batches', {})
        except (OSError, ValueError):
            return None
        totals = Counter()
        for pos, seg in enumerate(segments):
            batch = data.get(seg.get('token'), {})
            by_segment[pos].append(batch)
            totals.update(batch)
        batches.append(dict(totals))
    query_b = sum(r.get('query_dns_bytes', 0) for r in batches)
    resp_b = sum(r.get('response_dns_bytes', 0) for r in batches)
    return {
        'reflector_batches': batches,
        'reflector_segment_batches': by_segment if 'segments' in reflection else None,
        'dns_payload_baf': (resp_b / query_b) if query_b else None,
    }


def stimulus(run_id, pps=800, seconds=30, sources=4, *, indices=None, qtype=16):
    if type(pps) is not int or not 1 <= pps <= 64000 or type(seconds) is not int or not 1 <= seconds <= 30 or sources not in (1, 4):
        raise ValueError('Reflection is bounded to 1..64000 query PPS, <=30s, one/four local namespaces')
    indices = tuple(range(sources)) if indices is None else tuple(indices)
    if (len(indices) != sources or len(set(indices)) != sources
            or any(type(i) is not int or not 0 <= i < 4 for i in indices)
            or qtype not in (1, 16)):
        raise ValueError('Invalid isolated reflector selection or question type')
    token = hashlib.sha256(run_id.encode()).hexdigest()[:16]
    qname = b'\x10' + token.encode() + ZONE
    scheduled = pps * seconds
    stats = {'token': token, 'scheduled_queries': scheduled, 'query_tx': 0, 'send_errors': 0,
             'late_slots': 0, 'max_late_ns': 0, 'role': 'controlled_reflection',
             'victim': VICTIM, 'reflectors': sources, 'query_dns_bytes': 0}
    stats.update(reflector_indices=list(indices), qtype=qtype)
    sockets = {}
    macs = {}
    smacs = {}
    try:
        for i in indices:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
            sockets[i] = s
            s.bind((f'ddr{i}h', 0))
            s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
            smacs[i] = bytes.fromhex(Path(f'/sys/class/net/ddr{i}h/address').read_text().strip().replace(':', ''))
            macs[i] = bytes.fromhex(run(['ip', 'netns', 'exec', f'lapis-ref-{i}', 'cat', f'/sys/class/net/ddr{i}n/address']).stdout.strip().replace(':', ''))
        lead_ns = 100_000_000
        w0 = time.time_ns()
        m0 = time.monotonic_ns()
        start = m0 + lead_ns
        start_wall = w0 + lead_ns
        for n in range(scheduled):
            i = indices[n % sources]
            due = start + n * 10**9 // pps
            delay = (due - time.monotonic_ns()) / 1e9
            if delay > 0:
                time.sleep(delay)
            late = max(0, time.monotonic_ns() - due)
            stats['late_slots'] += late > 10**9 // pps
            stats['max_late_ns'] = max(stats['max_late_ns'], late)
            smac, dmac = smacs[i], macs[i]
            qname_pkt = (b'\x10' + token.encode() + STIM_TXT_SUBDOMAINS[n % len(STIM_TXT_SUBDOMAINS)] + ZONE) if qtype == 16 else qname
            query = (struct.pack('!6H', n % 65536, 0x100, 1, 0, 0, 1) + qname_pkt
                     + struct.pack('!HH', qtype, 1) + b'\0' + struct.pack('!HHIH', 41, 1232, 0, 0))
            src = socket.inet_aton(VICTIM)
            dst = socket.inet_aton(REFLECTORS[i])
            udp = struct.pack('!4H', 50000 + i, 53, 8 + len(query), 0) + query
            value = checksum(src + dst + struct.pack('!BBH', 0, 17, len(udp)) + udp) or 65535
            udp = udp[:6] + struct.pack('!H', value) + udp[8:]
            ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), n % 65536, 0, 64, 17, 0, src, dst)
            ip = ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
            try:
                frame = dmac + smac + b'\x08\x00' + ip + udp
                if sockets[i].send(frame) != len(frame):
                    raise OSError('Short raw send')
                stats['query_tx'] += 1
                stats['query_dns_bytes'] += len(query)
            except OSError:
                stats['send_errors'] += 1
        stats['start_ns'] = start_wall
        stats['end_ns'] = time.time_ns()
        stats['mono_start_ns'] = start
        stats['mono_end_ns'] = time.monotonic_ns()
        time.sleep(0.35)
    finally:
        for s in sockets.values():
            s.close()
    return stats


def probe(seconds, rate=1, seed=1001, targets=None):
    # Run on node3; real requests across multiple reflectors & RR sizes ensure legitimate responses cross node2.
    if rate <= 0:
        raise ValueError('rate must be positive')
    target_ips = tuple(targets) if targets else REFLECTORS
    rng = random.Random(int(seed))
    total = max(1, int(round(seconds * rate)))
    interval_ns = 1_000_000_000.0 / float(rate)
    query_timeout = min(2.0, max(0.8, 2.0 / float(rate)))
    rows = []
    start = time.monotonic_ns()
    session_deadline = time.monotonic() + float(seconds) + 20.0
    due = start
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        sock.bind((VICTIM, 0))
        for i in range(total):
            if i > 0:
                due += int(interval_ns * rng.uniform(0.35, 1.65))
            time.sleep(max(0, (due - time.monotonic_ns()) / 1e9))
            begin = time.monotonic_ns()
            txid = i & 0xFFFF
            target_ip = target_ips[rng.randrange(len(target_ips))]
            label, qtype = PROBE_SPECS[rng.randrange(len(PROBE_SPECS))]
            lbl_bytes = label.encode('ascii')
            q = (struct.pack('!6H', txid, 0x100, 1, 0, 0, 1)
                 + bytes([len(lbl_bytes)]) + lbl_bytes + ZONE
                 + struct.pack('!HH', qtype, 1) + b'\0' + struct.pack('!HHIH', 41, 1232, 0, 0))
            row = {'scheduled_ns': due, 'start_ns': begin, 'target': target_ip, 'qtype': qtype, 'outcome': 'error'}
            try:
                expected = answer(q)
                sock.sendto(q, (target_ip, 53))
                deadline = min(session_deadline, time.monotonic() + query_timeout)
                while True:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise TimeoutError('DNS probe reply timed out')
                    sock.settimeout(rem)
                    data, peer = sock.recvfrom(2048)
                    if len(data) < 2:
                        continue
                    resp_txid = struct.unpack_from('!H', data, 0)[0]
                    if resp_txid != txid or peer != (target_ip, 53):
                        # Ignore delayed/out-of-order replies from earlier queries instead of shifting the queue.
                        continue
                    if expected is None or data != expected[1]:
                        raise ValueError('DNS response differs')
                    row['outcome'] = 'success'
                    row['resp_bytes'] = len(data)
                    break
            except Exception as exc:
                row['error'] = str(exc)
            row['end_ns'] = time.monotonic_ns()
            rows.append(row)
    return rows


def main():
    p = argparse.ArgumentParser()
    p.add_argument('action', choices=['setup', 'remove', 'routes', 'serve', 'probe'])
    p.add_argument('--index', type=int, default=0)
    p.add_argument('--node', choices=['node2', 'node3'])
    p.add_argument('--seconds', type=int, default=90)
    p.add_argument('--rate', type=float, default=1.0)
    p.add_argument('--seed', type=int, default=1001)
    a = p.parse_args()
    if a.action == 'setup':
        print(json.dumps(setup()))
    elif a.action == 'remove':
        remove()
    elif a.action == 'routes':
        if not a.node:
            p.error('--node required')
        routes(a.node)
    elif a.action == 'serve':
        serve(a.index)
    else:
        if not 1 <= a.seconds <= 90:
            p.error('Seconds 1..90')
        if not 0.1 <= a.rate <= 100:
            p.error('Rate 0.1..100')
        print(json.dumps(probe(a.seconds, rate=a.rate, seed=a.seed)))


if __name__ == '__main__':
    main()

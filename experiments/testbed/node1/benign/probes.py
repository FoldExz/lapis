"""One event-loop process per protocol, absolute slots, no per-operation disk I/O."""
import asyncio
from collections import Counter
import json
import math
import multiprocessing as mp
from pathlib import Path
import queue
import random
import socket
import signal
import ssl
import struct
import sys
import tempfile
import time
import zlib

_COMMON = str(Path(__file__).resolve().parents[2] / "common")
if _COMMON not in sys.path:
    sys.path.insert(0, _COMMON)
import env as _env
from benchmark_metrics import benign_completion
from .defaults import KINDS, RATES, SOURCES
from .policy import inflight_limit

UDP_SIZES = (32, 64, 128, 200, 320, 512, 768, 1024, 1200)
ICMP_SIZES = (24, 56, 64, 100, 128, 256, 512, 1024)
HTTP_CHOICES = (('/tiny.bin', 64), ('/tiny.bin', 64), ('/small.bin', 1024),
                ('/small.bin', 1024), ('/medium.bin', 16384), ('/large.bin', 65536))
DNS_LABELS = ('web', 'api', 'cdn', 'mail', 'static', 'edge')


def _op_rng(cfg, kind, number):
    seed = int(cfg.get('seed', 1001))
    khash = zlib.crc32(kind.encode('ascii'))
    return random.Random((seed * 1315423911 + khash * 2654435761 + int(number)) & 0xFFFFFFFF)


def slots(start, seconds, rate, offset=0):
    # Requested slots are independent of completion time; never shift the grid.
    spacing = round(1e9/rate)
    return [start+offset+i*spacing for i in range(math.ceil(seconds*1e9/spacing))
            if offset+i*spacing < seconds*1e9]


def _diurnal_slots(start, seconds, base_rate, offset, cfg):
    """Opt-in smooth diurnal slot schedule scaling rate from min_scale to max_scale.

    Ramp always completes by warmup_s + sustain_s so recovery holds steady at peak scale.
    """
    warmup_s = max(0.0, float(cfg.get('diurnal_warmup_s', 60.0)))
    default_rec_s = 60.0 if float(seconds) > warmup_s + 120.0 else 0.0
    recovery_s = max(0.0, float(cfg.get('diurnal_recovery_s', default_rec_s)))
    sustain_s = max(1.0, float(cfg.get('diurnal_sustain_s', max(1.0, float(seconds) - warmup_s - recovery_s))))
    default_ramp_s = min(sustain_s, max(120.0, min(180.0, sustain_s)))
    ramp_s = max(1.0, min(sustain_s, float(cfg.get('diurnal_ramp_s', default_ramp_s))))
    min_scale = max(0.1, float(cfg.get('diurnal_min_scale', 1.0)))
    max_scale = max(min_scale, float(cfg.get('diurnal_max_scale', 3.0)))
    # Cap peak effective rate at 200 ops/s to respect probes.py protocol ceiling.
    max_scale = min(max_scale, 200.0 / max(1e-9, float(base_rate)))
    horizon_s = float(seconds)
    out = []
    t_s = offset / 1e9
    while t_s < horizon_s:
        if t_s < warmup_s:
            scale = min_scale
        elif t_s < warmup_s + ramp_s:
            frac = (t_s - warmup_s) / ramp_s
            scale = min_scale + (max_scale - min_scale) * frac
        else:
            scale = max_scale
        rate_t = max(1e-6, float(base_rate) * scale)
        out.append(start + int(round(t_s * 1e9)))
        t_s += 1.0 / rate_t
    return out


def grid(start, cfg, kind, index):
    slot_offset = cfg.get('slot_offset_ns')
    offset = int(slot_offset) if slot_offset is not None else index * 1_000_000
    horizon = start + int(cfg['seconds'] * 1e9) - 1
    spacing = round(1e9 / cfg['rates'][kind])
    if cfg.get('pattern') == 'diurnal':
        values = [min(horizon, t) for t in _diurnal_slots(start, cfg['seconds'], cfg['rates'][kind], offset, cfg)]
    else:
        values = slots(start, cfg['seconds'], cfg['rates'][kind], offset)
    if cfg.get('pattern') == 'burst' and kind in ('http', 'https', 'dns', 'udp'):
        # Sub-second micro-burst clustering (800ms cycle, 350ms active core) avoids rigid 1Hz 0-pps blackouts.
        cycle_ns = 800_000_000
        active_ns = 350_000_000
        clustered = []
        for idx, t in enumerate(values):
            rel = t - start
            cyc = rel // cycle_ns
            pos = rel % cycle_ns
            compressed = start + cyc * cycle_ns + (pos * active_ns) // cycle_ns
            clustered.append(min(horizon, compressed + (idx % 7) * 50_000))
        values = clustered
    if cfg.get('vary_sizes', True) and not cfg.get('steady_no_jitter', False) and len(values) > 1:
        rng = random.Random((int(cfg.get('seed', 1001)) * 2654435761 + zlib.crc32(kind.encode('ascii'))) & 0xFFFFFFFF)
        jitter_cap = min(spacing // 3, 150_000_000)
        if jitter_cap > 0:
            values = sorted(
                max(start, min(horizon, t + rng.randint(-jitter_cap, jitter_cap)))
                for t in values
            )
    return values


async def subprocess_checked(argv):
    child = await asyncio.create_subprocess_exec(*argv, stdout=asyncio.subprocess.PIPE,
                                                  stderr=asyncio.subprocess.PIPE)
    try:
        out, err = await child.communicate()
        if child.returncode:
            raise RuntimeError((err or out)[-400:].decode(errors='replace'))
        return out
    finally:
        if child.returncode is None:
            child.kill()
            await child.wait()


def _crowd_mac_for_ip(ip_str):
    octs = [int(x) for x in ip_str.split('.')]
    return bytes((0x02, 0x24, 0x11, octs[1], octs[2], octs[3]))


def arp_probe_60b(iface, source, target_ip, timeout=2.0, smac_override=None):
    """Send an IEEE 802.3 padded (>=60 B) broadcast ARP Request and wait for its unicast reply."""
    smac = smac_override if smac_override is not None else bytes.fromhex(
        Path('/sys/class/net', iface, 'address').read_text().strip().replace(':', '')
    )
    src_ip = socket.inet_aton(source)
    dst_ip = socket.inet_aton(target_ip)
    body = struct.pack('!HHBBH6s4s6s4s', 1, 0x0800, 6, 4, 1, smac, src_ip, b'\x00' * 6, dst_ip)
    frame = (b'\xff' * 6 + smac + b'\x08\x06' + body).ljust(60, b'\x00')
    deadline = time.monotonic() + timeout
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806)) as sock:
        sock.bind((iface, 0x0806))
        if smac_override is not None:
            mreq = struct.pack('IHH8s', socket.if_nametoindex(iface), 1, 0, b'')
            sock.setsockopt(getattr(socket, 'SOL_PACKET', 263), 1, mreq)
        sock.settimeout(timeout)
        if sock.send(frame) != len(frame):
            raise OSError('Short ARP raw send')
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError('ARP reply timed out')
            sock.settimeout(rem)
            pkt = sock.recv(256)
            if len(pkt) >= 42 and pkt[12:14] == b'\x08\x06':
                htype, ptype, hlen, plen, oper = struct.unpack_from('!HHBBH', pkt, 14)
                if (htype, ptype, hlen, plen, oper) == (1, 0x0800, 6, 4, 2):
                    if pkt[28:32] == dst_ip and pkt[38:42] == src_ip:
                        return 0


async def _http_get(reader, writer, path, expected_len, keep_alive=False):
    conn = 'keep-alive' if keep_alive else 'close'
    writer.write(f'GET {path} HTTP/1.1\r\nHost: lab\r\nConnection: {conn}\r\n\r\n'.encode())
    await writer.drain()
    header = await reader.readuntil(b'\r\n\r\n')
    fields = header.decode('ascii').split('\r\n')
    if fields[0].split()[1] != '200':
        raise ValueError('HTTP status differs')
    lengths = [int(x.split(':', 1)[1]) for x in fields[1:] if x.lower().startswith('content-length:')]
    expected_byte = b'A' if path == '/1k.bin' else b'B'
    if lengths != [expected_len] or await reader.readexactly(expected_len) != expected_byte * expected_len:
        raise ValueError('HTTP body/length differs')
    return expected_len


async def operation(kind, source, number, cfg, tls, scheduled_ns=None):
    server = cfg.get('server') or _env.get_env('LAPIS_PROTECTED_IP', '192.168.20.3')
    ports = cfg.get('ports', {})
    testbed_v2 = cfg.get('testbed_v2', server == _env.get_env('LAPIS_VIP_V4', '198.18.20.10'))
    vary = bool(cfg.get('vary_sizes', True))
    imperfect = cfg.get('imperfect') or {}
    rng = _op_rng(cfg, kind, number)
    cron_shift_at_s = cfg.get('cron_shift_at_s')
    cron_active = False
    if cron_shift_at_s is not None:
        cron_start = cfg.get('_cron_start_ns', cfg.get('start_ns'))
        if scheduled_ns is not None and cron_start is not None:
            elapsed_s = (scheduled_ns - cron_start) / 1e9
        else:
            elapsed_s = number / max(1e-9, float(cfg.get('rates', RATES).get(kind, 1.0)))
        cron_active = elapsed_s >= float(cron_shift_at_s)
    if kind in ('http', 'https'):
        port = ports.get(kind, 8443 if kind == 'https' else 8080)
        if kind == 'http' and imperfect.get('tcp_miss_every') and (number + 1) % int(imperfect['tcp_miss_every']) == 0:
            port = int(ports.get('http_closed', 8089))
        reader, writer = await asyncio.open_connection(server, port, local_addr=(source, 0),
                    ssl=tls if kind == 'https' else None,
                    server_hostname=server if kind == 'https' else None, limit=8192)
        try:
            if writer.get_extra_info('sockname')[0] != source:
                raise ValueError('TCP source differs')
            if testbed_v2:
                choices = (('/1k.bin', 1024), ('/16k.bin', 16384))
                use_larger = cron_active or (vary and number % 3 == 0) or kind == 'https'
                path, expected_len = choices[use_larger]
                return await _http_get(reader, writer, path, expected_len)
            if cron_active:
                path, expected_len = tuple(cfg.get('cron_http_choice', ('/large.bin', 65536)))
                return await _http_get(reader, writer, path, expected_len, keep_alive=False)
            if vary and number % 3 == 0:
                total = 0
                total += await _http_get(reader, writer, '/tiny.bin', 64, keep_alive=True)
                total += await _http_get(reader, writer, '/tiny.bin', 64, keep_alive=True)
                total += await _http_get(reader, writer, '/small.bin', 1024, keep_alive=False)
                return total
            if vary:
                path, expected_len = rng.choice(cfg.get('http_choices', HTTP_CHOICES))
            else:
                expected_len = cfg['http_bytes']
                path = {64: '/tiny.bin', 1024: '/small.bin', 16384: '/medium.bin', 65536: '/large.bin'}[expected_len]
            return await _http_get(reader, writer, path, expected_len, keep_alive=False)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, ssl.SSLError):
                pass
    if kind == 'dns' and testbed_v2:
        zone = _env.get_env('LAPIS_DNS_ZONE', 'lab.lapis.internal').rstrip('.')
        port = ports.get('dns', 53)
        query = ('missing.' if imperfect.get('dns_miss_every') and
                 (number + 1) % int(imperfect['dns_miss_every']) == 0 else '') + zone + '.'
        reply = await subprocess_checked(['dig', '-b', source, '-p', str(port), '+noall', '+answer',
                                          '+time=2', '+tries=1', '@' + server, query, 'A'])
        valid = any(line.split() == [zone.encode('ascii') + b'.', b'300', b'IN', b'A', server.encode('ascii')]
                    for line in reply.splitlines())
        if not valid:
            raise ValueError('DNS resource record differs')
        return len(reply)
    if kind in ('udp', 'dns'):
        loop = asyncio.get_running_loop()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            sock.bind((source, 0))
            if kind == 'udp':
                udp_ports = cfg.get('udp_ports', (9000, 9001, 9002))
                port = ports['udp'] if 'udp' in ports else rng.choice(udp_ports)
                if cron_active:
                    udp_len = int(cfg.get('cron_udp_bytes', 1200))
                else:
                    udp_len = rng.choice(cfg.get('udp_sizes', UDP_SIZES)) if vary else cfg['udp_bytes']
                payload = b'B' * udp_len
                if imperfect.get('udp_miss_every') and (number + 1) % int(imperfect['udp_miss_every']) == 0:
                    port = int(ports.get('udp_closed', 9009))
            else:
                port = ports.get('dns', 53)
                ident = number % 65536
                label = rng.choice(DNS_LABELS).encode('ascii') if vary else b'web'
                if imperfect.get('dns_miss_every') and (number + 1) % int(imperfect['dns_miss_every']) == 0:
                    question = b'\x07timeout\x07invalid\0' + struct.pack('!HH', 1, 1)
                else:
                    question = bytes([len(label)]) + label + b'\x03lab\x04test\0' + struct.pack('!HH', 1, 1)
                payload = struct.pack('!6H', ident, 0x100, 1, 0, 0, 0) + question
            await loop.sock_connect(sock, (server, port))
            await loop.sock_sendall(sock, payload)
            reply = await loop.sock_recv(sock, 2048)
            if kind == 'udp':
                if reply != payload:
                    raise ValueError('UDP echo differs')
            else:
                expected = (struct.pack('!6H', ident, 0x8500, 1, 1, 0, 0) + question +
                            b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 30, 4) + socket.inet_aton(server))
                if reply != expected:
                    raise ValueError('DNS resource record differs')
            return len(reply)
    if kind == 'ssh':
        ssh_user = cfg.get('ssh_user') or _env.get_env('LAPIS_BENIGN_SSH_USER', 'fxz')
        remote = "python3 -c 'import sys;sys.stdout.buffer.write(b\"B\"*32)'"
        out = await subprocess_checked(['ssh', '-i', cfg['ssh_key'], '-b', source,
                '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
                '-o', 'UserKnownHostsFile='+cfg['known_hosts'],
                '-o', 'ConnectTimeout=2', '-p',
                str(ports.get('ssh', _env.get_env('LAPIS_BENCH_SSH_PORT', '2222') if testbed_v2 else 22)),
                f'{ssh_user}@{server}', remote])
        if out != b'B'*32:
            raise ValueError('SSH output differs')
        return len(out)
    if kind == 'icmp':
        icmp_len = rng.choice(cfg.get('icmp_sizes', ICMP_SIZES)) if vary else cfg['icmp_bytes']
        await subprocess_checked(['ping', '-n', '-I', source, '-c', '1', '-W', '2', '-s', str(icmp_len), server])
    elif kind == 'arp':
        iface = cfg.get('iface') or _env.get_env('LAPIS_NODE1_BENIGN_IFACE', '')
        gateway = cfg.get('gateway') or _env.get_env('LAPIS_GATEWAY_IP', '192.168.10.2')
        crowd_sources = cfg.get('crowd_arp_sources') or ()
        if cfg.get('arping') or int(cfg.get('arp_wire_bytes', 60)) < 60:
            await subprocess_checked([cfg.get('arping', 'arping'), '-I', iface,
                                      '-s', source, '-c', '1', '-w', '2', gateway])
        elif source in crowd_sources:
            await asyncio.to_thread(
                arp_probe_60b, iface, source, gateway,
                smac_override=_crowd_mac_for_ip(source),
            )
        else:
            await asyncio.to_thread(arp_probe_60b, iface, source, gateway)
    else:
        raise ValueError('Unknown protocol')
    return 0


async def schedule(kind, stream_index, cfg, shared_start, abort, ready, output):
    tls = ssl.create_default_context(cafile=cfg['cafile']) if kind == 'https' else None
    if not cfg.get('skip_preflight'):
        async with asyncio.timeout(3):
            await operation(kind, cfg.get('sources', SOURCES)[0], 0, cfg, tls)
    ready.put((kind, 'READY'))
    while not shared_start.value and not abort.is_set():
        await asyncio.sleep(.005)
    if abort.is_set():
        return
    start = shared_start.value
    if cfg.get('cron_shift_at_s') is not None:
        cfg = dict(cfg, _cron_start_ns=start)
    rate = cfg.get('rates', RATES)[kind]
    due_grid = grid(start, cfg, kind, stream_index)
    limit = inflight_limit(kind, rate)
    active = set()
    records = []
    spacing = round(1e9/rate)

    async def perform(number, due, source):
        while time.monotonic_ns()<due:
            await asyncio.sleep((due-time.monotonic_ns())/1e9)
        begin = time.monotonic_ns()
        row = dict(kind=kind, number=number, source=source, scheduled_ns=due,
                   start_ns=begin, submitted=True, outcome='error', response_bytes=0)
        # Submission and actual coroutine execution are checked independently.
        if begin-due >= spacing:
            row.update(submitted=False, outcome='generator_miss', reason='dispatch_late')
        else:
            try:
                async with asyncio.timeout(3):
                    if cfg.get('cron_shift_at_s') is not None:
                        row['response_bytes'] = await operation(kind, source, number, cfg, tls, scheduled_ns=due)
                    else:
                        row['response_bytes'] = await operation(kind, source, number, cfg, tls)
                row['outcome'] = 'success'
            except TimeoutError:
                row['outcome'] = 'timeout'
            except Exception as exc:
                row['error'] = f'{type(exc).__name__}: {exc}'
        row['end_ns'] = time.monotonic_ns()
        row['dispatch_lag_ns'] = begin-due
        row['latency_ns'] = row['end_ns']-begin
        records.append(row)

    for number, due in enumerate(due_grid):
        if abort.is_set():
            raise RuntimeError('Controller aborted')
        delay = (due-time.monotonic_ns())/1e9
        if delay > 0:
            await asyncio.sleep(delay)
        active = {t for t in active if not t.done()}
        source_list = cfg['crowd_arp_sources'] if (kind == 'arp' and cfg.get('crowd_arp_sources')) else cfg.get('sources', SOURCES)
        source = source_list[number % len(source_list)]
        current = time.monotonic_ns()
        if current-due >= spacing or len(active) >= limit:
            records.append(dict(kind=kind, number=number, source=source, scheduled_ns=due,
                start_ns=current, end_ns=current, submitted=False, outcome='generator_miss',
                reason='scheduler_late' if current-due >= spacing else 'inflight_limit',
                response_bytes=0, latency_ns=0, dispatch_lag_ns=current-due))
        else:
            task = asyncio.create_task(perform(number, due, source))
            active.add(task)
    await asyncio.sleep(max(0, (start+int(cfg['seconds']*1e9)-time.monotonic_ns())/1e9))
    if active:
        await asyncio.gather(*active)
    # Records leave the hot path only after measurement; spill large runs via temp file to avoid Queue pipe stalls.
    sorted_rows = sorted(records, key=lambda r: r['number'])
    if len(sorted_rows) > 1000 or cfg['seconds'] > 90:
        with tempfile.NamedTemporaryFile('w', prefix=f'lapis-probe-{kind}-', suffix='.json', delete=False) as tf:
            json.dump(sorted_rows, tf)
            spill_path = tf.name
        output.put((kind, {'file': spill_path}))
    else:
        output.put((kind, sorted_rows))


def child(kind, index, cfg, shared_start, abort, ready, output):
    # Let asyncio unwind/kill its SSH/ping subprocess before reaping this child.
    def interrupted(*_):raise KeyboardInterrupt('Probe stop requested')
    signal.signal(signal.SIGTERM,interrupted)
    try:
        asyncio.run(schedule(kind, index, cfg, shared_start, abort, ready, output))
    except BaseException as exc:
        ready.put((kind, 'ERROR', f'{type(exc).__name__}: {exc}'))


def launch(cfg):
    cfg = dict(cfg)
    seconds = cfg['seconds']
    if type(seconds) not in (int, float) or not math.isfinite(seconds) or not 1 <= seconds <= 900:
        raise ValueError('Probe duration must be 1..900s')
    rates = cfg.get('rates', RATES)
    if not isinstance(rates, dict) or set(rates) != set(KINDS):
        raise ValueError('All seven protocols required, <=200 total operations/s each')
    for kind, rate in rates.items():
        inflight_limit(kind, rate)
        if rate > 200:
            raise ValueError('Probe rate exceeds 200 operations/s')
    # Children index this field directly; pass the validated defaults explicitly.
    cfg['rates'] = dict(rates)
    ctx = mp.get_context('spawn')
    start, abort = ctx.Value('Q', 0), ctx.Event()
    ready, output = ctx.Queue(), ctx.Queue(maxsize=7)
    children = [ctx.Process(target=child, args=(k, i, cfg, start, abort, ready, output))
                for i, k in enumerate(KINDS)]
    try:
        for p in children:
            p.start()
        seen = set()
        end = time.monotonic()+15
        while len(seen) != 7:
            msg = ready.get(timeout=max(.01, end-time.monotonic()))
            if msg[1] != 'READY' or msg[0] in seen:
                raise RuntimeError(str(msg))
            seen.add(msg[0])
        explicit_start = cfg.get('start_ns')
        start.value = int(explicit_start) if explicit_start else time.monotonic_ns()+500_000_000
        return dict(start=start, abort=abort, ready=ready, output=output, children=children,
                    cfg=cfg, start_ns=start.value)
    except BaseException:
        abort.set()
        for p in children:
            if p.pid:
                p.join(timeout=4)
                if p.is_alive():
                    p.terminate()
                    p.join(timeout=4)
                    if p.is_alive():p.kill();p.join(timeout=4)
        raise


def finish(handle):
    results = {}
    deadline = handle['start_ns']/1e9+handle['cfg']['seconds']+8
    try:
        while len(results) < 7:
            if handle['abort'].is_set():
                raise RuntimeError('Probe run aborted')
            while True:
                try:
                    msg = handle['ready'].get_nowait()
                except queue.Empty:
                    break
                if msg[1] == 'ERROR':
                    raise RuntimeError(str(msg))
            try:
                kind, rows = handle['output'].get(timeout=min(.2,max(.01,deadline-time.monotonic())))
            except queue.Empty:
                if time.monotonic()>deadline or any(p.exitcode not in (None,0) for p in handle['children']):
                    raise RuntimeError('Probe child failed or exceeded bounded deadline')
                continue
            if kind in results:
                raise RuntimeError('Duplicate child report')
            if isinstance(rows, dict) and 'file' in rows:
                spill_path = Path(rows['file'])
                try:
                    rows = json.loads(spill_path.read_text())
                finally:
                    spill_path.unlink(missing_ok=True)
            results[kind] = rows
        for p in handle['children']:
            p.join(timeout=3)
            if p.exitcode != 0:
                raise RuntimeError('Probe child failed to exit cleanly')
        return [r for kind in KINDS for r in results[kind]]
    finally:
        handle['abort'].set()
        for p in handle['children']:
            if p.is_alive():
                p.terminate()
                p.join(timeout=4)
                if p.is_alive():p.kill();p.join(timeout=4)
        handle['output'].close()
        handle['ready'].close()


def report(rows, phases):
    result = {}
    for kind in KINDS:
        result[kind] = {}
        for label, begin, end in phases:
            selected = [r for r in rows if r['kind'] == kind and begin <= r['scheduled_ns'] < end]
            counts = Counter(r['outcome'] for r in selected)
            latency = sorted(r['latency_ns']/1e6 for r in selected if r['outcome'] == 'success')
            result[kind][label] = dict(requested=len(selected), outcomes=dict(counts),
                p95_success_ms=latency[max(0, math.ceil(.95*len(latency))-1)] if latency else None,
                p99_success_ms=latency[math.ceil(.99 * len(latency)) - 1] if latency else None,
                success_bytes=sum(r['response_bytes'] for r in selected if r['outcome'] == 'success'),
                client_ips_submitted=len({r["source"] for r in selected if r.get("submitted") and r.get("source")}),
                service_effect_usable=bool(selected) and not counts['generator_miss'],
                **benign_completion(selected, begin, end))
    return result

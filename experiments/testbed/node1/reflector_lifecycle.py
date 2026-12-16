"""Owned lab-resource cleanup. No packet generation; no global forwarding writes.

Kernel mutations and disk writes are not one atomic transaction. A namespace
created before its inode is journalled is deliberately left for inspection;
ambiguous ownership is never inferred from a familiar name. SIGKILL/power loss
require a later remove(), whereas ordinary setup failures roll back immediately.
"""
from contextlib import contextmanager
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys as _sys
import uuid

_sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "common"))
import env as _env  # noqa: E402
from labutil import save  # noqa: E402

sys = _sys
NODE1_IFACE = _env.get_env('LAPIS_NODE1_IFACE', '')
OUTBOUND_IP = _env.get_env('LAPIS_NODE1_OUTBOUND_IP', '192.168.10.100')
GATEWAY_IP = _env.get_env('LAPIS_GATEWAY_IP', '192.168.10.2')
PROTECTED_IP = _env.get_env('LAPIS_PROTECTED_IP', '192.168.20.3')
REFLECTOR_IPS = tuple(_env.get_env_list(
    'LAPIS_REFLECTOR_IPS',
    ('198.18.200.2', '198.18.200.6', '198.18.200.10', '198.18.200.14'),
))


def validate_reflector_ips(ips):
    """Validate that every reflector IP is a usable host on a disjoint /30 within one /24."""
    if not ips:
        raise ValueError('REFLECTOR_IPS must not be empty')
    seen_nets = set()
    slash24s = set()
    pairs = []
    for raw in ips:
        addr = ipaddress.IPv4Address(raw)
        net = ipaddress.IPv4Network(f'{addr}/30', strict=False)
        hosts = list(net.hosts())
        if addr not in hosts:
            raise ValueError(f'reflector IP {addr} is network/broadcast address of {net}, not a valid /30 host')
        if net in seen_nets:
            raise ValueError(f'reflector IP {addr} overlaps /30 subnet {net}')
        seen_nets.add(net)
        slash24s.add(str(ipaddress.IPv4Network(f'{addr}/24', strict=False)))
        host_ip = str(next(h for h in hosts if h != addr))
        pairs.append((str(addr), host_ip, net))
    if len(slash24s) != 1:
        raise ValueError(f'reflector IPs must share one /24 prefix (got {sorted(slash24s)})')
    return tuple(pairs)


def _cidr24(ip):
    return str(ipaddress.ip_network(f'{ip}/24', strict=False))


OUTBOUND_CIDR = _cidr24(OUTBOUND_IP)
PROTECTED_CIDR = _cidr24(PROTECTED_IP)
REFLECTOR_CIDR = _cidr24(REFLECTOR_IPS[0])
REFLECTOR_NAMESPACES = tuple(f'lapis-ref-{i}' for i in range(len(REFLECTOR_IPS)))

FORWARD = Path('/proc/sys/net/ipv4/ip_forward')
NETNS = Path('/run/netns')
ROUTES = (
    [OUTBOUND_CIDR, 'dev', NODE1_IFACE, 'src', OUTBOUND_IP],
    [PROTECTED_CIDR, 'via', GATEWAY_IP, 'dev', NODE1_IFACE],
)
RULE = ['pref', '1122', 'from', REFLECTOR_CIDR, 'lookup', '122']


@contextmanager
def locked(root):
    folder = Path(root) / 'reflector-state'
    folder.mkdir(parents=True, exist_ok=True)
    with (folder / 'lifecycle.lock').open('a') as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield folder / 'setup.json'


def _json(run, args):
    return json.loads(run(args).stdout or '[]')


def _names(run):
    return {row.split()[0] for row in run(['ip', 'netns', 'list']).stdout.splitlines() if row.strip()}


def _identity(name):
    s = (NETNS / name).stat()
    return [s.st_dev, s.st_ino]


def _remove(path, boot_id, run):
    if not path.exists():
        return {'removed': False, 'already_absent': True}
    state = json.loads(path.read_text())
    # Validate EVERYTHING before issuing a destructive command.
    if state.get('schema') != 2 or state.get('boot_id') != boot_id:
        raise ValueError('Legacy or stale-boot journal: ownership is unproven; inspect manually')
    token = state.get('owner', '')
    if not isinstance(token, str) or not re.fullmatch(r'[0-9a-f]{32}', token):
        raise ValueError('Invalid ownership token')
    if (not isinstance(state.get('namespaces'), dict)
            or not isinstance(state.get('pending'), list)
            or not set(state['namespaces']) <= set(REFLECTOR_NAMESPACES)
            or not set(state['pending']) <= set(REFLECTOR_NAMESPACES)):
        raise ValueError('Invalid namespace journal')
    expected_units = {f'lapis-reflector-{token}-{i}.service' for i in range(len(REFLECTOR_IPS))}
    if not isinstance(state.get('units'), list) or not set(state['units']) <= expected_units:
        raise ValueError('Invalid service journal')
    errors = []
    for unit in state['units']:
        try:
            load = run(['systemctl', 'show', '--property=LoadState', '--value', unit]).stdout.strip()
            if load != 'not-found':
                run(['systemctl', 'stop', unit])
        except Exception as exc:
            errors.append(f'{unit}: {exc}')
    # Stop failures must not be hidden by deleting the namespace handle.
    if errors:
        raise RuntimeError('; '.join(errors))
    names = _names(run)
    for ns in state['pending']:
        if ns in names and ns not in state['namespaces']:
            errors.append(f'{ns}: creation interrupted before ownership was recorded; inspect manually')
    for ns, identity in reversed(list(state['namespaces'].items())):
        try:
            if ns in names:
                if _identity(ns) != identity:
                    raise ValueError('namespace identity changed; refusing deletion')
                if run(['ip', 'netns', 'pids', ns]).stdout.strip():
                    raise ValueError('namespace still has processes; refusing deletion')
                run(['ip', 'netns', 'del', ns])
        except Exception as exc:
            errors.append(f'{ns}: {exc}')
    # Alias assigned in the creation command proves ownership even after a crash.
    for row in _json(run, ['ip', '-j', 'link', 'show']):
        if row.get('ifalias') == 'lapis-reflector:' + token and row.get('ifname') in {f'ddr{i}{s}' for i in range(4) for s in ('h', 'n')}:
            try:
                run(['ip', 'link', 'del', row['ifname']])
            except Exception as exc:
                errors.append(str(exc))
    if state.get('table_reserved'):
        try:
            # Match the full rule; never delete by priority alone or flush a shared table.
            ref_net = REFLECTOR_CIDR.split('/')[0]
            for row in _json(run, ['ip', '-j', '-4', 'rule', 'show']):
                src_ok = (row.get('src') == REFLECTOR_CIDR
                          or (row.get('src') == ref_net and row.get('srclen') == 24))
                if (row.get('priority') == 1122 and str(row.get('table')) == '122'
                        and src_ok and row.get('dst', 'all') == 'all'
                        and not (set(row) - {'priority', 'table', 'src', 'srclen', 'dst', 'protocol'})):
                    run(['ip', '-4', 'rule', 'del', *RULE])
            # Showing all routes avoids treating a missing table as a command error.
            for row in _json(run, ['ip', '-j', '-4', 'route', 'show', 'table', 'all']):
                if str(row.get('table')) != '122' or row.get('dev') != NODE1_IFACE:
                    continue
                if (row.get('dst') == OUTBOUND_CIDR and row.get('prefsrc') == OUTBOUND_IP
                        and not row.get('gateway')):
                    run(['ip', '-4', 'route', 'del', 'table', '122', *ROUTES[0]])
                elif row.get('dst') == PROTECTED_CIDR and row.get('gateway') == GATEWAY_IP:
                    run(['ip', '-4', 'route', 'del', 'table', '122', *ROUTES[1]])
        except Exception as exc:
            errors.append(str(exc))
    if errors:
        # Preserve the journal. A repeat remove checks what still exists.
        raise RuntimeError('; '.join(errors))
    path.rename(path.with_name(f'setup.removed-{token}.json'))
    return {'removed': True, 'owner': token}


def remove(root, boot_id, run):
    with locked(root) as path:
        return _remove(path, boot_id, run)


def setup(root, boot_id, run, server_script):
    if os.geteuid() != 0:
        raise PermissionError('Namespace setup needs root on node1')
    reflector_pairs = validate_reflector_ips(REFLECTOR_IPS)
    with locked(root) as path:
        if path.exists():
            raise ValueError('Setup journal exists; remove or inspect it first')
        # ip_forward is shared host state; changing it also resets other IPv4
        # sysctls. Treat it as an administrator-owned prerequisite, not ours.
        if FORWARD.read_text().strip() != '1':
            raise ValueError('Host forwarding must already be enabled by the lab administrator')
        if _names(run) & set(REFLECTOR_NAMESPACES):
            raise ValueError('Namespace name collision')
        links = _json(run, ['ip', '-j', 'link', 'show'])
        if {r.get('ifname') for r in links} & {f'ddr{i}{s}' for i in range(len(REFLECTOR_IPS)) for s in ('h', 'n')}:
            raise ValueError('Veth name collision')
        addresses = _json(run, ['ip', '-j', '-4', 'addr', 'show', 'dev', NODE1_IFACE])
        if not any(a.get('local') == OUTBOUND_IP for r in addresses for a in r.get('addr_info', [])):
            raise ValueError(f'Node1 {NODE1_IFACE} must own {OUTBOUND_IP}')
        rules = _json(run, ['ip', '-j', '-4', 'rule', 'show'])
        routes = _json(run, ['ip', '-j', '-4', 'route', 'show', 'table', 'all'])
        if any(r.get('priority') == 1122 or str(r.get('table')) == '122' for r in rules + routes):
            raise ValueError('Routing table/rule 122/1122 already in use')
        token = uuid.uuid4().hex
        state = dict(schema=2, owner=token, boot_id=boot_id, namespaces={}, pending=[], units=[],
                     table_reserved=False, complete=False)
        save(path, state)
        previous_handler = signal.getsignal(signal.SIGTERM)
        def interrupted(*_):
            raise InterruptedError('SIGTERM during reflector setup')
        signal.signal(signal.SIGTERM, interrupted)
        try:
            for i, (ref_ip, host_ip, _net) in enumerate(reflector_pairs):
                ns=f'lapis-ref-{i}'; host=f'ddr{i}h'; peer=f'ddr{i}n'
                state['pending'].append(ns); save(path, state)
                run(['ip', 'netns', 'add', ns])
                state['namespaces'][ns] = _identity(ns); save(path, state)
                run(['ip', 'link', 'add', host, 'alias', 'lapis-reflector:' + token,
                     'type', 'veth', 'peer', 'name', peer])
                run(['ip', 'link', 'set', peer, 'netns', ns])
                run(['ip', 'addr', 'add', f'{host_ip}/30', 'dev', host])
                run(['ip', 'link', 'set', host, 'up'])
                prefix = ['ip', 'netns', 'exec', ns, 'ip']
                run(prefix + ['link', 'set', 'lo', 'up'])
                run(prefix + ['addr', 'add', f'{ref_ip}/30', 'dev', peer])
                run(prefix + ['link', 'set', peer, 'up'])
                run(prefix + ['route', 'add', 'default', 'via', host_ip])
            state['table_reserved'] = True; save(path, state)
            for route in ROUTES:
                run(['ip', '-4', 'route', 'add', 'table', '122', *route])
            run(['ip', '-4', 'rule', 'add', *RULE])
            for i in range(len(REFLECTOR_IPS)):
                unit=f'lapis-reflector-{token}-{i}.service'
                state['units'].append(unit); save(path, state)
                run(['systemd-run', '--collect', '--unit', unit, '--property', 'WorkingDirectory='+str(root),
                     'ip', 'netns', 'exec', f'lapis-ref-{i}', sys.executable, str(server_script), 'serve', '--index', str(i)])
            state['complete'] = True; save(path, state)
        except BaseException as setup_error:
            try:
                _remove(path, boot_id, run)
            except Exception as cleanup_error:
                raise RuntimeError(f'Setup failed: {setup_error}; cleanup incomplete: {cleanup_error}; journal retained') from setup_error
            raise
        finally:
            signal.signal(signal.SIGTERM, previous_handler)
        return state

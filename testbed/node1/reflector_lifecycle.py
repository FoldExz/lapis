import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "common"))
import env as _env  # noqa: F401
"""Owned lab-resource cleanup. No packet generation; no global forwarding writes.

Kernel mutations and disk writes are not one atomic transaction. A namespace
created before its inode is journalled is deliberately left for inspection;
ambiguous ownership is never inferred from a familiar name. SIGKILL/power loss
require a later remove(), whereas ordinary setup failures roll back immediately.
"""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import uuid

FORWARD = Path('/proc/sys/net/ipv4/ip_forward')
NETNS = Path('/run/netns')
ROUTES = (
    ['192.168.10.0/24', 'dev', 'ens21', 'src', '192.168.10.100'],
    ['192.168.20.0/24', 'via', '192.168.10.2', 'dev', 'ens21'],
)
RULE = ['pref', '1122', 'from', '198.18.0.0/24', 'lookup', '122']


def atomic_save(path, record):
    path = Path(path)
    tmp = path.with_suffix('.tmp')
    with tmp.open('w') as f:
        json.dump(record, f, indent=2)
        f.write('\n'); f.flush(); os.fsync(f.fileno())
    os.replace(tmp, path)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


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
            or not set(state['namespaces']) <= {f'ddos-ref-{i}' for i in range(4)}
            or not set(state['pending']) <= {f'ddos-ref-{i}' for i in range(4)}):
        raise ValueError('Invalid namespace journal')
    expected_units = {f'ddos-reflector-{token}-{i}.service' for i in range(4)}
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
            for row in _json(run, ['ip', '-j', '-4', 'rule', 'show']):
                src_ok = (row.get('src') == '198.18.0.0/24'
                          or (row.get('src') == '198.18.0.0' and row.get('srclen') == 24))
                if (row.get('priority') == 1122 and str(row.get('table')) == '122'
                        and src_ok and row.get('dst', 'all') == 'all'
                        and not (set(row) - {'priority', 'table', 'src', 'srclen', 'dst', 'protocol'})):
                    run(['ip', '-4', 'rule', 'del', *RULE])
            # Showing all routes avoids treating a missing table as a command error.
            for row in _json(run, ['ip', '-j', '-4', 'route', 'show', 'table', 'all']):
                if str(row.get('table')) != '122' or row.get('dev') != 'ens21':
                    continue
                if (row.get('dst') == '192.168.10.0/24' and row.get('prefsrc') == '192.168.10.100'
                        and not row.get('gateway')):
                    run(['ip', '-4', 'route', 'del', 'table', '122', *ROUTES[0]])
                elif row.get('dst') == '192.168.20.0/24' and row.get('gateway') == '192.168.10.2':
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
    with locked(root) as path:
        if path.exists():
            raise ValueError('Setup journal exists; remove or inspect it first')
        # ip_forward is shared host state; changing it also resets other IPv4
        # sysctls. Treat it as an administrator-owned prerequisite, not ours.
        if FORWARD.read_text().strip() != '1':
            raise ValueError('Host forwarding must already be enabled by the lab administrator')
        if _names(run) & {f'ddos-ref-{i}' for i in range(4)}:
            raise ValueError('Namespace name collision')
        links = _json(run, ['ip', '-j', 'link', 'show'])
        if {r.get('ifname') for r in links} & {f'ddr{i}{s}' for i in range(4) for s in ('h', 'n')}:
            raise ValueError('Veth name collision')
        addresses = _json(run, ['ip', '-j', '-4', 'addr', 'show', 'dev', 'ens21'])
        if not any(a.get('local') == '192.168.10.100' for r in addresses for a in r.get('addr_info', [])):
            raise ValueError('Node1 ens21 must own 192.168.10.100')
        rules = _json(run, ['ip', '-j', '-4', 'rule', 'show'])
        routes = _json(run, ['ip', '-j', '-4', 'route', 'show', 'table', 'all'])
        if any(r.get('priority') == 1122 or str(r.get('table')) == '122' for r in rules + routes):
            raise ValueError('Routing table/rule 122/1122 already in use')
        token = uuid.uuid4().hex
        state = dict(schema=2, owner=token, boot_id=boot_id, namespaces={}, pending=[], units=[],
                     table_reserved=False, complete=False)
        atomic_save(path, state)
        previous_handler = signal.getsignal(signal.SIGTERM)
        def interrupted(*_):
            raise InterruptedError('SIGTERM during reflector setup')
        signal.signal(signal.SIGTERM, interrupted)
        try:
            for i in range(4):
                ns=f'ddos-ref-{i}'; host=f'ddr{i}h'; peer=f'ddr{i}n'
                state['pending'].append(ns); atomic_save(path, state)
                run(['ip', 'netns', 'add', ns])
                state['namespaces'][ns] = _identity(ns); atomic_save(path, state)
                run(['ip', 'link', 'add', host, 'alias', 'lapis-reflector:' + token,
                     'type', 'veth', 'peer', 'name', peer])
                run(['ip', 'link', 'set', peer, 'netns', ns])
                run(['ip', 'addr', 'add', f'198.18.0.{4*i+1}/30', 'dev', host])
                run(['ip', 'link', 'set', host, 'up'])
                prefix = ['ip', 'netns', 'exec', ns, 'ip']
                run(prefix + ['link', 'set', 'lo', 'up'])
                run(prefix + ['addr', 'add', f'198.18.0.{4*i+2}/30', 'dev', peer])
                run(prefix + ['link', 'set', peer, 'up'])
                run(prefix + ['route', 'add', 'default', 'via', f'198.18.0.{4*i+1}'])
            state['table_reserved'] = True; atomic_save(path, state)
            for route in ROUTES:
                run(['ip', '-4', 'route', 'add', 'table', '122', *route])
            run(['ip', '-4', 'rule', 'add', *RULE])
            for i in range(4):
                unit=f'ddos-reflector-{token}-{i}.service'
                state['units'].append(unit); atomic_save(path, state)
                run(['systemd-run', '--collect', '--unit', unit, '--property', 'WorkingDirectory='+str(root),
                     'ip', 'netns', 'exec', f'ddos-ref-{i}', sys.executable, str(server_script), 'serve', '--index', str(i)])
            state['complete'] = True; atomic_save(path, state)
        except BaseException as setup_error:
            try:
                _remove(path, boot_id, run)
            except Exception as cleanup_error:
                raise RuntimeError(f'Setup failed: {setup_error}; cleanup incomplete: {cleanup_error}; journal retained') from setup_error
            raise
        finally:
            signal.signal(signal.SIGTERM, previous_handler)
        return state

"""Fail one private volume shared by policy, audit and telemetry; retain recovery."""
import errno
import json
import os
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests" / "harness"))
from live_harness import require, wait_for
from soak_live import receive, stop


def exercise(kind, state, config, proc, client, call, commit, udp, snapshot):
    fillers = []
    snapshots = []
    audit = config.parent / "audit"
    old = config.read_bytes()

    def running():
        return dict(item.split("=", 1) for item in call("GET running").split()[1:])

    def fail_volume():
        if kind == "inodes":
            for number in range(1024):
                path = config.parent / f"fill-{number}"
                try:
                    path.touch(exist_ok=False)
                    fillers.append(path)
                except OSError as error:
                    require(error.errno == errno.ENOSPC, "unexpected inode failure")
                    break
            else:
                raise RuntimeError("inode limit not reached")
            require(os.statvfs(config.parent).f_favail == 0, "inode capacity remains")
        else:
            path = config.parent / "fill-bytes"
            fillers.append(path)
            try:
                with path.open('wb', buffering=0) as output:
                    for _ in range(32):
                        output.write(b'x' * (1024 * 1024))
            except OSError as error:
                require(error.errno == errno.ENOSPC, "unexpected byte failure")
            else:
                raise RuntimeError("byte limit not reached")
            require(os.statvfs(config.parent).f_bavail == 0, "byte capacity remains")

    def recover_volume():
        while fillers:
            fillers.pop().unlink()

    def traffic(label, allowed):
        require(udp(9000) == allowed and not udp(9999), f"{label}: wrong UDP policy")
        client.stdin.write(json.dumps({"mode": "enforce", "phase": label, "seconds": 2}) + '\n')
        client.stdin.flush()
        require(receive(client, timeout=10)["phase_done"] == "enforce", "HTTP/DNS failed")

    for phase in ('manual-rollback', 'timeout-rollback'):
        call('SET service delete 192.168.20.3 9000 udp')
        call('SET window-ms 1200')
        commit(30 if phase == 'manual-rollback' else 12, confirm=False)
        require(not udp(9000), "trial was not active before storage failure")
        fail_volume()
        failed = wait_for(snapshot, lambda data: data['storage']['audit']['state'] == 'error', "audit storage failure")
        call('CONFIRM', 'ERR audit logging unavailable')
        call('SET mode observe', 'ERR audit logging unavailable')
        # Emergency block operations remain available and exercise the audit sink.
        for _ in range(1 if kind == 'inodes' else 48):
            call('BLOCK 203.0.113.88 udp 60')
            call('UNBLOCK 203.0.113.88 udp')
        if kind != 'inodes':
            wait_for(snapshot, lambda data: data['storage']['audit']['write_errors'] > 0,
                     "actual audit write failure", timeout=3)
        traffic(phase + '-trial', False)
        if phase == 'manual-rollback':
            call('ROLLBACK', 'OK rolled back')
        wait_for(running, lambda row: row.get('pending_confirm') == '0' and row.get('window_ms') == '1000',
                 "rollback with unavailable audit storage", timeout=12)
        require(config.read_bytes() == old, "audit failure changed confirmed running file")
        traffic(phase + '-restored', True)
        failed = snapshot()
        require(failed['status']['available'] and failed['traffic'], "inspection lost live counters")
        snapshots.append(failed)
        recover_volume()
        recovered = wait_for(snapshot, lambda data: data['status'].get('logging') == 'ok' and
                             data['storage']['audit']['state'] != 'error' and
                             data['storage']['event']['state'] != 'error', "automatic logger recovery", timeout=12)
        # An accepted administrative action must produce a fresh valid audit row.
        offset = audit.stat().st_size
        call('DISCARD')

        def recorded():
            for line in audit.read_bytes()[offset:].splitlines():
                try:
                    if json.loads(line).get('action') == 'discard':
                        return True
                except (ValueError, UnicodeDecodeError):
                    pass
            return False

        wait_for(recorded, bool, "audit writes resumed after freeing shared volume")

    call('SET service delete 192.168.20.3 9000 udp')
    call('SET window-ms 1300')
    commit(30)
    final = snapshot()
    require(running()['pending_confirm'] == '0' and b'window_ms=1300\n' in config.read_bytes(),
            "confirmed save failed after storage recovery")
    traffic('confirmed-after-recovery', False)
    stop(proc)
    losses = {key: final['storage'][key]['dropped_records'] for key in ('event', 'audit')}
    expected_exit = 1 if any(losses.values()) else 0
    rows = [json.loads(line) for line in (state / 'transactions.jsonl').read_text().splitlines()]
    require(rows and all(row['ok'] for row in rows), "legitimate traffic or deny probe failed")
    report = {'status': 'PASS' if proc.returncode == expected_exit else 'FAIL', 'scenario': kind,
              'shared_volume': True, 'manual_rollback': True, 'timeout_rollback': True,
              'confirm_rejected_without_audit': True, 'audit_recovered_without_restart': True,
              'new_policy_saved_after_recovery': True, 'losses': losses,
              'expected_exit_status': expected_exit, 'actual_exit_status': proc.returncode,
              'http_success': sum(row['kind'] == 'http' for row in rows),
              'dns_success': sum(row['kind'] == 'dns' for row in rows),
              'failure_storage': [row['storage'] for row in snapshots], 'recovered_storage': final['storage'],
              'limitation': 'Private 16 MiB tmpfs, actual inode/byte ENOSPC; native XDP veth. Inode exhaustion can still allow appends to open logs. No read-only transition, power-loss or physical NIC test.'}
    (state / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report), flush=True)
    require(proc.returncode == expected_exit, "shutdown hid historical disk record loss")

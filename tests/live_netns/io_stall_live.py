"""Inject a bounded log/config I/O stall and check native XDP, transactions and UI.

Uses only an initially empty network namespace and virtual client/server links.
The delayed syscall is simulated; no host filesystem or block device is stalled.
"""

import argparse
import errno
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests" / "harness"))
from live_harness import IP, OUTSIDE, PROTECTED, configure_router, require, run, wait_for, wait_for_commit
from soak_live import NSENTER, receive, stop
from staging_live import check_isolation


def main(args):
    check_isolation()
    state = args.artifacts.resolve()
    state.mkdir(parents=True, exist_ok=False)
    if args.peer_xdp_pass and not args.peer_xdp_pass.is_file():
        raise RuntimeError(f"missing veth peer fixture {args.peer_xdp_pass}; build xdp_pass.bpf.o in LAPIS_TEST_OUT")
    pinned_mount = None
    store_mount = None
    install = args.rootfs.resolve() / "usr/local"
    daemon, cli = (install / "sbin" / name for name in ("lapis_run", "lapisctl"))
    obj = install / "lib/lapis/lapis.bpf.o"
    configure_router()
    duration = 3 if args.crash else 80 if args.timeout_preparation else 65 if args.overflow else 35
    stall_seconds = 65 if args.timeout_preparation else 45 if args.overflow else 20
    children = []
    try:
        if args.pinned:
            require(os.readlink('/proc/self/ns/mnt') != os.readlink('/proc/1/ns/mnt'),
                    "pinned tests require an unshared private mount namespace")
            pinned_mount = state / "bpffs"
            pinned_mount.mkdir()
            run('/usr/bin/mount', '-t', 'bpf', 'bpf', pinned_mount)
        if args.exhaustion:
            require(os.readlink('/proc/self/ns/mnt') != os.readlink('/proc/1/ns/mnt'),
                    "exhaustion tests require an unshared private mount namespace")
            store_mount = state / "config-store"
            store_mount.mkdir()
            run('/usr/bin/mount', '-t', 'tmpfs', '-o', 'size=16m,nr_inodes=256,mode=0700',
                'lapis-test-store', store_mount)
        for role, interface, address, gateway in (
            ("server", "lapinpeer", PROTECTED, "192.168.20.1"),
            ("client", "lapoutpeer", OUTSIDE, "192.168.10.1"),
        ):
            with (state / f"{role}.stderr").open("w") as log:
                child = subprocess.Popen(["/usr/bin/unshare", "--net", sys.executable, "-B",
                                          Path(__file__).with_name("soak_live.py"), "--endpoint", role,
                                          "--artifacts", state], stdin=subprocess.PIPE,
                                         stdout=subprocess.PIPE, stderr=log, text=True)
            children.append(child)
            require(receive(child) == {"namespace_ready": role}, "endpoint namespace failed")
            run(IP, "link", "set", interface, "netns", str(child.pid))
            prefix = (NSENTER, f"--net=/proc/{child.pid}/ns/net", "--", IP)
            run(*prefix, "link", "set", "lo", "up")
            run(*prefix, "addr", "add", f"{address}/24", "dev", interface)
            run(*prefix, "link", "set", interface, "up")
            if args.peer_xdp_pass:
                run(*prefix, "link", "set", "dev", interface, "xdpdrv", "obj",
                    args.peer_xdp_pass.resolve(), "sec", "xdp")
            run(*prefix, "route", "add", "default", "via", gateway)
            child.stdin.write("start\n")
            child.stdin.flush()
            require(receive(child) == {"ready": role}, "endpoint failed to start")

        control, events = state / "control", state / "events.jsonl"
        entered, released = state / "entered", state / "released"
        trigger = state / "trigger"
        config = store_mount / "policy" if store_mount else state / "config"
        if args.shared_storage:
            events = store_mount / "events"
        audit_path = store_mount / "audit" if args.shared_storage else state / "audit"
        daemon_args = [daemon, obj, "lapout", "lapin", events, "--require-native", "--append-log",
                       "--seconds", "90", "--control-socket", control,
                       "--config", config, "--audit", audit_path,
                       "--tc-lease", state / "tc-lease.json"]
        if pinned_mount:
            daemon_args += ["--pin-dir", pinned_mount / "lapis"]
        daemon_env = {**os.environ, "LD_PRELOAD": str(args.preload.resolve()),
                      "LAPIS_TEST_STALL_LOG": str(events), "LAPIS_TEST_STALL_CONFIG": str(state / "config"),
                      "LAPIS_TEST_STALL_TRIGGER": str(trigger), "LAPIS_TEST_STALL_ENTERED": str(entered),
                      "LAPIS_TEST_STALL_RELEASED": str(released), "LAPIS_TEST_STALL_SECONDS": str(stall_seconds)}
        if args.preparation:
            daemon_env["LAPIS_TEST_STALL_PREPARATION"] = "1"
        if args.fail_preparation:
            daemon_env["LAPIS_TEST_FAIL_SYNC"] = "1"
        if args.history_fsync:
            daemon_env["LAPIS_TEST_STALL_HISTORY"] = "1"
        if args.exhaustion and args.exhaustion.startswith("quota"):
            daemon_env.update(LAPIS_TEST_FAIL_STORE=str(config), LAPIS_TEST_FAIL_ERRNO="EDQUOT",
                              LAPIS_TEST_FAIL_TRIGGER=str(state / "quota-trigger"),
                              LAPIS_TEST_FAIL_AT="create" if args.exhaustion == "quota-create" else "sync")
        with (state / "daemon.stderr").open("w") as log:
            proc = subprocess.Popen(daemon_args, stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=daemon_env)
        children.append(proc)

        def call(command, expected="OK"):
            result = subprocess.run([cli, "--socket", control, "--timeout", "1000", *command.split()],
                                    text=True, capture_output=True, timeout=3)
            reply = result.stdout.strip()
            require(reply.startswith(expected) and result.returncode == (1 if expected.startswith("ERR") else 0),
                    f"{command}: rc={result.returncode} {reply} {result.stderr.strip()}")
            return reply

        def status():
            require(proc.poll() is None, "test daemon exited")
            return call("STATUS") if control.exists() else ""

        def commit(seconds, confirm=True, await_activation=True):
            def attempt():
                reply = run(cli, "--socket", control, "COMMIT", str(seconds)).strip()
                if reply.startswith("ERR invalid timer windows observed"):
                    return False
                require(reply.startswith(("OK committed-confirmed", "OK preparing-commit")), f"commit failed: {reply}")
                return True
            wait_for(attempt, bool, "commit readiness")
            if await_activation:
                wait_for_commit(call)
            if confirm:
                call("CONFIRM")
                wait_for(lambda: call("GET running"), lambda reply: "pending_confirm=0" in reply,
                         "confirmation persisted")

        client = children[1]

        def udp(port):
            code = """import socket,sys
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
 s.settimeout(0.3);s.sendto(b'io-stall-check',('192.168.20.3',int(sys.argv[1])))
 try: print(int(s.recv(64)==b'io-stall-check'))
 except TimeoutError: print(0)
"""
            return run(NSENTER, f"--net=/proc/{client.pid}/ns/net", "--", sys.executable,
                       "-B", "-c", code, str(port)).strip() == "1"

        wait_for(status, lambda data: "health=ready" in data, "native XDP readiness")
        require(json.loads(events.open().readline())["xdp"] == ["native", "native"], "wrong XDP mode")
        call(f"SET service add {PROTECTED} 8080 tcp server")
        call("SET mode enforce")
        call("VALIDATE")
        commit(30)
        require(udp(9000) and not udp(9999), "initial policy failed")

        if args.storage_faults:
            from storage_fault_live import exercise
            exercise(state, daemon_args, daemon_env, proc, children, client, call, udp, args.storage_preload,
                     check_paths=args.path_faults, downtime_probe=args.timer_downtime)
            return

        # Start an actual staged WebUI, authenticated over isolated loopback.
        run(IP, "link", "set", "lo", "up")
        with socket.socket() as port_socket:
            port_socket.bind(("127.0.0.1", 0))
            port = port_socket.getsockname()[1]
        token = secrets.token_urlsafe(32)
        token_file = state / "token"
        token_file.touch(mode=0o600)
        token_file.write_text(token)
        with (state / "webui.stderr").open("w") as log:
            webui = subprocess.Popen([sys.executable, "-B", install / "share/lapis/lapis_webui.py",
                                      "--bind", f"127.0.0.1:{port}", "--socket", control,
                                      "--token-file", token_file, "--telemetry-log", events],
                                     stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        children.append(webui)

        def snapshot():
            connection = HTTPConnection("127.0.0.1", port, timeout=8)
            try:
                connection.request("GET", "/api/v1/overview", headers={"X-Lapis-Token": token})
                response = connection.getresponse()
                require(response.status == 200, "WebUI snapshot failed")
                return json.load(response)
            finally:
                connection.close()

        def webui_ready():
            try:
                return snapshot()
            except ConnectionRefusedError:
                return None

        wait_for(webui_ready, lambda data: data and data["status"].get("attached"), "staged WebUI readiness")
        if args.shared_storage:
            from shared_storage_live import exercise
            exercise(args.exhaustion, state, config, proc, client, call, commit, udp, snapshot)
            return
        if args.exhaustion:
            from exhaustion_live import exercise
            exercise(args.exhaustion, state, config, proc, children, client, call, commit, udp, snapshot,
                     daemon_args, daemon_env)
            return
        client.stdin.write(json.dumps({"mode": "enforce", "phase": "io-stall", "seconds": duration}) + "\n")
        client.stdin.flush()
        call(f"SET service delete {PROTECTED} 9000 udp")
        old_config = (state / "config").read_bytes()
        if args.confirmation:
            call("SET window-ms 1200")
        call("VALIDATE")
        trial_started = time.monotonic()
        commit_ack_s = None
        if args.preparation:
            trigger.touch()
            began = time.monotonic()
            commit(5, confirm=False, await_activation=False)
            commit_ack_s = time.monotonic() - began
            require(commit_ack_s < 1, "COMMIT did not acknowledge journal preparation promptly")
        else:
            commit(5, confirm=False)
            require(not udp(9000), "temporary service removal was not enforced")
        trigger.touch()
        confirm_response_s = None
        if args.confirmation:
            began = time.monotonic()
            reply = call("CONFIRM")
            confirm_response_s = time.monotonic() - began
            require("persistence=pending" in reply and confirm_response_s < 1,
                    "confirmation did not acknowledge pending persistence promptly")
        wait_for(entered.exists, bool, "injected fflush entry", timeout=3)
        time.sleep(2.1)  # Cross the logger's independent lag threshold.
        response_started = time.monotonic()
        during = snapshot()
        response_s = time.monotonic() - response_started
        require(not released.exists(), "stall ended before the unavailable snapshot was checked")
        require(response_s < 1, "WebUI snapshot blocked on log I/O")
        require(during["status"].get("available") is True and during["status"].get("attached") is True,
                "control status became unavailable during asynchronous log I/O")
        require(during["traffic"], "WebUI lost live counters")
        if args.preparation:
            require(during["status"]["commit_preparing"] and not during["status"]["pending_confirm"],
                    "preparation was hidden or trial started before journal fsync")
            require((state / "config").read_bytes() == old_config and udp(9000),
                    "preparation changed the persisted or running policy")
            call("SET mode observe", "ERR commit preparation pending")
            if args.cancel_preparation:
                call(f"CANCEL-COMMIT IF {during['status']['commit_generation']}")
                require(snapshot()["status"]["commit_preparation"] == "cancelling", "cancellation was hidden")
        elif args.confirmation:
            require(during["status"]["confirm_recovery"] == "saving" and during["status"]["persistence"] == "writing",
                    "pending confirmation persistence was hidden")
            if not args.history_fsync:
                require((state / "config").read_bytes() == old_config, "running config pointer changed before file fsync")
            call("SET mode observe", "ERR configuration persistence pending")
        else:
            require(during["status"].get("logging") == "degraded", "WebUI hid delayed logging")
            require(during["storage"]["event"]["worker_lag_ms"] >= 2000 and during["storage"]["event"]["queued_records"] > 0,
                    "buffered log records and worker lag were not exposed")
            reply = subprocess.run([cli, "--socket", control, *"SET mode observe".split()],
                                   text=True, capture_output=True, timeout=5)
            out = reply.stdout.strip()
            require(out.startswith(("ERR audit logging unavailable", "ERR confirm or roll back")) and reply.returncode == 1,
                    f"SET mode observe: rc={reply.returncode} {out}")
        call("BLOCK 203.0.113.9 udp 10")
        call("UNBLOCK 203.0.113.9 udp")
        if args.crash:
            before = dict(item.split('=', 1) for item in call('GET running').split()[1:])
            if args.history_fsync:
                require((state / "config").read_bytes() != old_config,
                        "history stall did not occur after running config replacement")
            began = time.monotonic()
            proc.kill()
            proc.wait(timeout=5)
            require(proc.returncode == -signal.SIGKILL and not released.exists(),
                    "test daemon did not die inside the simulated fsync")
            def unfinished_files():
                return list(state.glob('config*.tmp.*')) + list((state / 'config.history').glob('*.tmp.*'))
            abandoned_before = len(unfinished_files())
            require(abandoned_before > 0, 'crash checkpoint did not leave a temporary file')
            dead_links = json.loads(run(IP, '-j', 'link', 'show'))
            attached_during_downtime = any(link.get('xdp', {}).get('attached') for link in dead_links)
            denied_during_downtime = not udp(9999)
            if args.pinned:
                require(attached_during_downtime and denied_during_downtime,
                        'pinned Inline links did not retain the deny policy during SIGKILL downtime')
            def inline_program_ids():
                found = {}
                for link in json.loads(run(IP, '-j', 'link', 'show')):
                    if link['ifname'] not in ('lapout', 'lapin'):
                        continue
                    xdp = link.get('xdp', {})
                    found[link['ifname']] = xdp.get('prog', {}).get('id') or xdp.get('prog_id') or xdp.get('id')
                require(len(found) == 2 and all(isinstance(value, int) and value > 0 for value in found.values()),
                        f'cannot inspect Inline program ownership: {found}')
                return found
            recovery_fault_verified = False
            trigger.unlink()
            if args.recovery_preload:
                original_ids = inline_program_ids()
                marker = state / 'recovery-paused'
                fault_env = {**daemon_env, 'LD_PRELOAD': str(args.recovery_preload.resolve()),
                             'LAPIS_TEST_RECOVERY_FAULT': args.recovery_fault,
                             'LAPIS_TEST_RECOVERY_MARKER': str(marker)}
                fault_args = list(daemon_args)
                if args.recovery_fault == 'wrong-pair':
                    fault_args[2], fault_args[3] = fault_args[3], fault_args[2]
                    # A rejected binding must not publish a startup override.
                    fault_args += ['--window-ms', '1800']
                elif args.recovery_fault == 'standby-override':
                    fault_args[2:4] = ['--standby']
                    fault_args += ['--window-ms', '1800']
                with (state / 'fault-restart.stderr').open('w') as log:
                    failed = subprocess.Popen(fault_args, stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=fault_env)
                children.append(failed)
                if args.recovery_fault == 'pause-first':
                    wait_for(marker.exists, bool, 'recovery paused after first link update', timeout=10)
                    halfway = inline_program_ids()
                    require(halfway['lapout'] != original_ids['lapout'] and halfway['lapin'] == original_ids['lapin'],
                            'test did not interrupt between the two program replacements')
                    require(not udp(9999), 'partial adoption lost the deny policy')
                    failed.kill()
                    failed.wait(timeout=5)
                    require(failed.returncode == -signal.SIGKILL, 'partial-adoption child did not die via SIGKILL')
                else:
                    failed.wait(timeout=10)
                    require(failed.returncode == 2 and inline_program_ids() == original_ids,
                            'failed second link update did not restore the first link')
                require(not udp(9999), 'failed/interrupted adoption lost protection')
                recovery_fault_verified = True
            with (state / "restart.stderr").open("w") as log:
                proc = subprocess.Popen(daemon_args, stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=daemon_env)
            children.append(proc)
            def crash_restart_status():
                require(proc.poll() is None, f"restart exited: {(state / 'restart.stderr').read_text()[-2000:]}")
                reply = subprocess.run([cli, '--socket', control, '--timeout', '1000', 'STATUS'],
                                       text=True, capture_output=True, timeout=3)
                # SIGKILL leaves the old socket path until control_open replaces it.
                return reply.stdout if reply.returncode == 0 else ''
            wait_for(crash_restart_status, lambda data: "health=ready" in data, "restart after SIGKILL", timeout=15)
            recovery_s = time.monotonic() - began
            recovered = dict(item.split('=', 1) for item in call('GET running').split()[1:])
            expect_new = args.confirmation and (args.pinned or args.history_fsync)
            require(udp(9000) is (not expect_new) and not udp(9999),
                    "SIGKILL recovery selected the wrong service policy")
            require(recovered['window_ms'] == ('1200' if expect_new else '1000'),
                    "SIGKILL recovery selected the wrong configuration")
            current_snapshot = state / f"config.history/rev-{recovered['running_revision']}.conf"
            require(current_snapshot.is_file(), "recovery did not repair the running revision snapshot")
            require(not unfinished_files(), 'recovery left abandoned config/history temporary files')
            require(receive(client, timeout=10).get('phase_done') == 'enforce', "initial probes incomplete")
            client.stdin.write(json.dumps({'mode': 'enforce', 'phase': 'recovered', 'seconds': 5}) + '\n')
            client.stdin.flush()
            require(receive(client, timeout=10).get('phase_done') == 'enforce', "recovery probes incomplete")
            rows = [json.loads(line) for line in (state / 'transactions.jsonl').read_text().splitlines()]
            require(len(rows) == 18 and all(row['ok'] for row in rows), "application or deny probe failed")
            stop(proc)
            require(proc.returncode == 0, "recovered daemon failed to stop")
            report = {'status': 'PASS', 'scenario': 'SIGKILL', 'pinned': args.pinned,
                      'checkpoint': 'journal_fsync' if args.preparation else 'history_fsync' if args.history_fsync else 'running_config_fsync',
                      'killed_exit_status': -signal.SIGKILL, 'restart_recovery_s': recovery_s,
                      'recovered_new_policy': expect_new, 'revision_snapshot_present': True,
                      'abandoned_files_before_restart': abandoned_before, 'abandoned_files_after_restart': 0,
                      'xdp_attached_during_downtime': bool(attached_during_downtime),
                      'deny_policy_during_downtime': denied_during_downtime,
                      'recovery_fault': args.recovery_fault if args.recovery_preload else None,
                      'recovery_fault_verified': recovery_fault_verified,
                      'before': before, 'recovered': recovered, 'http_success': 8, 'dns_success': 8,
                      'deny_probes': 2, 'clean_recovered_exit_status': proc.returncode,
                      'limitation': 'Process SIGKILL on the same kernel; not power loss or reboot. The downtime link and deny fields are point observations, not a continuous protection guarantee.'}
            (state / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
            print(json.dumps(report), flush=True)
            return
        if args.stop_while_saving:
            began = time.monotonic()
            proc.terminate()
            proc.wait(timeout=6)
            shutdown_s = time.monotonic() - began
            require(proc.returncode == 1 and shutdown_s < 5,
                    "pending configuration shutdown did not fail within the bounded wait")
            require(not released.exists() and (state / "config").read_bytes() == old_config,
                    "shutdown test did not keep the old config pointer while fsync was blocked")
            links = json.loads(run(IP, "-j", "link", "show"))
            require(all(not link.get("xdp", {}).get("attached") for link in links),
                    "shutdown left an XDP attachment in the isolated namespace")
            shutdown_status = proc.returncode
            restart_after_abort = False
            if args.preparation:
                trigger.unlink()
                with (state / "restart.stderr").open("w") as log:
                    proc = subprocess.Popen(daemon_args, stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=daemon_env)
                children.append(proc)
                wait_for(status, lambda data: "health=ready" in data, "restart from confirmed policy after aborted preparation")
                require(udp(9000) and not udp(9999), "restart activated an unarmed preparation journal")
                require("window_ms=1000" in call("GET running"), "restart lost the confirmed configuration")
                stop(proc)
                require(proc.returncode == 0, "recovery daemon did not stop cleanly")
                restart_after_abort = True
            report = {"status": "PASS", "scenario": "shutdown_during_confirmation_fsync",
                      "daemon_exit_status": shutdown_status, "shutdown_s": shutdown_s,
                      "confirmation_ack_s": confirm_response_s,
                      "commit_ack_s": commit_ack_s, "confirmed_policy_after_aborted_restart": restart_after_abort,
                      "webui_snapshot_during_stall_s": response_s,
                      "config_pointer_unchanged": True, "xdp_detached": True,
                      "limitation": "SIGTERM with a simulated fsync stall; not power loss or SIGKILL recovery."}
            if args.preparation:
                report["scenario"] = "shutdown_during_commit_journal_fsync"
            (state / "report.json").write_text(json.dumps(report, indent=2) + "\n")
            print(json.dumps(report), flush=True)
            return
        time.sleep(max(0, trial_started + 5.5 - time.monotonic()))
        require(not released.exists() and udp(9000) is (not args.confirmation),
                "kernel confirmation or rollback did not preserve the expected service policy")
        require(not udp(9999), "blocked I/O disabled the confirmed deny policy")
        rollback_observed = time.monotonic()
        timeout_snapshot = None
        if args.timeout_preparation:
            time.sleep(max(0, float(entered.read_text()) + 61 - time.monotonic()))
            timed = snapshot()["status"]
            timeout_snapshot = timed
            require(not released.exists() and timed["commit_preparing"] and timed["commit_preparation"] == "cancelling",
                    "preparation did not expire after its 60-second limit")
            require(udp(9000), "expired preparation activated a policy before I/O completed")
        full = None
        if args.overflow:
            time.sleep(max(0, float(entered.read_text()) + 43 - time.monotonic()))
            started = time.monotonic()
            full = snapshot()
            require(time.monotonic() - started < 1 and not released.exists(), "full queue blocked WebUI")
            require(full["storage"]["event"]["queued_records"] == full["storage"]["event"]["queue_capacity"] and
                    full["storage"]["event"]["dropped_records"] > 0,
                    f"overflow was not bounded or not counted: {full['storage']['event']}")
        wait_for(released.exists, bool, "injected fflush release", timeout=stall_seconds + 2)
        wait_for(status, lambda data: "health=ready" in data, "daemon recovery", timeout=15)
        trial_remaining = None
        activation_observed = None
        if args.preparation:
            if args.cancel_preparation or args.fail_preparation or args.timeout_preparation:
                expected = "timeout" if args.timeout_preparation else "cancelled" if args.cancel_preparation else "failed"
                wait_for(lambda: call("GET running"), lambda data: f"commit_preparation={expected}" in data,
                         "preparation ended without activation")
                require(udp(9000), "failed or cancelled preparation activated the new policy")
            else:
                wait_for_commit(call)
                fields = dict(item.split("=", 1) for item in call("GET running").split()[1:])
                trial_remaining = float(fields["confirm_remaining_s"])
                activation_observed = time.monotonic()
                require(trial_remaining >= 3.5 and not udp(9000),
                        "trial did not receive its confirmation window after journal completion")
        wait_for(lambda: call("GET running"), lambda data: "pending_confirm=0" in data,
                 "terminal transaction persisted or reconciled", timeout=12)
        trial_rollback_s = time.monotonic() - activation_observed if activation_observed is not None else None
        if args.preparation:
            require(udp(9000) and (state / "config").read_bytes() == old_config,
                    "unconfirmed/failed preparation changed the confirmed policy")
        call("CONFIRM", "ERR no pending confirmed commit")
        after = snapshot()
        require(after["status"].get("available") is True and after["status"]["attached"], "WebUI failed to recover")
        storage = wait_for(lambda: json.loads(call("GET storage json").removeprefix("OK ")),
                           lambda data: (data["state"] == "ok" or
                                         (args.fail_preparation and data["config"].get("persistence_errno") == errno.EIO and
                                          data["event"]["state"] == data["audit"]["state"] == "ok")) and
                                        not data["event"]["queued_records"] and not data["audit"]["queued_records"],
                           "log queues drained and storage recovered", timeout=12)
        done = receive(client, timeout=30 if args.timeout_preparation else 20)
        require(done.get("phase_done") == "enforce" and done["elapsed_s"] >= duration, "incomplete client run")
        restart_verified = False
        if args.confirmation:
            trigger.unlink()
            stop(proc)
            require(proc.returncode == 0, "first confirmed daemon did not stop cleanly")
            with (state / "restart.stderr").open("w") as log:
                proc = subprocess.Popen(daemon_args, stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=daemon_env)
            children.append(proc)
            wait_for(status, lambda data: "health=ready" in data, "restart from saved policy", timeout=15)
            require(not udp(9000) and not udp(9999), "restart did not retain the saved service policy")
            require("window_ms=1200" in call("GET running"), "restart loaded the earlier configuration")
            client.stdin.write(json.dumps({"mode": "enforce", "phase": "restart", "seconds": 5}) + "\n")
            client.stdin.flush()
            require(receive(client, timeout=10).get("phase_done") == "enforce", "restart probes incomplete")
            restart_verified = True
        rows = [json.loads(line) for line in (state / "transactions.jsonl").read_text().splitlines()]
        probes = (duration + 9) // 10
        total = duration + (5 if args.confirmation else 0)
        probes += int(args.confirmation)
        require(len(rows) == 2 * total + probes and all(row["ok"] for row in rows), "application or deny probe failed during stall")
        if args.overflow:
            require(storage["event"]["dropped_records"] > 0 and not storage["audit"]["dropped_records"],
                    "overflow loss was erased or audit reserve was lost")
        stop(proc)
        require(proc.returncode == (1 if args.overflow else 0), "unexpected daemon shutdown status")
        report = {"status": "PASS", "stall_s": float(released.read_text()) - float(entered.read_text()),
                  "webui_snapshot_during_stall_s": response_s,
                  "http_success": total, "dns_success": total, "deny_probes": probes,
                  "confirmation_ack_s": confirm_response_s, "saved_policy_restart_verified": restart_verified,
                  "commit_ack_s": commit_ack_s, "trial_remaining_after_prepare_s": trial_remaining,
                  "preparation_outcome": ("timeout" if args.timeout_preparation else "cancelled" if args.cancel_preparation else "failed" if args.fail_preparation else
                                          "activated_then_rolled_back") if args.preparation else None,
                  "daemon_exit_status": proc.returncode, "overflow_snapshot": full,
                  "kernel_rollback_observed_s_after_trial": None if (args.confirmation or args.preparation) else rollback_observed - trial_started,
                  "trial_rollback_observed_s_after_activation": trial_rollback_s,
                  "preparation_timeout_snapshot": timeout_snapshot,
                  "confirmed_policy_after_deadline_verified": bool(args.confirmation),
                  "webui_under_stall": during["status"], "storage_under_stall": during["storage"], "webui_recovered": after["status"],
                  "storage": storage,
                  "limitation": "A bounded simulated fsync or fflush stall, not every filesystem failure. Startup, history reads and revision allocation remain synchronous."}
        (state / "report.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report), flush=True)
    finally:
        for child in reversed(children):
            stop(child)
        if pinned_mount is not None:
            run('/usr/bin/umount', pinned_mount)
        if store_mount is not None:
            run('/usr/bin/umount', store_mount)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rootfs", type=Path)
    parser.add_argument("--preload", type=Path, required=True)
    peer = parser.add_mutually_exclusive_group()
    peer.add_argument("--peer-xdp-pass", type=Path,
                        default=Path(__file__).resolve().parents[2] / os.environ.get("LAPIS_TEST_OUT", "build-production") / "xdp_pass.bpf.o",
                        help="test-only native XDP_PASS object enabling veth peer XDP_TX reception")
    peer.add_argument("--no-peer-xdp-pass", dest="peer_xdp_pass", action="store_const", const=None,
                      help="negative control: leave peer without native XDP receive setup")
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--storage-faults", action="store_true", help="run startup config/model corruption and fsync error matrix")
    parser.add_argument("--timer-downtime", action="store_true", help="with --storage-faults, capture TCP behavior around verification expiry after SIGKILL")
    parser.add_argument("--exhaustion", choices=("inodes", "bytes", "quota-create", "quota-sync", "read-only"),
                        help="test live COMMIT/CONFIRM on an exhausted private config store")
    parser.add_argument("--shared-storage", action="store_true", help="place configuration, event and audit logs on the same test mount")
    parser.add_argument("--path-faults", action="store_true", help="add no-side-effect startup path collision checks to storage matrix")
    parser.add_argument("--storage-preload", type=Path, help="test-only storage fsync fault interposer")
    parser.add_argument("--overflow", action="store_true", help="hold flush for 45s and verify bounded overflow and retained audit")
    parser.add_argument("--confirmation", action="store_true", help="delay config fsync during CONFIRM and verify pending status and saved policy restart")
    parser.add_argument("--preparation", action="store_true", help="delay COMMIT journal fsync before activation")
    parser.add_argument("--cancel-preparation", action="store_true", help="cancel the delayed commit before activation")
    parser.add_argument("--fail-preparation", action="store_true", help="fail the delayed journal fsync with EIO")
    parser.add_argument("--timeout-preparation", action="store_true", help="hold journal fsync 65s and verify no activation after the 60s limit")
    parser.add_argument("--stop-while-saving", action="store_true", help="with --confirmation, check bounded SIGTERM shutdown during config fsync")
    parser.add_argument("--crash", action="store_true", help="SIGKILL the isolated child during fsync and verify recovery")
    parser.add_argument("--pinned", action="store_true", help="use a private bpffs mount; requires a private mount namespace")
    parser.add_argument("--history-fsync", action="store_true", help="with --confirmation --crash, pause history fsync after config replacement")
    parser.add_argument('--recovery-preload', type=Path, help='test-only link-update fault interposer for first restart')
    parser.add_argument('--recovery-fault', choices=('fail-second', 'pause-first', 'wrong-pair', 'standby-override'), default='fail-second')
    args = parser.parse_args()
    if args.shared_storage and args.exhaustion not in ("inodes", "bytes"):
        parser.error("--shared-storage requires --exhaustion inodes or bytes")
    if args.exhaustion and (args.storage_faults or args.confirmation or args.preparation or args.overflow or args.crash):
        parser.error("--exhaustion selects its own transaction scenario")
    if args.storage_faults and not (args.pinned and args.storage_preload):
        parser.error("--storage-faults requires --pinned and --storage-preload")
    if args.timer_downtime and not args.storage_faults:
        parser.error("--timer-downtime requires --storage-faults")
    if args.path_faults and not args.storage_faults:
        parser.error("--path-faults requires --storage-faults")
    if sum((args.confirmation, args.overflow, args.preparation)) > 1:
        parser.error("--confirmation, --preparation and --overflow select different fault fixtures")
    if args.stop_while_saving and not (args.confirmation or args.preparation):
        parser.error("--stop-while-saving requires --confirmation or --preparation")
    if (args.cancel_preparation or args.fail_preparation or args.timeout_preparation) and not args.preparation:
        parser.error("preparation cancellation/failure/timeout options require --preparation")
    if sum((args.cancel_preparation, args.fail_preparation, args.timeout_preparation, args.stop_while_saving, args.crash)) > 1:
        parser.error("select one cancellation, failure, timeout or shutdown scenario")
    if args.crash and not (args.confirmation or args.preparation):
        parser.error('--crash requires --confirmation or --preparation')
    if args.history_fsync and not (args.confirmation and args.crash):
        parser.error('--history-fsync requires --confirmation --crash')
    if args.recovery_preload and not (args.pinned and args.crash):
        parser.error('--recovery-preload requires --pinned --crash')
    main(args)

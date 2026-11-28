"""Storage fault matrix invoked by io_stall_live in a private net/mount namespace.

Only fixture-owned files and child processes are changed. Existing pinned XDP
programs must keep enforcing the confirmed policy after each rejected startup.
"""

import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

from live_harness import IP, require, run, wait_for
from soak_live import NSENTER, PAYLOAD, QUESTION, stop


def exercise(state, daemon_args, daemon_env, proc, children, client, call, udp, preload, check_paths=False,
             downtime_probe=False):
    config = state / "config"
    valid = config.read_bytes()
    running = call("GET running")
    fields = dict(item.split("=", 1) for item in running.split()[1:])
    gen = fields["running_gen"]
    model = Path(f"{config}.staging-{gen}.ml")
    journal = Path(f"{config}.staging-{gen}.conf")
    saved_model, saved_journal = model.read_bytes(), journal.read_bytes()
    results = []

    def ids():
        found = {}
        for link in json.loads(run(IP, "-j", "-d", "link", "show")):
            if link["ifname"] in ("lapout", "lapin"):
                xdp = link.get("xdp", {})
                found[link["ifname"]] = xdp.get("prog", {}).get("id") or xdp.get("prog_id") or xdp.get("id")
        require(len(found) == 2 and all(found.values()), "missing pinned XDP program")
        return found

    def diagnostics(label):
        """Collect fixture state before namespace teardown, without retrying traffic."""
        commands = {"router-links": [IP, "-j", "-s", "link", "show"],
                    "router-tcp": ["/usr/bin/ss", "-tin"]}
        for role, child in (("server", children[0]), ("client", client)):
            commands[f"{role}-tcp"] = [NSENTER, f"--net=/proc/{child.pid}/ns/net", "--",
                                       "/usr/bin/ss", "-tina"]
        for name in ("why_cnt", "verdict_cnt", "epoch", "tstate", "mode_map"):
            commands[name] = ["/usr/sbin/bpftool", "-j", "map", "dump", "pinned",
                              str(state / "bpffs/lapis/maps" / name)]
        output = {}
        for name, argv in commands.items():
            try:
                result = subprocess.run(argv, capture_output=True, text=True, timeout=5)
                output[name] = {"exit_code": result.returncode, "stdout": result.stdout,
                                "stderr": result.stderr}
            except (OSError, subprocess.TimeoutExpired) as error:
                output[name] = {"error": str(error)}
        (state / f"{label}-diagnostics.json").write_text(json.dumps(output, indent=2) + "\n")

    def traffic(label, http_timeout=2):
        started = time.monotonic()
        require(udp(9000) and not udp(9999), "stored policy changed during failed startup")
        code = """from http.client import HTTPConnection
import json,socket,struct,sys,time
started=time.monotonic()
h=HTTPConnection('192.168.20.3',8080,timeout=float(sys.argv[3]))
h.connect()
print(json.dumps({'stage':'connected','local':h.sock.getsockname(),'seconds':time.monotonic()-started}),flush=True)
h.request('GET','/storage');r=h.getresponse()
assert r.status==200 and r.read()==bytes.fromhex(sys.argv[1]);h.close()
print(json.dumps({'stage':'http-complete','seconds':time.monotonic()-started}),flush=True)
q=bytes.fromhex(sys.argv[2]);ident=b'\\x12\\x34'
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
 s.settimeout(2);s.sendto(ident+struct.pack('!HHHHH',0x0100,1,0,0,0)+q,('192.168.20.3',53))
 expected=ident+struct.pack('!HHHHH',0x8180,1,1,0,0)+q+b'\\xc0\\x0c'+struct.pack('!HHIH',1,1,60,4)+socket.inet_aton('192.168.20.3')
 assert s.recv(4096)==expected
print('ok')
"""
        try:
            result = subprocess.run([NSENTER, f"--net=/proc/{client.pid}/ns/net", "--", sys.executable,
                                     "-B", "-c", code, PAYLOAD.hex(), QUESTION.hex(), str(http_timeout)],
                                    capture_output=True, text=True, timeout=10)
            row = {"case": label, "seconds": time.monotonic() - started,
                   "exit_code": result.returncode, "stdout": result.stdout, "stderr": result.stderr}
            with (state / "storage-probes.jsonl").open("a") as log:
                log.write(json.dumps(row) + "\n")
            require(result.returncode == 0 and result.stdout.splitlines()[-1:] == ["ok"],
                    f"{label}: HTTP/DNS failed; see storage-probes.jsonl")
        except Exception:
            diagnostics(label)
            raise

    captures = []
    if downtime_probe:
        for role, endpoint in (("client", client), ("server", children[0])):
            log_path = state / f"{role}-capture.stderr"
            with log_path.open("w") as log:
                capture = subprocess.Popen(
                    [NSENTER, f"--net=/proc/{endpoint.pid}/ns/net", "--", "/usr/bin/tcpdump",
                     "-i", "any", "-U", "-s", "128", "-c", "2000", "-w", str(state / f"{role}.pcap"),
                     "tcp port 8080"], stdout=subprocess.DEVNULL, stderr=log)
            children.append(capture)
            captures.append(capture)
            wait_for(lambda: log_path.read_text(), lambda text: "listening on" in text,
                     f"{role} packet capture ready")

    proc.send_signal(signal.SIGKILL)
    proc.wait(timeout=5)
    original_ids = ids()
    traffic("after-sigkill")

    if downtime_probe:
        baseline = time.monotonic()
        probes = []
        try:
            for due, timeout in ((8, 2), (58, 2), (63, 2), (68, 6)):
                remaining = baseline + due - time.monotonic()
                if remaining > 0:
                    time.sleep(remaining)
                label = f"downtime-{due}s-timeout-{timeout}s"
                diagnostics(label + "-before")
                begin = time.monotonic()
                try:
                    traffic(label, http_timeout=timeout)
                    ok = True
                except RuntimeError:
                    ok = False
                diagnostics(label + "-after")
                probes.append({"case": label, "ok": ok, "start_after_baseline_s": begin - baseline,
                               "elapsed_s": time.monotonic() - begin, "http_timeout_s": timeout})
        finally:
            for capture in captures:
                capture.send_signal(signal.SIGINT)
                capture.wait(timeout=5)
        report = {"status": "OBSERVED", "probes": probes,
                  "limitation": "Diagnostic experiment; 6-second probe is a counterfactual, not a relaxed service acceptance criterion."}
        (state / "downtime-report.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report), flush=True)
        return

    def reject(name, argv=None, env=None, injected=False):
        with (state / f"{name}.stderr").open("w") as log:
            child = subprocess.Popen(argv or daemon_args, stdin=subprocess.DEVNULL, stdout=log,
                                     stderr=log, env=env or daemon_env)
        children.append(child)
        try:
            rc = child.wait(timeout=10)
        except subprocess.TimeoutExpired:
            stop(child)
            raise RuntimeError(f"{name}: invalid startup was accepted or hung")
        require(rc != 0, f"{name}: invalid startup accepted")
        if injected:
            require("storage-test: fsync injected" in (state / f"{name}.stderr").read_text(),
                    f"{name}: fault was not reached")
        require(ids() == original_ids, f"{name}: failed startup replaced pinned programs")
        traffic(name)
        results.append({"case": name, "status": "PASS", "exit_status": rc,
                        "pinned_program_ids_unchanged": True, "allowed_udp": True,
                        "denied_udp": True, "http": True, "dns": True})

    corrupt = [
        ("empty", b""),
        ("truncated", valid[:valid.index(b"svc_")]),
        ("mode-bitflip", valid.replace(b"mode=enforce", b"mode=observe", 1)),
        ("header-bitflip", b"x" + valid[1:]),
        ("trailing-bytes", valid + b"\n"),
    ]
    for name, content in corrupt:
        require(content != valid, "fault did not change config")
        config.write_bytes(content)
        reject(f"warm-config-{name}")
        config.write_bytes(valid)

    # A missing running file requires the journal belonging to the kernel gen.
    config.unlink()
    for name, content in (("missing", None), ("truncated", saved_journal[:100])):
        if content is None:
            journal.unlink()
        else:
            journal.write_bytes(content)
        reject(f"warm-journal-{name}")
        journal.write_bytes(saved_journal)
    for name, content in (("missing", None), ("truncated", saved_model[:-1]),
                          ("bitflip", saved_model[:32] + bytes([saved_model[32] ^ 1]) + saved_model[33:])):
        if content is None:
            model.unlink()
        else:
            model.write_bytes(content)
        reject(f"warm-model-{name}")
        model.write_bytes(saved_model)
    config.write_bytes(valid)

    cold = state / "cold"
    cold.mkdir()
    cold_config = cold / "config"
    cold_args = list(daemon_args)
    cold_args[2:4] = ["--standby"]
    pin = cold_args.index("--pin-dir")
    del cold_args[pin:pin + 2]
    for option, value in (("--config", cold_config), ("--control-socket", cold / "control"),
                          ("--audit", cold / "audit"), ("--tc-lease", cold / "lease")):
        cold_args[cold_args.index(option) + 1] = value
    for name, content in corrupt[:2]:
        cold_config.write_bytes(content)
        reject(f"cold-config-{name}", cold_args)
    cold_config.write_bytes(valid)
    cold_model = Path(f"{cold_config}.staging-{gen}.ml")
    for name, content in (("missing", None), ("bitflip", saved_model[:-1] + bytes([saved_model[-1] ^ 1]))):
        if content is not None:
            cold_model.write_bytes(content)
        reject(f"cold-model-{name}", cold_args)
    cold_model.unlink()
    cold_config.unlink()
    for error in ("EIO", "ENOSPC"):
        env = {**daemon_env, "LD_PRELOAD": str(preload.resolve()),
               "LAPIS_TEST_FAIL_STORE": str(cold_config), "LAPIS_TEST_FAIL_ERRNO": error}
        reject(f"cold-fsync-{error}", cold_args, env, injected=True)
        require(not cold_config.exists(), "failed fsync published a running config")

    if check_paths:
        # These are fixture-owned files only, including a private object copy.
        private_object = state / "private.bpf.o"
        private_object.write_bytes(Path(daemon_args[1]).read_bytes())

        def inventory():
            rows = {}
            for path in state.rglob("*"):
                if path.relative_to(state).parts[0] == "bpffs":
                    continue
                if (path.name.endswith((".stderr", "-diagnostics.json")) or
                        path.name == "storage-probes.jsonl" or path.is_dir()):
                    continue
                info = path.lstat()
                if path.is_file():
                    rows[str(path.relative_to(state))] = (info.st_ino, info.st_mtime_ns, path.read_bytes())
                else:
                    rows[str(path.relative_to(state))] = (info.st_ino, info.st_mtime_ns, info.st_mode)
            return rows

        def no_effects(name, index, value):
            argv = list(daemon_args)
            argv[1] = private_object
            argv[index] = value
            before = inventory()
            reject(f"path-{name}", argv)
            require("overlap" in (state / f"path-{name}.stderr").read_text(), "wrong path rejection")
            require(inventory() == before, f"{name}: rejected startup modified storage")

        for role, index in (("events", 4), ("audit", daemon_args.index("--audit") + 1),
                            ("control", daemon_args.index("--control-socket") + 1),
                            ("lease", daemon_args.index("--tc-lease") + 1)):
            no_effects(role + "-config", index, config)
        for suffix in (".lock", ".tmp.Abc123", ".staging-17.ml", ".staging-17.conf",
                       ".history/rev-1.conf"):
            no_effects("events" + suffix.replace("/", "_"), 4, Path(str(config) + suffix))
        no_effects("events-object", 4, private_object)
        no_effects("events-control-lock", 4, Path(str(state / "control") + ".lock"))
        no_effects("audit-events-archive", daemon_args.index("--audit") + 1,
                   Path(str(state / "events.jsonl") + ".lapis-1"))
        alias = state / "policy-alias"
        alias.hardlink_to(config)
        no_effects("events-hardlink", 4, alias)
        alias.unlink()

    # With intact journal/model, absence of running is repairable.
    config.unlink()
    with (state / "recovered.stderr").open("w") as log:
        recovered = subprocess.Popen(daemon_args, stdin=subprocess.DEVNULL, stdout=log,
                                     stderr=log, env=daemon_env)
    children.append(recovered)

    def ready():
        require(recovered.poll() is None, "valid journal recovery failed")
        try:
            return call("GET running")
        except (RuntimeError, ConnectionRefusedError, FileNotFoundError):
            return ""

    restored = wait_for(ready, lambda reply: "pending_confirm=0" in reply and f"running_gen={gen}" in reply,
                        "valid storage recovery")
    require(config.read_bytes().startswith(b"storage_format=2\n"), "repair did not save framed config")
    require("mode=enforce" in restored, "repair weakened desired mode")
    traffic("recovered")
    report = {"status": "PASS", "cases": results, "path_collisions_tested": check_paths, "repaired_missing_running": True,
              "http_success": len(results) + 2, "dns_success": len(results) + 2,
              "deny_probes": len(results) + 2, "initial_program_ids": original_ids,
              "recovered_program_ids": ids(), "kernel_generation": gen,
              "limitation": "Simulated file corruption and fsync errors; same kernel, native XDP on veth; no power-loss or physical disk fault."}
    stop(recovered)
    (state / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report), flush=True)

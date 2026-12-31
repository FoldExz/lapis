"""Check a production LAPIS install in an empty Linux network namespace."""

import argparse
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import resource
import secrets
import signal
import socket
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests" / "harness"))
from live_harness import IP, configure_router, probe_udp, require, run, wait_for, wait_for_commit


def check_isolation():
    require(os.geteuid() == 0, "staging needs privilege to attach XDP to the veth devices")
    require(
        os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net"),
        "staging must run in a separate network namespace",
    )
    links = json.loads(run(IP, "-j", "link", "show"))
    require([link["ifname"] for link in links] == ["lo"], "staging needs an empty network namespace")
    for family in ("-4", "-6"):
        require(not json.loads(run(IP, family, "-j", "route", "show")), "staging cannot have existing routes")


def check_policy(call, addresses):
    def running(mode, pending):
        status = call("GET running")
        fields = dict(field.split("=", 1) for field in status.split()[1:])
        return fields.get("mode") == mode and fields.get("pending_confirm") == str(pending)

    def observe():
        wait_for(lambda: running("observe", 0), bool, "observe mode")
        require(probe_udp(addresses), "observe lost the allowed UDP service")
        require(probe_udp(addresses, 9999), "observe blocked the unregistered test port")

    def start_enforce_trial(seconds):
        wait_for(lambda: call("STATUS"), lambda status: "health=ready" in status, "healthy XDP attachment")
        call("SET mode enforce")
        call("VALIDATE")
        reply = call(f"COMMIT {seconds}")
        require(reply.startswith(("OK committed-confirmed", "OK preparing-commit")), f"unexpected commit: {reply}")
        wait_for_commit(call)
        require(running("enforce", 1), "enforce trial never became active")

    def enforce_forwards_and_drops():
        require(probe_udp(addresses), "enforce lost the allowed UDP service")
        require(probe_udp(addresses, 41000, reverse=True), "enforce lost the reverse path")
        before = int(dict(field.split("=", 1) for field in call("GET traffic").split()[1:])["drop"])
        require(not probe_udp(addresses, 9999), "enforce passed the unregistered test port")
        after = int(dict(field.split("=", 1) for field in call("GET traffic").split()[1:])["drop"])
        require(after > before, "the rejected packet did not increment XDP_DROP")

    observe()
    start_enforce_trial(30)
    enforce_forwards_and_drops()
    call("ROLLBACK", "OK rolled back")
    observe()

    start_enforce_trial(5)
    enforce_forwards_and_drops()
    observe()

    start_enforce_trial(30)
    call("CONFIRM", "OK confirmed")
    wait_for(lambda: running("enforce", 0), bool, "confirmed enforce policy persisted")
    enforce_forwards_and_drops()


def check_webui(install, state, control, events):
    run(IP, "link", "set", "lo", "up")
    with socket.socket() as port_socket:
        port_socket.bind(("127.0.0.1", 0))
        port = port_socket.getsockname()[1]
    bind = f"127.0.0.1:{port}"
    token = secrets.token_urlsafe(32)
    token_file = state / "webui-token"
    token_file.write_text(token, encoding="ascii")
    stderr = state / "webui.stderr"

    def request(path, body=None, expected_status=200, *, authenticated=True):
        headers = {"X-Lapis-Token": token} if authenticated else {}
        if body is not None:
            headers.update({
                "Content-Type": "application/json",
                "Origin": f"http://{bind}",
                "Idempotency-Key": f'"{secrets.token_hex(16)}"',
            })
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("POST" if body is not None else "GET", path,
                         json.dumps(body) if body is not None else None, headers)
            response = conn.getresponse()
            result = json.load(response)
        finally:
            conn.close()
        require(response.status == expected_status, f"{path}: HTTP {response.status} {result}")
        require(result.get("ok") == (expected_status == 200), f"{path}: {result}")
        return result

    with stderr.open("w") as log:
        proc = subprocess.Popen(
            [sys.executable, "-B", install / "share/lapis/lapis_webui.py",
             "--bind", bind, "--socket", control, "--token-file", token_file,
             "--telemetry-log", events],
            stdin=subprocess.DEVNULL, stdout=log, stderr=log,
        )
    try:
        def health():
            require(proc.poll() is None, "staged WebUI exited during startup")
            try:
                return request("/api/v1/health", authenticated=False)
            except ConnectionRefusedError:
                return None

        wait_for(health, bool, "staged WebUI startup", timeout=8)
        request("/api/v1/status", expected_status=401, authenticated=False)
        request("/api/v1/ready")
        snapshot = request("/api/v1/overview")
        require(snapshot["status"]["attached"] and snapshot.get("traffic"), "WebUI has no live XDP counters")
        instance_id = snapshot["status"].get("instance_id", "")
        review = request("/api/v1/review")
        require(review["running"]["build_profile"] in ("v5", "production"), "WebUI backend is the wrong profile")
        require(request("/api/v1/history?range=15m")["available"], "WebUI History has no live telemetry")
        request("/api/v1/operations", {
            "action": "stage",
            "instance": instance_id,
            "arguments": {"generation": review["candidate"]["generation"], "commands": ["SET mode observe"]},
        })
        draft = request("/api/v1/review")
        require(draft["candidate"]["mode"] == "observe" and draft["running"]["mode"] == "enforce",
                "WebUI staging must preserve the running mode")
        request("/api/v1/operations", {
            "action": "discard",
            "instance": instance_id,
            "arguments": {"generation": draft["candidate"]["generation"]},
        })
        review = request("/api/v1/review")
        require(review["candidate"]["mode"] == review["running"]["mode"] == "enforce",
                "WebUI did not restore the candidate after discard")
        generation = review["candidate"]["generation"]
        request("/api/v1/operations", {
            "action": "revision-delete",
            "instance": instance_id,
            "arguments": {"revision": review["running"]["revision"], "generation": generation},
        }, expected_status=409)
        removable = next((row["revision"] for row in review["revisions"] if row["deletable"]), None)
        require(removable, "expected a deletable saved staging revision")
        request("/api/v1/operations", {
            "action": "revision-delete",
            "instance": instance_id,
            "arguments": {"revision": removable, "generation": generation},
        })
        remaining = request("/api/v1/review")
        require(all(row["revision"] != removable for row in remaining["revisions"]) and
                not (state / "config.history" / f"rev-{removable}.conf").exists(),
                "deleted revision is still in the staged history")
        require(remaining["running"]["revision"] == review["running"]["revision"],
                "revision deletion changed the running policy")
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        if sys.exc_info()[0] is not None:
            print(stderr.read_text()[-3000:], file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rootfs", type=Path, help="DESTDIR populated by make PROFILE=production install")
    parser.add_argument("--generic", action="store_true", help="use generic XDP on the test interfaces")
    args = parser.parse_args()

    check_isolation()
    install = args.rootfs.resolve() / "usr/local"
    daemon, cli = (install / "sbin" / name for name in ("lapis_run", "lapisctl"))
    obj = install / "lib/lapis/lapis.bpf.o"
    require(all(path.is_file() for path in (daemon, cli, obj)), "staged production files are incomplete")
    addresses = configure_router()
    attachment = "generic" if args.generic else "native"
    with tempfile.TemporaryDirectory(prefix="lapis-staging-") as directory:
        state = Path(directory)
        control = state / "control"
        events = state / "events.jsonl"
        stderr = state / "daemon.stderr"

        def call(command, expected="OK"):
            reply = run(cli, "--socket", control, *command.split()).strip()
            require(reply.startswith(expected), f"{command}: {reply}")
            return reply

        with stderr.open("w") as log:
            proc = subprocess.Popen(
                [daemon, obj, "lapout", "lapin", events,
                 "--generic" if args.generic else "--require-native", "--seconds", "90",
                 "--control-socket", control, "--config", state / "config",
                 "--audit", state / "audit", "--tc-lease", state / "tc-lease.json"],
                stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                env={**os.environ, "LAPIS_UDP_ECHO_PORTS": "9000,9001"},
            )
        try:
            def startup_status():
                require(proc.poll() is None, "staged daemon exited during startup")
                return call("STATUS") if control.exists() else ""

            status = wait_for(startup_status, lambda reply: "health=ready" in reply, "daemon startup")
            require("attached=yes" in status, f"daemon is not attached: {status}")
            running_cfg = call("GET running-config")
            require("build_profile=v5" in running_cfg or "build_profile=production" in running_cfg,
                    f"expected v5/production build: {running_cfg}")
            with events.open() as log:
                start = json.loads(log.readline())
            require(start.get("xdp") == [attachment, attachment], f"unexpected XDP mode: {start.get('xdp')}")
            require(start.get("boot_id") == Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                    "daemon did not identify the kernel boot in its start record")
            check_policy(call, addresses)
            check_webui(install, state, control, events)
            original_limit = resource.prlimit(proc.pid, resource.RLIMIT_FSIZE)
            try:
                resource.prlimit(proc.pid, resource.RLIMIT_FSIZE, (events.stat().st_size, original_limit[1]))
                def storage():
                    require(proc.poll() is None, "daemon died during event log write failure")
                    return json.loads(call("GET storage json").removeprefix("OK "))

                failed = wait_for(storage, lambda data: data["event"]["write_errors"] > 0,
                                  "event log write failure")
                require(failed["event"]["state"] == "error", "failed logging did not report storage error")
                require("logging=degraded" in call("STATUS"), "STATUS hid logging failure")
                require(probe_udp(addresses), "write failure disrupted the allowed service")
                require(not probe_udp(addresses, 9999), "write failure disabled enforcement")
            finally:
                resource.prlimit(proc.pid, resource.RLIMIT_FSIZE, original_limit)
            recovered = wait_for(storage, lambda data: data["event"]["state"] == "ok",
                                 "logging recovery", timeout=12)
            require(recovered["event"]["write_errors"] >= failed["event"]["write_errors"],
                    "recovery erased the log failure counter")
            require(probe_udp(addresses), "recovery disrupted the allowed service")
            require(not probe_udp(addresses, 9999), "recovery disabled enforcement")
            with events.open("r+b") as log:
                log.truncate(50 << 20)
            proc.send_signal(signal.SIGHUP)
            wait_for(storage, lambda data: data["event"]["rotations"] > 0, "event log rotation", timeout=12)
            require((state / "events.jsonl.lapis-1").exists(), "rotation did not preserve an archive")
            require(probe_udp(addresses) and not probe_udp(addresses, 9999),
                    "rotation changed policy enforcement")
            obstacle = state / "events.jsonl.lapis-4"
            obstacle.mkdir()
            try:
                with events.open("r+b") as log:
                    log.truncate(50 << 20)
                proc.send_signal(signal.SIGHUP)
                wait_for(storage, lambda data: data["event"]["state"] == "error",
                         "rotation failure", timeout=12)
                before_skip = events.stat().st_size
                wait_for(storage, lambda data: data["event"]["dropped_records"] > recovered["event"]["dropped_records"],
                         "skipped log records", timeout=12)
                require(events.stat().st_size == before_skip, "failed rotation let the active log keep growing")
                require(probe_udp(addresses) and not probe_udp(addresses, 9999),
                        "rotation failure changed policy enforcement")
            finally:
                obstacle.rmdir()
            wait_for(storage, lambda data: data["event"]["state"] == "ok", "rotation recovery", timeout=12)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
            if proc.returncode not in (0, 1) or sys.exc_info()[0] is not None:
                print(stderr.read_text()[-6000:], file=sys.stderr)
        # This fixture deliberately loses records during write/rotation faults.
        # Recovery allows new writes; it must not erase the shutdown failure.
        require(proc.returncode == 1, f"historical log loss was hidden at shutdown: {proc.returncode}")

    print(json.dumps({
        "status": "PASS", "profile": "production", "kernel": os.uname().release,
        "xdp": attachment, "topology": "inline",
        "checks": ["observe", "enforce", "explicit_rollback", "confirmation_timeout", "confirm",
                   "webui_auth", "webui_live_counters", "webui_history", "webui_stage_discard", "webui_revision_delete",
                   "logging_failure_preserves_policy", "logging_recovery", "size_rotation",
                   "failed_rotation_bounds_writes", "rotation_recovery", "log_loss_shutdown_status"],
    }, indent=2))


if __name__ == "__main__":
    main()

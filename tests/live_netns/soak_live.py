"""Low-rate HTTP/DNS soak through production native XDP in an empty netns.

Run with ip netns exec, after make PROFILE=production install DESTDIR=ROOTFS.
Client and server use additional private network namespaces. All artifacts are
retained. This is a single-run functional soak, not a NIC capacity benchmark.
"""

import argparse
from hashlib import sha256
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import select
import selectors
import socket
import struct
import subprocess
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests" / "harness"))
from live_harness import IP, OUTSIDE, PROTECTED, configure_router, require, run, wait_for, wait_for_commit
from staging_live import check_isolation

PAYLOAD = b"LAPIS real forwarded HTTP transaction\n" * 32
QUESTION = b"\x04soak\x04test\0\0\x01\0\x01"
NSENTER = "/usr/bin/nsenter"


def emit(value):
    print(json.dumps(value), flush=True)


def server(threaded=False):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(len(PAYLOAD)))
            self.end_headers()
            self.wfile.write(PAYLOAD)

        def log_message(self, *_):
            pass

    http = (ThreadingHTTPServer if threaded else HTTPServer)((PROTECTED, 8080), Handler)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    with selectors.DefaultSelector() as selector:
        for port in (53, 9000, 9999):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind((PROTECTED, port))
            selector.register(sock, selectors.EVENT_READ, port)
        emit({"ready": "server"})
        while True:
            for key, _ in selector.select():
                data, address = key.fileobj.recvfrom(4096)
                if key.data == 53:
                    if len(data) != 12 + len(QUESTION) or data[12:] != QUESTION:
                        continue
                    data = (data[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
                            + QUESTION + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4)
                            + socket.inet_aton(PROTECTED))
                key.fileobj.sendto(data, address)


def client(artifacts):
    http = HTTPConnection(PROTECTED, 8080, timeout=2)
    dns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dns.connect((PROTECTED, 53))
    dns.settimeout(2)
    sequence = 0
    emit({"ready": "client"})
    try:
        with (artifacts / "transactions.jsonl").open("w", buffering=1) as output:
            for line in sys.stdin:
                command = json.loads(line)
                duration, mode = command["seconds"], command["mode"]
                started = time.monotonic()
                count = 0
                while count < duration:
                    due = started + count
                    if due > time.monotonic():
                        time.sleep(due - time.monotonic())
                    sequence += 1
                    for kind in ("http", "dns"):
                        begin = time.monotonic()
                        row = {"mode": mode, "kind": kind, "sequence": sequence,
                               "phase": command.get("phase", mode),
                               "elapsed_s": begin - started, "ok": False}
                        try:
                            if kind == "http":
                                # Reuse sessions across policy transitions and also
                                # exercise a new TCP handshake every ten seconds.
                                if sequence % 10 == 0:
                                    http.close()
                                http.request("GET", "/soak")
                                response = http.getresponse()
                                require(response.status == 200 and response.read() == PAYLOAD,
                                        "unexpected HTTP response")
                            else:
                                query_id = struct.pack("!H", sequence % 65536)
                                dns.send(query_id + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0) + QUESTION)
                                reply = dns.recv(4096)
                                expected = (query_id + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
                                            + QUESTION + b"\xc0\x0c"
                                            + struct.pack("!HHIH", 1, 1, 60, 4)
                                            + socket.inet_aton(PROTECTED))
                                require(reply == expected, "unexpected DNS answer")
                            row["ok"] = True
                        except (OSError, RuntimeError) as exc:
                            row["error"] = str(exc)
                            if kind == "http":
                                http.close()
                        row["latency_ms"] = (time.monotonic() - begin) * 1000
                        output.write(json.dumps(row) + "\n")
                    if count % 10 == 0:
                        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                            probe.connect((PROTECTED, 9999))
                            probe.settimeout(0.3)
                            probe.send(b"unregistered-port-soak")
                            try:
                                admitted = probe.recv(64) == b"unregistered-port-soak"
                            except TimeoutError:
                                admitted = False
                        output.write(json.dumps({"mode": mode, "kind": "policy_probe",
                                                 "phase": command.get("phase", mode),
                                                 "sequence": sequence, "admitted": admitted,
                                                 "ok": admitted == (mode == "observe")}) + "\n")
                    count += 1
                remaining = started + duration - time.monotonic()
                if remaining > 0:
                    time.sleep(remaining)
                emit({"phase_done": mode, "elapsed_s": time.monotonic() - started})
    finally:
        http.close()
        dns.close()


def endpoint(role, artifacts, pressure=None):
    emit({"namespace_ready": role})
    require(sys.stdin.readline().strip() == "start", "missing endpoint start command")
    if role == "server":
        server(threaded=bool(pressure))
    else:
        client(artifacts)


def receive(proc, timeout=15):
    require(bool(select.select([proc.stdout], [], [], timeout)[0]), "endpoint response timed out")
    line = proc.stdout.readline()
    require(bool(line), f"endpoint exited with status {proc.poll()}")
    return json.loads(line)


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def summary(rows):
    results = {}
    for mode in ("observe", "enforce"):
        results[mode] = {}
        for kind in ("http", "dns", "policy_probe"):
            selected = [r for r in rows if r["mode"] == mode and r["kind"] == kind]
            data = {"attempts": len(selected), "success": sum(r["ok"] for r in selected)}
            if kind != "policy_probe":
                times = sorted(r["latency_ms"] for r in selected if r["ok"])
                for q in (95, 99):
                    data[f"p{q}_ms"] = times[max(0, math.ceil(len(times) * q / 100) - 1)] if times else None
            results[mode][kind] = data
    return results


def main(args):
    check_isolation()
    install = args.rootfs.resolve() / "usr/local"
    daemon, cli = (install / "sbin" / name for name in ("lapis_run", "lapisctl"))
    obj = install / "lib/lapis/lapis.bpf.o"
    artifacts = args.artifacts.resolve()
    artifacts.mkdir(parents=True, exist_ok=False)
    require(args.seconds >= 10, "soak duration must be at least ten seconds")
    baseline = min(60, args.seconds // 4)
    recovery = min(10, args.seconds // 4) if args.pressure else 0
    phases = [("observe", baseline, "baseline"),
              ("enforce", args.seconds - baseline - recovery, "pressure" if args.pressure else "sustain")]
    if recovery:
        phases.append(("enforce", recovery, "recovery"))
    manifest = {"kernel": os.uname().release, "cpus": os.cpu_count(),
                "duration_s": args.seconds, "observe_s": baseline, "enforce_s": args.seconds - baseline,
                "topology": "client netns -> veth -> native XDP inline router -> veth -> server netns",
                "http_body_bytes": len(PAYLOAD), "dns_question_hex": QUESTION.hex(),
                "rate": "one HTTP transaction and one DNS transaction per second, sequential",
                "probe_rate": "one UDP/9999 echo check every ten seconds",
                "timeout_s": {"http": 2, "dns": 2, "probe": 0.3},
                "http_session": "persistent, reconnect every tenth transaction",
                "seed": "deterministic sequential DNS transaction IDs, OS assigned source ports",
                "queue_distribution": "kernel defaults, CPU affinity unrestricted",
                "replicates": 1, "warmup": "no excluded samples", "measurement": "client application round trip",
                "pressure": args.pressure, "recovery_s": recovery,
                "resource_sampling_s": 5 if args.pressure else 30,
                "reference": "https://www.rfc-editor.org/rfc/rfc9411.html",
                "limits": "single-host low-rate virtual-link functional soak, no physical capacity claim",
                "sha256": {str(path): sha256(path.read_bytes()).hexdigest() for path in (daemon, obj)}}
    (artifacts / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    configure_router()
    children = []
    proc = None
    worker = None
    pressure_result = None
    samples = []
    started = time.monotonic()
    try:
        for role, interface, address, gateway in (
            ("server", "lapinpeer", PROTECTED, "192.168.20.1"),
            ("client", "lapoutpeer", OUTSIDE, "192.168.10.1"),
        ):
            with (artifacts / f"{role}.stderr").open("w") as log:
                child = subprocess.Popen(["/usr/bin/unshare", "--net", sys.executable, "-B", __file__,
                                          "--endpoint", role, "--artifacts", artifacts,
                                          *(["--pressure", args.pressure] if args.pressure else [])],
                                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log, text=True)
            children.append(child)
            require(receive(child) == {"namespace_ready": role}, "endpoint namespace startup failed")
            require(os.readlink(f"/proc/{child.pid}/ns/net") != os.readlink("/proc/self/ns/net"),
                    "endpoint namespace did not isolate")
            run(IP, "link", "set", interface, "netns", str(child.pid))
            prefix = (NSENTER, f"--net=/proc/{child.pid}/ns/net", "--", IP)
            run(*prefix, "link", "set", "lo", "up")
            run(*prefix, "addr", "add", f"{address}/24", "dev", interface)
            run(*prefix, "link", "set", interface, "up")
            run(*prefix, "route", "add", "default", "via", gateway)
            child.stdin.write("start\n")
            child.stdin.flush()
            require(receive(child) == {"ready": role}, "endpoint server startup failed")
        control = artifacts / "control"

        def call(command):
            reply = run(cli, "--socket", control, *command.split()).strip()
            require(reply.startswith("OK"), f"{command}: {reply}")
            return reply

        with (artifacts / "daemon.stderr").open("w") as log:
            proc = subprocess.Popen([daemon, obj, "lapout", "lapin", artifacts / "events.jsonl",
                                     "--require-native", "--seconds", str(args.seconds + 120),
                                     "--control-socket", control, "--config", artifacts / "config",
                                     "--audit", artifacts / "audit", "--tc-lease", artifacts / "tc-lease.json"],
                                    stdin=subprocess.DEVNULL, stdout=log, stderr=log)

        def status():
            require(proc.poll() is None, "daemon exited during soak")
            return call("STATUS") if control.exists() else ""

        wait_for(status, lambda s: "health=ready" in s, "production native XDP startup")
        running_cfg = call("GET running-config")
        require("build_profile=v5" in running_cfg or "build_profile=production" in running_cfg,
                f"wrong build profile: {running_cfg}")
        start_event = json.loads((artifacts / "events.jsonl").open().readline())
        require(start_event.get("xdp") == ["native", "native"], "unexpected XDP attachment")
        call(f"SET service add {PROTECTED} 8080 tcp server")
        call("VALIDATE")

        def commit():
            def attempt():
                reply = run(cli, "--socket", control, "COMMIT", "30").strip()
                if reply.startswith("ERR invalid timer windows observed"):
                    return False
                require(reply.startswith(("OK committed-confirmed", "OK preparing-commit")), f"COMMIT: {reply}")
                return True
            wait_for(attempt, bool, "valid timer window for commit")
            wait_for_commit(call)
            call("CONFIRM")
            wait_for(lambda: call("GET running"), lambda reply: "pending_confirm=0" in reply,
                     "confirmation persisted")

        commit()
        (artifacts / "running-config.txt").write_text(call("GET running-config") + "\n")
        client_proc = children[1]
        with (artifacts / "resources.jsonl").open("w", buffering=1) as output:
            for mode, seconds, phase in phases:
                if phase in ("pressure", "sustain"):
                    call("SET mode enforce")
                    call("VALIDATE")
                    commit()
                if phase == "pressure":
                    prefix = [NSENTER, f"--net=/proc/{client_proc.pid}/ns/net", "--"] if args.pressure in ("sessions", "ramp") else []
                    if args.pressure == "ramp":
                        run(*prefix, IP, "addr", "add", "192.168.10.101/24", "dev", "lapoutpeer")
                    with (artifacts / "pressure.stderr").open("w") as log:
                        worker = subprocess.Popen([*prefix, sys.executable, "-B",
                                                   Path(__file__).resolve().parents[1] / "harness" / "pressure_worker.py",
                                                   args.pressure, "--daemon-pid", str(proc.pid)],
                                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log, text=True)
                client_proc.stdin.write(json.dumps({"mode": mode, "seconds": seconds, "phase": phase}) + "\n")
                client_proc.stdin.flush()
                phase_start = time.monotonic()
                while True:
                    require(time.monotonic() - phase_start < seconds + 30, "phase exceeded its deadline")
                    raw_status = status()
                    require("health=ready" in raw_status and "logging=ok" in raw_status,
                            f"soak daemon health degraded: {raw_status}")
                    storage = json.loads(call("GET storage json").removeprefix("OK "))
                    require(storage["state"] == "ok", "storage health degraded during soak")
                    for name in ("event", "audit"):
                        require(not storage[name]["write_errors"] and not storage[name]["dropped_records"],
                                f"soak lost {name} log records")
                    fields = dict(line.split(":", 1) for line in Path(f"/proc/{proc.pid}/status").read_text().splitlines())
                    ticks = Path(f"/proc/{proc.pid}/stat").read_text().rsplit(")", 1)[1].split()
                    sample = {"elapsed_s": time.monotonic() - started, "mode": mode, "phase": phase,
                              "rss_kib": int(fields["VmRSS"].split()[0]),
                              "fds": len(list(Path(f"/proc/{proc.pid}/fd").iterdir())),
                              "cpu_seconds": (int(ticks[11]) + int(ticks[12])) / os.sysconf("SC_CLK_TCK"),
                              "status": raw_status, "storage": storage, "traffic": call("GET traffic"),
                              "modes": call("GET mode")}
                    samples.append(sample)
                    output.write(json.dumps(sample) + "\n")
                    emit({"progress": mode, "elapsed_s": round(time.monotonic() - phase_start, 1),
                          "rss_kib": sample["rss_kib"], "fds": sample["fds"]})
                    if select.select([client_proc.stdout], [], [], min(5 if args.pressure else 30, seconds + 5))[0]:
                        done = receive(client_proc)
                        require(done.get("phase_done") == mode and done["elapsed_s"] >= seconds,
                                f"incomplete phase: {done}")
                        break
                if phase == "pressure":
                    pressure_result = receive(worker, timeout=5)
                    require(pressure_result.get("status") == "ready", f"pressure setup failed: {pressure_result}")
                    worker.stdin.write("stop\n")
                    worker.stdin.flush()
                    pressure_result["release"] = receive(worker, timeout=5)
                    worker.wait(timeout=5)
                    require(worker.returncode == 0, "pressure worker failed")
                    (artifacts / "pressure.json").write_text(json.dumps(pressure_result, indent=2) + "\n")
        stop(proc)
        require(proc.returncode == 0, f"daemon exited with {proc.returncode}")
        rows = [json.loads(line) for line in (artifacts / "transactions.jsonl").read_text().splitlines()]
        results = summary(rows)
        for mode, seconds in (("observe", baseline), ("enforce", args.seconds - baseline)):
            for kind in ("http", "dns"):
                require(results[mode][kind]["attempts"] == seconds, "incomplete application sample count")
        report = {"status": "PASS" if all(r["ok"] for r in rows) else "FAIL", "results": results,
                  "phases": {phase: {"transactions": sum(r.get("phase") == phase and r["kind"] != "policy_probe" for r in rows),
                                      "failures": sum(r.get("phase") == phase and not r["ok"] for r in rows)}
                             for _, _, phase in phases},
                  "pressure": pressure_result,
                  "rss_kib_min": min(s["rss_kib"] for s in samples),
                  "rss_kib_max": max(s["rss_kib"] for s in samples),
                  "rss_kib_last": samples[-1]["rss_kib"],
                  "fds_min": min(s["fds"] for s in samples), "fds_max": max(s["fds"] for s in samples),
                  "resource_samples": len(samples), "elapsed_s": time.monotonic() - started,
                  "cpu_mean_percent": (samples[-1]["cpu_seconds"] - samples[0]["cpu_seconds"])
                                      / (samples[-1]["elapsed_s"] - samples[0]["elapsed_s"]) * 100}
        (artifacts / "report.json").write_text(json.dumps(report, indent=2) + "\n")
        emit(report)
        require(report["status"] == "PASS", "application or policy probe failed, inspect raw artifacts")
    finally:
        if worker is not None:
            stop(worker)
        if proc is not None:
            stop(proc)
        for child in reversed(children):
            stop(child)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rootfs", type=Path, nargs="?")
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--seconds", type=int, default=600)
    parser.add_argument("--endpoint", choices=("server", "client"))
    parser.add_argument("--pressure", choices=("sessions", "state", "ramp"),
                        help="isolated session load or synthetic kernel map pressure, followed by recovery")
    args = parser.parse_args()
    if args.endpoint:
        endpoint(args.endpoint, args.artifacts, args.pressure)
    else:
        require(args.rootfs is not None, "rootfs is required")
        main(args)

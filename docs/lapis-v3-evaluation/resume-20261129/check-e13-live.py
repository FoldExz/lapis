#!/usr/bin/env python3
"""Verify effective LAPIS modes on short ordinary ICMP probes in the testbed."""

import argparse
import json
import subprocess as sp
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
from eval_suite.v3_campaign_evidence import digest, lines
from eval_suite.v3_shadow_evidence import ARMS, NS, effective_model, summarize
from time import monotonic, sleep


def local(argv):
    return sp.check_output(argv, timeout=8, text=True)


def link_state():
    return {iface: json.loads(local(["ip", "-j", "-d", "link", "show", "dev", iface]))[0].get("xdp")
            for iface in ("ens18", "ens20")}


def run(out, build, arm, seconds):
    out.mkdir()
    before = link_state()
    if any(before.values()):
        raise ValueError(f"experiment interfaces already in use: {before}")
    state = Path(tempfile.mkdtemp(prefix="lapis-v3-e13-mode-"))
    selector, observer, _ = ARMS[arm]
    model = arm.removeprefix("lapis-") if selector else "r"
    argv = ["sudo", "-n", "/usr/bin/timeout", "-s", "TERM", "30", str(build / "lapis_run"),
            str(build / "lapis.bpf.o"), "ens18", "ens20", str(state / "events.jsonl"),
            "--require-native", "--model", model, "--enforce", "--v3-observe" if observer else "--v3-off",
            "--window-ms", "1000", "--seconds", str(seconds),
            "--control-socket", str(state / "control.sock"), "--config", str(state / "lapis.conf"),
            "--audit", str(state / "audit.jsonl"), "--tc-lease", str(state / "tc-lease")]
    if observer:
        argv += ["--v3-arp-peer", "192.168.10.100", "bc:24:11:81:19:8b", "--v3-udp-echo-port", "9000"]
    probe = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=4",
             "node1", f"ping -n -I 192.168.10.100 -i 0.5 -c {2 * (seconds - 4)} 192.168.20.3"]
    (out / "config.json").write_text(json.dumps(dict(daemon=argv, probe=probe, links_before=before,
                                                       object_sha256=digest(build / "lapis.bpf.o"),
                                                       daemon_sha256=digest(build / "lapis_run")), indent=2))
    with (out / "daemon.log").open("w") as log:
        daemon = sp.Popen(argv, stdout=log, stderr=sp.STDOUT)
        try:
            deadline = monotonic() + 8
            while monotonic() < deadline and daemon.poll() is None:
                if (state / "control.sock").exists():
                    break
                sleep(.04)
            else:
                raise RuntimeError(f"daemon readiness failed: {daemon.poll()}")
            with (out / "probes.log").open("w") as log:
                sp.run(probe, stdout=log, stderr=sp.STDOUT, timeout=14, check=False)
        finally:
            status = daemon.wait(timeout=35)
            for name in ("events.jsonl", "audit.jsonl", "lapis.conf"):
                if (state / name).is_file():
                    (out / name).write_text(local(["sudo", "-n", "/usr/bin/cat", str(state / name)]))
            if status or any(link_state().values()):
                raise RuntimeError(f"daemon status {status} or attachments not detached")
    rows = lines(out / "events.jsonl")
    start, = [row for row in rows if row.get("ev") == "start"]
    windows = [row for row in rows if row.get("ev") == "window"]
    report = {"start": start, "windows": len(windows), "valid": dict(Counter(row["valid"] for row in windows)),
              "selectors": dict(Counter(row["model_sel"] for row in windows)),
              "format": dict(Counter(row["enc"][14] for row in windows)),
              "nonzero_format5_scores": sum(row["enc"][14] == 5 and row["enc"][15] > 0 for row in windows)}
    try:
        report["effective_model"] = effective_model(windows, selector)
        start_ns = min(row["start_ns"] for row in windows)
        end_ns = max(row["end_ns"] for row in windows)
        report["telemetry_validation"] = summarize(out / "events.jsonl", arm, start_ns, (end_ns - start_ns) / NS)
    except ValueError as exc:
        report["validation_error"] = str(exc)
    (out / "mode-report.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--arm", choices=sorted(set(ARMS) - {"lapis-v3-shadow"}), default="lapis-dt")
    parser.add_argument("--seconds", type=int, choices=range(8, 16), default=15)
    args = parser.parse_args()
    run(args.directory.resolve(), args.build.resolve(), args.arm, args.seconds)

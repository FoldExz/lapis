"""Run the benign workload on the isolated LAPIS testbed."""

import argparse
import json
import os
from pathlib import Path
import time
import uuid

from . import defaults, probes

import env
from labutil import ROOT, monotonic_clock_id, read_host_metrics, read_proc_tree_stats, save
from node1_util import assert_lab_tx_safe


def build_config(job, overrides):
    scale = job.get("benign_scale", 1)
    rates = {kind: min(200.0, rate * scale) for kind, rate in defaults.RATES.items()}
    for kind, rate in (job.get("benign_rates") or {}).items():
        if kind not in defaults.KINDS:
            raise ValueError(f"Unknown benign protocol override: {kind!r}")
        rates[kind] = min(200.0, float(rate))

    cfg = {
        "seconds": job.get("phase_seconds", 30),
        "rates": rates,
        "sources": defaults.SOURCES,
        "pattern": job.get("benign_pattern", "steady"),
        "seed": int(job.get("seed", 1001)),
        "vary_sizes": job.get("vary_benign_sizes", True),
        "arp_wire_bytes": int(job.get("arp_wire_bytes", 60)),
        "http_bytes": job.get("http_bytes", 1024),
        "udp_bytes": job.get("udp_bytes", 32),
        "icmp_bytes": job.get("icmp_bytes", 56),
        "server": env.get_env("LAPIS_PROTECTED_IP", "192.168.20.3"),
        "iface": env.get_env("LAPIS_NODE1_BENIGN_IFACE", ""),
        "ssh_key": env.get_env("LAPIS_BENIGN_SSH_KEY", str(Path.home() / ".ssh/xdp_lab_ed25519")),
        "known_hosts": env.get_env("LAPIS_BENIGN_KNOWN_HOSTS", str(Path.home() / ".ssh/known_hosts")),
        "cafile": env.get_env("LAPIS_BENIGN_CAFILE", str(ROOT / "cert.pem")),
    }
    for job_key, cfg_key in (
        ("benign_crowd_sources", "crowd_arp_sources"),
        ("benign_http_choices", "http_choices"),
        ("benign_imperfect", "imperfect"),
    ):
        if job.get(job_key):
            cfg[cfg_key] = job[job_key]
    for key in ("start_ns", "slot_offset_ns", "steady_no_jitter"):
        if job.get(key) is not None:
            cfg[key] = job[key]
    cfg.update(overrides)
    diverse = job.get("benign_diversity", False)
    if diverse or "sources" not in overrides:
        cfg["sources"] = defaults.select_sources(
            cfg["sources"], job.get("benign_sources", 8), cfg["seed"], diverse=diverse,
        )
    return cfg


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python3 -m benign", description=__doc__)
    parser.add_argument("--job", type=Path, required=True, help="benign job JSON")
    parser.add_argument("--benign-cfg", type=Path, help="JSON configuration overrides")
    parser.add_argument("--out", type=Path, required=True, help="output report JSON")
    parser.add_argument("--isolated-confirmed", action="store_true", required=True)
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        parser.error("benign workload requires root privileges")

    job = json.loads(args.job.read_text())
    overrides = json.loads(args.benign_cfg.read_text()) if args.benign_cfg else {}
    cfg = build_config(job, overrides)
    assert_lab_tx_safe(cfg["iface"], [cfg["server"]], isolated_confirmed=args.isolated_confirmed)

    wall_ns, mono_ns = time.time_ns(), time.monotonic_ns()
    host_before = read_host_metrics()
    handle = probes.launch(cfg)
    rows = probes.finish(handle)
    end_ns = time.monotonic_ns()
    host_after = read_host_metrics()
    start_ns = handle["start_ns"]
    sustain_end_ns = start_ns + int(cfg["seconds"] * 1e9)
    protocols = probes.report(rows, [("during", start_ns, sustain_end_ns)])
    complete = all(report["during"]["service_effect_usable"] for report in protocols.values())
    save(args.out, {
        "job": job,
        "capture_id": uuid.uuid4().hex,
        "clock_id": monotonic_clock_id(),
        "start_ns": wall_ns + (start_ns - mono_ns),
        "end_ns": wall_ns + (end_ns - mono_ns),
        "mono_start_ns": start_ns,
        "mono_sustain_end_ns": sustain_end_ns,
        "mono_end_ns": end_ns,
        "host_stats": {
            "before": host_before,
            "after": host_after,
            "self_proc": read_proc_tree_stats(os.getpid()),
        },
        "protocols": protocols,
        "operations": rows,
        "timing_ok": complete,
        "complete": complete,
    })
    print(json.dumps({"complete": complete, "operations": len(rows)}))
    return 0 if complete else 1


if __name__ == "__main__":
    raise SystemExit(main())

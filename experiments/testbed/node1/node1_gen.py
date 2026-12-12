#!/usr/bin/env python3
"""Node1 stimulus generator: paced raw-Ethernet sender, DNS reflector trigger, and benign client runner.

Reads default interface/MAC/IP parameters from `experiments/testbed/config.env` via `common/env.py`.
"""
import argparse
from collections import Counter
import gc
import heapq
import json
import os
from pathlib import Path
import re
import socket
import struct
import sys
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "common"))
import env
import frames
import attack_profiles as suite
from labutil import ROOT, monotonic_clock_id, read_host_metrics, read_proc_tree_stats, run, save

MGMT_ADDRS = set(env.get_env_list("LAPIS_MGMT_ADDRS", ("10.0.0.101", "10.0.0.102", "10.0.0.103")))
LAB_OCTETS = set(range(10, 18)) | set(range(120, 240))
SYN_ARM_SET = (*suite.SYN_ARMS, *suite.EXTENDED_SYN_ARMS, *suite.SUPPLEMENTAL_SYN_ARMS, *suite.CHALLENGE_SYN_RAMP)
DNS_ARM_SET = (*suite.DNS_ARMS, *suite.CHALLENGE_DNS_ARMS)
CONTROL_ARM_SET = (*suite.CONTROLS, *suite.SUPPLEMENTAL_CONTROLS, *suite.CHALLENGE_CONTROLS)
TIMING_TOLERANCE_NS = 50_000_000


def _ensure_root():
    if os.geteuid() != 0:
        os.execvp("sudo", ["sudo", "-n", "-E", sys.executable, str(Path(__file__).resolve()), *sys.argv[1:]])


def profile_for(arm):
    arm = suite.MORE_ARMS.get(arm, arm)
    if arm in CONTROL_ARM_SET:
        return "control"
    if arm in DNS_ARM_SET:
        return "dns-amp"
    if arm in (*suite.ARP_ARMS, *suite.EXTENDED_ARP_ARMS) or suite.SUPPLEMENTAL_PAIRED_ARMS.get(arm) == "arp" or suite.CHALLENGE_RAMP_SPECS.get(arm, ("",))[0] == "arp":
        return "arp"
    if arm in suite.ICMP_ARMS or suite.SUPPLEMENTAL_PAIRED_ARMS.get(arm) == "icmp" or suite.CHALLENGE_RAMP_SPECS.get(arm, ("",))[0] == "icmp":
        return "icmp"
    if arm in SYN_ARM_SET:
        return "syn"
    return "udp"


def validate_job(job):
    arm = job.get("arm")
    if arm not in suite.ALL_KNOWN_ARMS:
        raise ValueError(f"unknown arm {arm!r}")
    if job.get("profile") != profile_for(arm):
        raise ValueError("job profile does not match its arm")
    for key, lo, hi in (("seed", 0, 2**31), ("pps", 0, 64000), ("sources", 0, 8)):
        if type(job.get(key)) is not int or not lo <= job[key] <= hi:
            raise ValueError(f"{key} must be an int in {lo}..{hi}")
    if job.get("profile") != "control" and job.get("sources", 0) < 1:
        raise ValueError("sources must be an int in 1..8")
    if job.get("phase_seconds") != suite.PHASE:
        raise ValueError(f"phase_seconds must be {suite.PHASE}")
    return job


def plan_items(job):
    """Return (arm, items) with every source checked against the reserved lab pool."""
    validate_job(job)
    arm = suite.MORE_ARMS.get(job["arm"], job["arm"])
    if arm in DNS_ARM_SET:
        raise ValueError("DNS arms use the `dns` command (isolated reflectors)")
    if arm in CONTROL_ARM_SET:
        raise ValueError("control arms send no stimulus")
    items = suite.syn_schedule(arm, job) if arm in SYN_ARM_SET else suite.schedule(arm, job["seed"], job.get("pps", 16000))
    for item in items:
        octet = int(item["ip"].rsplit(".", 1)[1])
        if not item["ip"].startswith("192.168.10.") or octet not in LAB_OCTETS:
            raise ValueError(f"source {item['ip']} is outside the reserved lab pool")
        if arm in SYN_ARM_SET and item["sport"] + item["packets"] > 65535:
            raise ValueError("TCP source-port range overflows 65535")
    return arm, items


def _source_of(frame):
    if frame[12:14] == b"\x08\x06":
        return socket.inet_ntoa(frame[28:32])
    return socket.inet_ntoa(frame[26:30])


def _item_events(arm, item, index, job, template):
    n, span, off = item["packets"], item["span_us"] * 1000, item["offset_us"] * 1000
    if arm in SYN_ARM_SET:
        base = suite.syn_frame(item, job, template, frames.checksum)
        src = _source_of(base)
        for i in range(n):
            raw = bytearray(base)
            struct.pack_into("!H", raw, 34, item["sport"] + i)
            struct.pack_into("!H", raw, 50, 65000 - i)
            yield off + i * span // n, bytes(raw), src
    else:
        frame = suite.frame_for(item, job, index, template, frames.checksum)
        src = _source_of(frame)
        for i in range(n):
            yield off + i * span // n, frame, src


def build_events(job, template):
    arm, items = plan_items(job)
    streams = [_item_events(arm, it, i, job, template) for i, it in enumerate(items)]
    return items, heapq.merge(*streams, key=lambda e: e[0])


def run_events(events, send, *, mono=time.monotonic_ns, wall=time.time_ns, sleep=time.sleep,
               lead_ns=500_000_000, late_ns=TIMING_TOLERANCE_NS):
    w0 = wall()
    m0 = mono()
    base, start_wall = m0 + lead_ns, w0 + lead_ns
    tx = Counter()
    sent = errors = late_slots = max_late = 0
    for rel, frame, src in events:
        due = base + rel
        while True:
            d = due - mono()
            if d <= 0:
                break
            if d > 1_500_000:
                sleep((d - 1_000_000) / 1e9)
            else:
                sleep(0)
        late = mono() - due
        if late > late_ns:
            late_slots += 1
        max_late = max(max_late, late)
        try:
            if send(frame) != len(frame):
                raise OSError("short raw send")
            sent += 1
            tx[src] += 1
        except OSError:
            errors += 1
    return dict(start_ns=start_wall, end_ns=wall(), tx_packets=sent, send_errors=errors,
                late_slots=late_slots, max_late_ns=max_late, timing_ok=late_slots == 0,
                tx_per_source=dict(tx))


def assert_lab_iface(iface, runner=run):
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", iface or ""):
        raise ValueError("invalid interface name")
    if not Path("/sys/class/net", iface).exists():
        raise ValueError(f"interface {iface} does not exist")
    for line in Path("/proc/net/route").read_text().splitlines()[1:]:
        cols = line.split()
        if len(cols) > 7 and cols[0] == iface and cols[1] == "00000000" and int(cols[7], 16) == 0:
            raise ValueError(f"{iface} carries the default route; use the isolated lab interface")
    addrs = json.loads(runner(["ip", "-j", "-4", "addr", "show", "dev", iface]).stdout or "[]")
    if any(a.get("local") in MGMT_ADDRS for r in addrs for a in r.get("addr_info", [])):
        raise ValueError(f"{iface} carries a management address")


def raw_sender(iface):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((iface, 0))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
    return s


def load_job(args):
    data = json.loads(Path(args.job).read_text())
    if "jobs" in data:
        matches = [j for j in data["jobs"] if j.get("id") == args.job_id]
        if len(matches) != 1:
            raise ValueError("--job-id must select exactly one job from the plan")
        return matches[0]
    return data


def cmd_run(args):
    if not args.isolated_confirmed:
        raise SystemExit("Refusing to transmit without --isolated-confirmed")
    _ensure_root()
    job = load_job(args)
    assert_lab_iface(args.iface)
    src_mac = args.src_mac or Path("/sys/class/net", args.iface, "address").read_text().strip()
    template = frames.make_template(frames.mac_bytes(src_mac), frames.mac_bytes(args.dst_mac))
    items, events = build_events(job, template)
    events = list(events)
    scheduled = sum(i["packets"] for i in items)
    sock = raw_sender(args.iface)
    host_before = read_host_metrics()
    gc_was_enabled = gc.isenabled()
    gc.disable()
    try:
        result = run_events(events, sock.send)
    finally:
        if gc_was_enabled:
            gc.enable()
        sock.close()
    host_after = read_host_metrics()
    report = dict(
        job=job, variable_schedule=items, scheduled_packets=scheduled, iface=args.iface,
        host_stats={"before": host_before, "after": host_after, "self_proc": read_proc_tree_stats(os.getpid())},
        **result,
    )
    report["complete"] = (report["tx_packets"] == scheduled and report["send_errors"] == 0)
    save(args.out, report)
    print(json.dumps({k: report[k] for k in ("scheduled_packets", "tx_packets", "send_errors",
                                             "late_slots", "max_late_ns", "timing_ok", "complete")}))
    return 0 if report["complete"] else 1


DNS_SEGMENT_OFFSETS = {"dnspulse": suite.DNS_PULSE_OFFSETS, "dnsramp": (2, 10, 18)}


def dns_segment_plan(arm, pps, phase=suite.PHASE):
    """Return scheduled (offset_s, pps, duration_s) segments matching RFC 2544 2s pre / 4s post windows."""
    if arm == "chal_dns_ramp":
        return [(2, 24, 6), (8, 48, 6), (14, 96, 6), (20, 160, 6)]
    if arm == "dnspulse":
        return [(off, pps, suite.DNS_PULSE_SECONDS) for off in DNS_SEGMENT_OFFSETS[arm]]
    if arm == "dnsramp":
        return list(zip(DNS_SEGMENT_OFFSETS[arm], (pps // 4, pps // 2, pps), (suite.DNS_PULSE_SECONDS,) * 3))
    if phase >= 10:
        return [(2, pps, phase - 6)]
    return None


def run_dns(job, stimulus, *, mono=time.monotonic_ns, sleep=time.sleep):
    validate_job(job)
    arm = suite.MORE_ARMS.get(job["arm"], job["arm"])
    if arm not in DNS_ARM_SET:
        raise ValueError("`dns` only drives DNS arms")
    settings = dict(indices=suite.reflector_indices(arm), qtype=1 if arm == "dnsa" else 16)
    plan = dns_segment_plan(arm, job["pps"], job["phase_seconds"])
    if plan is None:
        return stimulus(job["id"], job["pps"], job["phase_seconds"], job["sources"], **settings)
    start = mono()
    parts = []
    for number, (offset, rate, duration) in enumerate(plan):
        wait = start + offset * 10**9 - mono()
        if wait > 0:
            sleep(wait / 1e9)
        parts.append(stimulus(f"{job['id']}-seg{number}", rate, duration,
                              job["sources"], **settings))
    totals = {k: sum(part[k] for part in parts)
              for k in ("scheduled_queries", "query_tx", "send_errors", "late_slots", "query_dns_bytes")}
    return dict(parts[0], **totals, end_ns=parts[-1]["end_ns"],
                max_late_ns=max(part["max_late_ns"] for part in parts), segments=parts)


def cmd_dns(args):
    if not args.isolated_confirmed:
        raise SystemExit("Refusing to transmit without --isolated-confirmed")
    _ensure_root()
    import reflector
    job = load_job(args)
    host_before = read_host_metrics()
    stats = run_dns(job, reflector.stimulus)
    host_after = read_host_metrics()
    payload = dict(
        job=job,
        reflection=stats,
        host_stats={"before": host_before, "after": host_after, "self_proc": read_proc_tree_stats(os.getpid())},
    )
    batches = reflector.collect_reflector_batches(stats)
    if batches is not None:
        payload.update(batches)
    save(args.out, payload)
    return 0 if stats["send_errors"] == 0 and stats["query_tx"] == stats["scheduled_queries"] else 1


def build_benign_cfg(job, extra_cfg=None):
    from benign import defaults as bdef
    scale = job.get("benign_scale", 1)
    n_src = job.get("benign_sources", 8)
    rates = {k: min(200.0, float(v) * scale) for k, v in bdef.RATES.items()}
    overrides = job.get("benign_rates")
    if isinstance(overrides, dict):
        for k, v in overrides.items():
            if k not in bdef.KINDS:
                raise ValueError(f"Unknown benign protocol override: {k!r}")
            rates[k] = min(200.0, float(v))
    cfg = dict(
        seconds=job.get("phase_seconds", suite.PHASE),
        rates=rates,
        sources=bdef.SOURCES,
        pattern=job.get("benign_pattern", "steady"),
        seed=int(job.get("seed", 1001)),
        vary_sizes=job.get("vary_benign_sizes", True),
        arp_wire_bytes=int(job.get("arp_wire_bytes", 60)),
        http_bytes=job.get("http_bytes", 1024),
        udp_bytes=job.get("udp_bytes", 32),
        icmp_bytes=job.get("icmp_bytes", 56),
        server=env.get_env("LAPIS_PROTECTED_IP", "192.168.20.3"),
        iface=env.get_env("LAPIS_NODE1_BENIGN_IFACE", "ens21"),
        ssh_key=env.get_env("LAPIS_BENIGN_SSH_KEY", str(Path.home() / ".ssh/xdp_lab_ed25519")),
        known_hosts=env.get_env("LAPIS_BENIGN_KNOWN_HOSTS", str(Path.home() / ".ssh/known_hosts")),
        cafile=env.get_env("LAPIS_BENIGN_CAFILE", str(ROOT / "cert.pem")),
    )
    if job.get("benign_crowd_sources"):
        cfg["crowd_arp_sources"] = list(job["benign_crowd_sources"])
    if job.get("benign_http_choices"):
        cfg["http_choices"] = [tuple(x) for x in job["benign_http_choices"]]
    if job.get("benign_imperfect"):
        cfg["imperfect"] = dict(job["benign_imperfect"])
    for opt_key in ("start_ns", "slot_offset_ns", "steady_no_jitter"):
        if opt_key in job and job[opt_key] is not None:
            cfg[opt_key] = job[opt_key]
    if extra_cfg:
        cfg.update(extra_cfg)
    if job.get("benign_diversity"):
        cfg["sources"] = bdef.select_sources(cfg["sources"], n_src, cfg["seed"], diverse=True)
    elif not extra_cfg or "sources" not in extra_cfg:
        cfg["sources"] = bdef.select_sources(cfg["sources"], n_src, cfg["seed"])
    return cfg


def _write_v2_tx_jsonl(path: Path, rows: list[dict]):
    """Emit probe rows in the v3_campaign_evidence transactions-node1.jsonl schema."""
    ordered = sorted(rows, key=lambda r: (r["scheduled_ns"], f"{r['kind']}/{r['number']}"))
    lines_out = []
    for r in ordered:
        outc = r.get("outcome")
        if outc == "generator_miss":
            norm_out = "missed"
            start_ns = None
            end_ns = int(r["scheduled_ns"])
            resp_bytes = 0
            latency_ns = 0
        elif outc == "success":
            norm_out = "success"
            start_ns = int(r["start_ns"])
            end_ns = int(r["end_ns"])
            resp_bytes = int(r.get("response_bytes") or 0)
            latency_ns = int(r.get("latency_ns") or 0)
        else:
            norm_out = "failure"
            start_ns = int(r["start_ns"])
            end_ns = int(r["end_ns"])
            resp_bytes = 0
            latency_ns = int(r.get("latency_ns") or 0)
        lines_out.append(json.dumps({
            "id": f"{r['kind']}/{r['number']}",
            "service": r["kind"],
            "scheduled_ns": int(r["scheduled_ns"]),
            "start_ns": start_ns,
            "end_ns": end_ns,
            "outcome": norm_out,
            "response_bytes": resp_bytes,
            "latency_ns": latency_ns,
            "error": r.get("error") or r.get("reason"),
        }))
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text("".join(line + "\n" for line in lines_out))


def cmd_benign(args):
    if not args.isolated_confirmed:
        raise SystemExit("Refusing to transmit without --isolated-confirmed")
    _ensure_root()
    from benign import probes
    job = load_job(args)
    extra = json.loads(Path(args.benign_cfg).read_text()) if getattr(args, "benign_cfg", None) else {}
    if getattr(args, "start_ns", None) is not None:
        extra["start_ns"] = int(args.start_ns)
    if getattr(args, "slot_offset_ns", None) is not None:
        extra["slot_offset_ns"] = int(args.slot_offset_ns)
    if getattr(args, "steady_no_jitter", False):
        extra["steady_no_jitter"] = True
    cfg = build_benign_cfg(job, extra or None)
    assert_lab_iface(cfg.get("iface", env.get_env("LAPIS_NODE1_BENIGN_IFACE", "ens21")))
    w0, m0 = time.time_ns(), time.monotonic_ns()
    host_before = read_host_metrics()
    handle = probes.launch(cfg)
    rows = probes.finish(handle)
    end_mono = time.monotonic_ns()
    host_after = read_host_metrics()
    start_mono = handle["start_ns"]
    sustain_end = start_mono + int(cfg["seconds"] * 1e9)
    phases = [("during", start_mono, sustain_end)]
    summary = probes.report(rows, phases)
    usable = all(v["during"]["service_effect_usable"] for v in summary.values())
    if getattr(args, "tx_jsonl", None):
        _write_v2_tx_jsonl(Path(args.tx_jsonl), rows)
    out = dict(
        job=job,
        capture_id=uuid.uuid4().hex,
        clock_id=monotonic_clock_id(),
        start_ns=w0 + (start_mono - m0),
        end_ns=w0 + (end_mono - m0),
        mono_start_ns=start_mono,
        mono_sustain_end_ns=sustain_end,
        mono_end_ns=end_mono,
        host_stats={"before": host_before, "after": host_after, "self_proc": read_proc_tree_stats(os.getpid())},
        protocols=summary,
        operations=rows,
        timing_ok=usable,
        complete=usable,
    )
    save(args.out, out)
    print(json.dumps({"complete": usable, "operations": len(rows)}))
    return 0 if usable else 1


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("run", "dns", "benign"):
        s = sub.add_parser(name)
        s.add_argument("--job", required=True, help="job JSON or a lapis_campaign plan JSON")
        s.add_argument("--job-id")
        s.add_argument("--out", required=True)
        s.add_argument("--isolated-confirmed", action="store_true")
        if name == "run":
            s.add_argument("--iface", default=env.get_env("LAPIS_NODE1_IFACE", "ens21"))
            s.add_argument("--dst-mac", default=env.get_env("LAPIS_NODE2_OUTSIDE_MAC", "bc:24:11:62:80:25"),
                           help="MAC of the LAPIS outside interface on Node2")
            s.add_argument("--src-mac", default=None)
        elif name == "benign":
            s.add_argument("--benign-cfg", help="JSON file with ssh_key, known_hosts, cafile, ports, etc.")
            s.add_argument("--tx-jsonl", help="Optional v2 transactions-node1.jsonl output path")
            s.add_argument("--start-ns", type=int, default=None, help="Aligned CLOCK_MONOTONIC start timestamp")
            s.add_argument("--slot-offset-ns", type=int, default=None, help="Center offset inside each slot")
            s.add_argument("--steady-no-jitter", action="store_true", help="Disable time jitter in grid()")
    args = p.parse_args(argv)
    return {"run": cmd_run, "dns": cmd_dns, "benign": cmd_benign}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())

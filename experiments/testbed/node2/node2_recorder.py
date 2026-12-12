#!/usr/bin/env python3
"""Node2 recorder: tcpdump on the LAPIS outside/inside interfaces plus arrival verification and host impact stats."""
from pathlib import Path as _Path
import sys as _sys

_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "common"))
import env as _env  # noqa: E402
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import signal
import socket
import struct
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture_wire
from labutil import read_proc_loadavg, read_proc_meminfo, read_proc_softnet, read_proc_stat, run, save, sha256_file
from verify_arrivals import fields as frame_fields, frames as read_frames, verify, verify_reflection

IFACE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}")
HOST_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}")


def xdp_attached(iface, runner=run):
    rows = json.loads(runner(["ip", "-j", "link", "show", "dev", iface]).stdout or "[]")
    return any(r.get("xdp", {}).get("prog") or r.get("xdp", {}).get("mode") not in (None, 0) for r in rows)


def _read_arp_cache_stats():
    """Sum per-CPU rows from /proc/net/stat/arp_cache (values are hex in Linux procfs)."""
    path = Path("/proc/net/stat/arp_cache")
    if not path.is_file():
        return None
    try:
        lines = [l.split() for l in path.read_text().splitlines() if l.strip()]
        if len(lines) < 2:
            return None
        headers = lines[0]
        totals = {h: 0 for h in headers}
        for row in lines[1:]:
            if len(row) != len(headers):
                continue
            for h, val in zip(headers, row):
                totals[h] += int(val, 16)
        return totals
    except (OSError, ValueError):
        return None


def _read_nic_stats(iface):
    base = Path(f"/sys/class/net/{iface}/statistics")
    if not base.is_dir():
        return None
    out = {}
    for key in ("rx_packets", "rx_bytes", "rx_dropped", "rx_missed_errors", "tx_packets"):
        try:
            out[key] = int((base / key).read_text().strip())
        except (OSError, ValueError):
            pass
    return out


def node2_host_stats(iface, runner=run):
    """Collect Node2 kernel ARP cache, neighbor table states, softnet, NIC, CPU, memory, and loadavg."""
    neigh_states = Counter()
    try:
        rows = json.loads(runner(["ip", "-j", "-4", "neigh", "show", "dev", iface]).stdout or "[]")
        for r in rows:
            for st in r.get("state", ["UNKNOWN"]):
                neigh_states[st] += 1
    except Exception:
        pass
    return dict(
        wall_ns=time.time_ns(),
        iface=iface,
        arp_cache=_read_arp_cache_stats(),
        softnet=read_proc_softnet(),
        nic=_read_nic_stats(iface),
        cpu=read_proc_stat(),
        mem=read_proc_meminfo(),
        loadavg=read_proc_loadavg(),
        neigh_states=dict(neigh_states),
    )


def inspect_pcap_metadata(path):
    """Inspect a saved PCAP file and return frame count, wire bytes, and timestamp bounds."""
    count = 0
    wire_bytes = 0
    first_ts = None
    last_ts = None
    try:
        for ts_ns, wire_len, _ in read_frames(Path(path)):
            count += 1
            wire_bytes += wire_len
            if first_ts is None or ts_ns < first_ts:
                first_ts = ts_ns
            if last_ts is None or ts_ns > last_ts:
                last_ts = ts_ns
    except Exception:
        return dict(packet_count=None, wire_bytes=None, first_ts_ns=None, last_ts_ns=None, duration_ns=None)
    return dict(
        packet_count=count,
        wire_bytes=wire_bytes,
        first_ts_ns=first_ts,
        last_ts_ns=last_ts,
        duration_ns=(last_ts - first_ts) if (first_ts is not None and last_ts is not None) else 0,
    )


def record(args, runner=run, starter=capture_wire.start, stopper=capture_wire.stop_with_stats):
    for name in (args.ingress, args.egress):
        if not IFACE_RE.fullmatch(name):
            raise ValueError("invalid interface name")
    if args.ingress == args.egress:
        raise ValueError("ingress and egress interfaces must differ")
    out = Path(args.run_dir)
    out.mkdir(parents=True, exist_ok=False)          # never reuse an evidence directory
    attached = {i: xdp_attached(i, runner) for i in (args.ingress, args.egress)}
    if args.phase in ("calibrate", "baseline") and any(attached.values()):
        raise ValueError("calibration/baseline needs LAPIS detached from both interfaces")
    if args.phase == "lapis" and not all(attached.values()):
        raise ValueError("lapis phase needs LAPIS attached to both interfaces")
    flt = capture_wire.bpf_filter_for(args.profile, include_benign=getattr(args, "include_benign", False))
    nano = ("--time-stamp-precision", "nano")
    handles = {}
    stop = []
    old = {s: signal.signal(s, lambda *_: stop.append(1)) for s in (signal.SIGINT, signal.SIGTERM)}
    host_before = node2_host_stats(args.ingress, runner)
    try:
        for role, iface in (("ingress", args.ingress), ("egress", args.egress)):
            handles[role] = starter(iface, str(out / f"{role}.pcap"), bpf=flt, extra_args=nano)
        save(out / "ready.json", dict(ready_wall_ns=time.time_ns(), filter=flt))
        deadline = time.monotonic() + args.seconds
        while time.monotonic() < deadline and not stop:
            time.sleep(0.1)
    finally:
        results = {}
        errors = []
        for role, handle in handles.items():
            try:
                results[role] = stopper(handle)
            except Exception as exc:
                errors.append(f"{role}: {exc}")
        for sig, handler in old.items():
            signal.signal(sig, handler)
    host_after = node2_host_stats(args.ingress, runner)
    manifest = dict(phase=args.phase, profile=args.profile, filter=flt, xdp_attached=attached,
                    interrupted=bool(stop), errors=errors, captures={},
                    host_stats=dict(before=host_before, after=host_after))
    for role, res in results.items():
        meta = inspect_pcap_metadata(res["path"])
        manifest["captures"][role] = dict(
            path=res["path"],
            kernel_drops=res["kernel_drops"],
            packets_captured=res.get("packets_captured", meta["packet_count"]),
            packets_received_by_filter=res.get("packets_received_by_filter"),
            packet_count=meta["packet_count"],
            wire_bytes=meta["wire_bytes"],
            first_ts_ns=meta["first_ts_ns"],
            last_ts_ns=meta["last_ts_ns"],
            duration_ns=meta["duration_ns"],
            sha256=sha256_file(res["path"]),
            bytes=Path(res["path"]).stat().st_size,
        )
    manifest["complete"] = (not errors and not stop and len(results) == 2
                            and all(c["kernel_drops"] == 0 for c in manifest["captures"].values()))
    save(out / "manifest.json", manifest)
    return 0 if manifest["complete"] else 1


def estimate_offset(host, samples=9, runner=run):
    """Offset = node1_clock - node2_clock (ns) from the lowest-RTT sample; error bound = RTT/2."""
    if not HOST_RE.fullmatch(host):
        raise ValueError("invalid ssh host")
    ssh_opts = ("-o", "BatchMode=yes", "-o", "ConnectTimeout=3",
                "-o", "ControlMaster=auto", "-o", "ControlPath=/tmp/lapis-ssh-%C", "-o", "ControlPersist=60")
    best = None
    for _ in range(samples):
        t0 = time.time_ns()
        res = runner(["ssh", *ssh_opts, "--", host, "date +%s%N"])
        t1 = time.time_ns()
        if getattr(res, "returncode", 0) != 0:
            continue
        try:
            remote = int(res.stdout.strip())
        except ValueError:
            continue
        rtt = t1 - t0
        if best is None or rtt < best[0]:
            best = (rtt, remote - (t0 + t1) // 2)
    if best is None:
        raise RuntimeError(f"clock sync failed: unable to sample {host}")
    return dict(offset_ns=best[1], bound_ns=best[0] // 2, rtt_ns=best[0])


def _load_manifest(run_dir):
    manifest = json.loads((Path(run_dir) / "manifest.json").read_text())
    if not manifest.get("complete"):
        raise ValueError(f"{run_dir}: capture manifest is incomplete; refusing to use it")
    for role, cap in manifest["captures"].items():
        if sha256_file(cap["path"]) != cap["sha256"]:
            raise ValueError(f"{run_dir}: {role} capture changed after recording")
    return manifest


def verify_run(args):
    run_dir = Path(args.run_dir)
    manifest = _load_manifest(run_dir)
    client = json.loads(Path(args.client_json).read_text())
    if any(manifest["xdp_attached"].values()):
        raise ValueError("XDP was attached: this ingress capture is post-XDP and is not arrival evidence")
    cap = manifest["captures"]["ingress"]
    profile = client["job"]["profile"]
    if profile == "dns-amp" and "reflection" in client:
        refl = client["reflection"]
        start_ns = refl["start_ns"] - args.offset_ns
        grace_ns = getattr(args, "dns_grace_ms", 200) * 1_000_000
        report = verify_reflection(read_frames(Path(cap["path"])), refl, start_ns, cap["kernel_drops"], grace_ns)
        report["captured"] = report["in_time"] + report["off_schedule"]
    else:
        start_ns = client["start_ns"] - args.offset_ns
        grace_ns = max(args.bound_ns, 25_000_000)
        report = verify(read_frames(Path(cap["path"])), profile, client["variable_schedule"],
                        start_ns, cap["kernel_drops"], grace_ns=grace_ns)
    report["clock"] = dict(offset_ns=args.offset_ns, bound_ns=args.bound_ns)
    report["timing_note"] = ("verify_arrivals uses exact per-slot windows; a clock error above the "
                             "window slack can only produce off_schedule, never hide a missing packet")
    save(run_dir / "arrival-report.json", report)
    print(json.dumps({k: report[k] for k in ("planned", "captured", "in_time", "off_schedule", "status")}))
    return 0 if report["status"] == "PASS" else 1


def count_sources(path, profile, pool, expected_proto=None):
    """Frames per stimulus source in one PCAP, restricted to the scheduled source pool."""
    counts = Counter()
    for _, _, data in read_frames(Path(path)):
        parsed = frame_fields(data, profile, allow_frag=True, expected_ip_proto=expected_proto)
        if parsed is not None and parsed[0] in pool:
            counts[parsed[0]] += 1
    return counts


def compare_runs(calibrate_dir, lapis_dir, client):
    """Offered (calibrate ingress) vs post-XDP ingress vs forwarded (lapis egress), per source."""
    cal, lap = _load_manifest(calibrate_dir), _load_manifest(lapis_dir)
    if any(cal["xdp_attached"].values()):
        raise ValueError("calibrate run had XDP attached")
    if lap.get("phase") == "baseline":
        if any(lap["xdp_attached"].values()):
            raise ValueError("baseline run had XDP attached")
    elif not all(lap["xdp_attached"].values()):
        raise ValueError("lapis run did not have XDP attached on both interfaces")
    if cal["profile"] != lap["profile"] or cal["profile"] != client["job"]["profile"]:
        raise ValueError("profile mismatch between runs and client report")
    profile = cal["profile"]
    planned = Counter()
    if profile == "dns-amp" and "reflection" in client:
        refl = client["reflection"]
        indices = refl["reflector_indices"]
        parts = refl.get("segments", [refl])
        reflectors = _env.get_env_list("LAPIS_REFLECTOR_IPS", ("198.18.0.2", "198.18.0.6", "198.18.0.10", "198.18.0.14"))
        pool = {reflectors[i] for i in indices}
        for pos, idx in enumerate(indices):
            ip = reflectors[idx]
            planned[ip] = sum((part["scheduled_queries"] + len(indices) - 1 - pos) // len(indices) for part in parts)
        proto = 17
    else:
        pool = {it["ip"] for it in client["variable_schedule"]}
        proto = next((it["ip_proto"] for it in client["variable_schedule"] if it.get("ip_proto")), None)
        for it in client["variable_schedule"]:
            planned[it["ip"]] += it["packets"]
    offered = count_sources(cal["captures"]["ingress"]["path"], profile, pool, proto)
    post_xdp = count_sources(lap["captures"]["ingress"]["path"], profile, pool, proto)
    forwarded = count_sources(lap["captures"]["egress"]["path"], profile, pool, proto)
    total = lambda c: sum(c.values())
    report = dict(
        profile=profile, planned=total(planned), offered=total(offered),
        post_xdp_ingress=total(post_xdp), forwarded=total(forwarded),
        offered_matches_plan=offered == planned,
        per_source={ip: dict(planned=planned[ip], offered=offered[ip], post_xdp=post_xdp[ip],
                             forwarded=forwarded[ip]) for ip in sorted(pool)},
        xdp_removed_ratio=(1 - total(post_xdp) / total(offered)) if total(offered) else None,
        forwarded_ratio=(total(forwarded) / total(offered)) if total(offered) else None,
        attribution_note=("Counts are PCAP frames in the scheduled source pool; they are not LAPIS "
                          "counters. Compare with the LAPIS JSONL verdict delta; ARP is not forwarded."),
        calibrate_kernel_drops={k: v["kernel_drops"] for k, v in cal["captures"].items()},
        lapis_kernel_drops={k: v["kernel_drops"] for k, v in lap["captures"].items()})
    # Optional evidence from a pre-DUT monitor and a stimulus-scoped verdict
    # counter on this pass. The regular ingress PCAP is post-XDP.
    wire = lap.get("wire_accounting") or {}
    report["Delta_wire"] = None
    if (profile != "arp" and wire.get("scope") == "stimulus"
            and wire.get("capture_kernel_drops") == 0
            and lap["captures"]["egress"]["kernel_drops"] == 0):
        from benchmark_metrics import delta_wire
        report["Delta_wire"] = delta_wire(wire.get("pre_dut_ingress"), total(forwarded),
                                           wire.get("dut_not_forwarded"))
    report["post_xdp_to_egress_gap_pkts"] = (
        total(post_xdp) - total(forwarded) if profile != "arp" and
        all(value == 0 for value in report["lapis_kernel_drops"].values()) else None
    )
    jsonl_candidate = Path(lapis_dir).parent / "lapis-events.jsonl"
    if jsonl_candidate.is_file():
        try:
            import lapis_campaign
            parsed_log = lapis_campaign.parse_lapis_jsonl(jsonl_candidate)
            report["lapis_verdict_totals"] = parsed_log.get("verdict_totals")
            report["lapis_class_totals"] = parsed_log.get("class_totals")
        except Exception:
            pass
    report["status"] = "PASS" if report["offered_matches_plan"] else "FAIL"
    return report


def recover_node(outside=None, inside=None):
    """Sanitize Node 2 kernel state (nf_conntrack & unresolved ARP/neigh entries) between passes."""
    def _read_int(path):
        try:
            return int(Path(path).read_text().strip())
        except (OSError, ValueError):
            return None

    def _write_sysctl(path, val):
        p = Path(path)
        if not p.exists():
            return False
        try:
            p.write_text(f"{val}\n")
            return True
        except OSError:
            return False

    ct_before = _read_int("/proc/sys/net/netfilter/nf_conntrack_count")
    sysctls = {
        "/proc/sys/net/netfilter/nf_conntrack_max": 2097152,
        "/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_syn_sent": 5,
        "/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_syn_recv": 5,
        "/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_close": 3,
        "/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_time_wait": 5,
        "/proc/sys/net/netfilter/nf_conntrack_udp_timeout": 5,
        "/proc/sys/net/netfilter/nf_conntrack_udp_timeout_stream": 10,
        "/proc/sys/net/netfilter/nf_conntrack_icmp_timeout": 5,
        "/proc/sys/net/netfilter/nf_conntrack_generic_timeout": 10,
        "/proc/sys/net/ipv4/neigh/default/gc_thresh1": 1024,
        "/proc/sys/net/ipv4/neigh/default/gc_thresh2": 4096,
        "/proc/sys/net/ipv4/neigh/default/gc_thresh3": 8192,
    }
    tuned = sum(1 for k, v in sysctls.items() if _write_sysctl(k, v))

    flushed_ct = False
    if ct_before is not None and ct_before > 0:
        try:
            subprocess.run(["modprobe", "nf_conntrack_netlink"], capture_output=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            pass
        try:
            # NFNL_SUBSYS_CTNETLINK (1) << 8 | IPCTNL_MSG_CT_DELETE (2) = 0x0102
            msg = struct.pack("=IHHIIBBH", 20, 0x0102, 0x0005, 1, 0, socket.AF_INET, 0, 0)
            with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12) as s:
                s.settimeout(2.0)
                s.bind((0, 0))
                s.sendto(msg, (0, 0))
                resp = s.recv(4096)
                if len(resp) >= 20:
                    nl_type = struct.unpack_from("=H", resp, 4)[0]
                    err_code = struct.unpack_from("=i", resp, 16)[0]
                    flushed_ct = (nl_type == 2 and err_code == 0)
        except OSError:
            pass

    neigh_flushed = []
    for iface in (outside, inside):
        if iface:
            try:
                res = subprocess.run(
                    ["ip", "neigh", "flush", "dev", str(iface), "nud", "failed", "nud", "incomplete"],
                    capture_output=True, text=True, timeout=5,
                )
                if res.returncode == 0:
                    neigh_flushed.append(str(iface))
            except (OSError, subprocess.SubprocessError):
                pass

    ct_after = _read_int("/proc/sys/net/netfilter/nf_conntrack_count")
    return dict(
        sysctls_tuned=tuned,
        conntrack_before=ct_before,
        conntrack_after=ct_after,
        conntrack_flushed=flushed_ct,
        neigh_flushed=neigh_flushed,
    )


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("record")
    r.add_argument("--run-dir", required=True)
    r.add_argument("--ingress", required=True, help="Node2 interface facing Node1 (LAPIS outside)")
    r.add_argument("--egress", required=True, help="Node2 interface facing Node3 (LAPIS inside)")
    r.add_argument("--profile", required=True)
    r.add_argument("--seconds", type=float, required=True)
    r.add_argument("--phase", choices=("calibrate", "baseline", "lapis"), required=True)
    r.add_argument("--include-benign", action="store_true",
                   help="capture all host+ARP protocols instead of single-profile BPF filtering")
    c = sub.add_parser("clock")
    c.add_argument("--node1", required=True, help="ssh target of Node1 (management network)")
    v = sub.add_parser("verify")
    v.add_argument("--run-dir", required=True)
    v.add_argument("--client-json", required=True, help="report written by node1_gen.py run/dns")
    v.add_argument("--offset-ns", type=int, required=True)
    v.add_argument("--bound-ns", type=int, default=0)
    v.add_argument("--dns-grace-ms", type=int, default=200)
    m = sub.add_parser("compare")
    m.add_argument("--calibrate-dir", required=True)
    m.add_argument("--lapis-dir", required=True)
    m.add_argument("--client-json", required=True)
    m.add_argument("--out", required=True)
    rec = sub.add_parser("recover")
    rec.add_argument("--outside", default=None)
    rec.add_argument("--inside", default=None)
    a = p.parse_args(argv)
    if a.cmd == "record":
        if not 1 <= a.seconds <= 900:
            p.error("--seconds must be 1..900")
        return record(a)
    if a.cmd == "clock":
        print(json.dumps(estimate_offset(a.node1)))
        return 0
    if a.cmd == "recover":
        print(json.dumps(recover_node(a.outside, a.inside)))
        return 0
    if a.cmd == "compare":
        rep = compare_runs(a.calibrate_dir, a.lapis_dir, json.loads(Path(a.client_json).read_text()))
        save(a.out, rep)
        print(json.dumps({k: rep[k] for k in ("planned", "offered", "post_xdp_ingress", "forwarded",
                                              "xdp_removed_ratio", "status")}))
        return 0 if rep["status"] == "PASS" else 1
    return verify_run(a)


if __name__ == "__main__":
    sys.exit(main())

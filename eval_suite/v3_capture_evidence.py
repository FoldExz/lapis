"""Validate native XDP and forwarding capture evidence from one testbed session."""

import hashlib
import json
import re
from bisect import bisect_right
from collections import Counter
from ipaddress import IPv4Address
from pathlib import Path

from testbed.common.pcap_reader import read_pcap_frames


NS = 10**9
XDP_GUARD_NS = 100_000
NANO_PCAP = {bytes.fromhex("4d3cb2a1"), bytes.fromhex("a1b23c4d")}


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read(path):
    return json.loads(path.read_text())


def lines(path):
    with path.open() as stream:
        return [json.loads(line) for line in stream if line.strip()]


def integer(value):
    if type(value) is not int or value < 0:
        raise ValueError("expected a nonnegative integer counter or timestamp")
    return value


def counter_delta(before, after, name):
    delta = integer(after) - integer(before)
    if delta < 0:
        raise ValueError(f"{name}: counter reset or wrap")
    return delta


def clock_mapping(before, after):
    ranges = []
    for group in (before, after):
        if not group:
            raise ValueError("missing clock brackets")
        for lo, stamp, hi in group:
            if integer(lo) > integer(hi):
                raise ValueError("reversed clock bracket")
            integer(stamp)
        lo, stamp, hi = min(group, key=lambda row: row[2] - row[0])
        ranges.append((stamp - hi, stamp - lo))
    if max(row[2] for row in before) > min(row[0] for row in after):
        raise ValueError("clock brackets are out of order")
    low, high = min(lo for lo, _ in ranges), max(hi for _, hi in ranges)
    return {"offset_ns": (low + high) // 2, "bound_ns": (high - low + 1) // 2,
            "offset_range_ns": [low, high]}


def periodic_clock_mapping(groups, start, end, max_gap_ns, drift_ppm):
    """Bound an offset across a run using periodic exchanges and a frozen drift limit."""
    if len(groups) < 2:
        raise ValueError("periodic clock brackets are missing")
    samples = []
    for group in groups:
        for lo, stamp, hi in group:
            if integer(lo) > integer(hi):
                raise ValueError("reversed clock bracket")
            integer(stamp)
        lo, stamp, hi = min(group, key=lambda row: row[2] - row[0])
        samples.append((lo, hi, stamp - hi, stamp - lo))
    if samples[0][1] > start or samples[-1][0] < end:
        raise ValueError("periodic clock brackets do not cover the phases")
    for a, b in zip(samples, samples[1:]):
        gap = b[1] - a[0]
        if a[1] > b[0] or gap > max_gap_ns:
            raise ValueError("gap or reversal in periodic clock brackets")
        drift = (gap * drift_ppm + 999_999) // 1_000_000
        if max(a[2] - b[3], b[2] - a[3]) > drift:
            raise ValueError("clock step or drift exceeds the frozen limit")
    # Each instant is within half the maximum gap of at least one sampled exchange.
    guard = (max_gap_ns * drift_ppm + 1_999_999) // 2_000_000
    low = min(row[2] for row in samples) - guard
    high = max(row[3] for row in samples) + guard
    return {"offset_ns": (low + high) // 2, "bound_ns": (high - low + 1) // 2,
            "offset_range_ns": [low, high], "exchanges": len(samples), "drift_guard_ns": guard}


def native_hook(link, log, interface, ifindex, function):
    xdp = link.get("xdp", {})
    program = integer(xdp.get("prog", {}).get("id"))
    pattern = rf"^listening on {re.escape(interface)}, ingress XDP program ID {program} func {re.escape(function)}, capture mode entry, capture size \d+ bytes$"
    if (link.get("ifname") != interface or link.get("ifindex") != ifindex or xdp.get("mode") != 1
            or not program or xdp.get("attached") != [{"mode": 1, "prog": {"id": program}}]
            or not re.search(pattern, log, re.M)):
        raise ValueError(f"{interface}: expected native XDP entry on the attached program")
    return {"ifname": interface, "ifindex": ifindex, "program_id": program,
            "function": function, "hook": "native-xdp-fentry"}


def attach_identity(link):
    return link.get("ifindex"), link.get("xdp"), link.get("address"), link.get("parentdev")


def capture(root, name, metadata, clock, start, end, kind, allow_empty=False):
    path = root / f"{name}.pcap"
    count, first, last = 0, None, None
    log = (root / f"{name}.log").read_text()
    loss_name = "perf ring" if kind == "native-xdp-fentry" else "kernel"
    counts = re.findall(r"^(\d+) packets captured$", log, re.M)
    losses = re.findall(rf"^(\d+) packets dropped by {loss_name}$", log, re.M)
    if len(counts) != 1 or len(losses) != 1 or int(losses[0]):
        raise ValueError(f"{name}: incomplete capture log or capture loss")
    with path.open("rb") as stream:
        if stream.read(4) not in NANO_PCAP:
            raise ValueError(f"{name}: capture requires nanosecond PCAP")
    offset = clock["offset_ns"]
    for stamp, _, _ in read_pcap_frames(path):
        # Perf events from different RX queues may reach the reader out of order.
        stamp -= offset
        first = stamp if first is None else min(first, stamp)
        last = stamp if last is None else max(last, stamp)
        count += 1
    ready = integer(metadata["readiness_ns"][name])
    alive = integer(metadata["last_confirmed_live_ns"][name])
    stopped = integer(metadata.get("completion_ns", {}).get(name, alive + 7 * NS))
    if (count != int(counts[0]) or (not count and not allow_empty) or metadata["statuses"][name] != 124
            or ready > start - clock["bound_ns"] or alive < end + clock["bound_ns"]
            or stopped < alive or (count and (first < ready - NS or last > stopped + clock["bound_ns"]))):
        raise ValueError(f"{name}: PCAP count, clock or liveness does not cover the comparison interval")
    return {"pcap": path.name, "sha256": digest(path), "kernel_drops": int(losses[0]),
            "start_mono_ns": ready, "end_mono_ns": alive, "capture_packets": count,
            "first_mono_ns": first, "last_mono_ns": last}


def option(argv, name):
    if argv.count(name) != 1:
        raise ValueError(f"capture command needs one {name} argument")
    return argv[argv.index(name) + 1]


def capture_command(commands, name):
    matches = [argv for argv in commands if "-w" in argv and Path(option(argv, "-w")).name == f"{name}.pcap"]
    if len(matches) != 1:
        raise ValueError(f"{name}: missing or ambiguous collector command")
    return matches[0]


def validate_native_bundle(root, interfaces, start, end, function="lapis_in", qualification=False, clock_contract=None):
    """Read raw collector output and derive hook, capture, loss and clock identities."""
    metadata = read(root / "collection.json")
    links = read(root / "links-active.json")
    commands = lines(root / "commands.jsonl")
    if metadata["xdp_clock"] != "CLOCK_MONOTONIC (bpf_ktime_get_ns at ingress)" or metadata["xdp_pcap_minus_mono_ns"] != 0:
        raise ValueError("XDP capture clock differs from the observer monotonic clock")
    if start >= end:
        raise ValueError("empty capture measurement interval")
    wall_before, wall_after = metadata["wall_brackets"]
    clocks = {node: clock_mapping(metadata["mapping_before"][node], metadata["mapping_after"][node])
              for node in ("node1", "node3")}
    clocks["wall"] = clock_mapping([wall_before], [wall_after])
    clocks["xdp"] = {"offset_ns": 0, "bound_ns": XDP_GUARD_NS}
    for before, after in [([wall_before], [wall_after]), *((metadata["mapping_before"][key],
                            metadata["mapping_after"][key]) for key in ("node1", "node3"))]:
        if max(hi for _, _, hi in before) > start or min(lo for lo, _, _ in after) < end:
            raise ValueError("clock brackets do not enclose capture interval")
    if clock_contract is not None:
        if set(metadata["completion_ns"]) != {"ingress", "reverse", "forwarded"}:
            raise ValueError("missing capture completion timestamps")
        for clock in ("node1", "node3", "wall"):
            clocks[clock] = periodic_clock_mapping(metadata["clock_groups"][clock], start, end,
                                                   clock_contract["max_gap_ns"], clock_contract["drift_ppm"])
    result = {}
    end_links = read(root / "links-end-active.json") if qualification else None
    for direction, (iface, ifindex) in zip(("ingress", "reverse"), interfaces, strict=True):
        hook = native_hook(links[iface], (root / f"{direction}.log").read_text(), iface, ifindex, function)
        argv = capture_command(commands, direction)
        if (option(argv, "-i") != iface or option(argv, "--rx-capture") != "entry"
                or option(argv, "-p") != str(hook["program_id"]) or "--use-pcap" not in argv):
            raise ValueError(f"{direction}: collector invocation differs from the entry hook")
        if end_links is not None and attach_identity(links[iface]) != attach_identity(end_links[iface]):
            raise ValueError(f"{iface}: attachment or interface identity changed")
        result[direction] = dict(capture(root, direction, metadata, clocks["xdp"], start, end, hook["hook"],
                                         allow_empty=direction == "reverse" and clock_contract is not None), **hook)
    delivery = capture_command(commands, "forwarded")
    inside, inside_index = interfaces[1]
    if option(delivery, "-i") != inside or option(delivery, "-Q") != "out":
        raise ValueError("forwarding capture must be on the inside TX interface")
    result["forwarded"] = dict(capture(root, "forwarded", metadata, clocks["wall"], start, end, "inside-tx",
                                       allow_empty=True),
                               ifname=inside, ifindex=inside_index, hook="inside-tx")
    if len({item["sha256"] for item in result.values()}) != 3:
        raise ValueError("capture directions must come from distinct PCAPs")
    return {"capture": result, "clocks": clocks, "collection_sha256": digest(root / "collection.json")}


def forwarded_ipv4(packet, protected, local, client=None):
    """Classify routed IPv4; exclude Node 2 health checks and other local TX."""
    return (not packet["is_arp"] and packet["dst"] == protected and packet["src"] not in local
            and (client is None or packet["src"] == client))


def counter_report(rows, interfaces):
    """Validate each NIC and softnet counter before computing any aggregate delta."""
    if len(rows) < 2:
        raise ValueError("missing NIC and softnet counter snapshots")
    results = []
    for a, b in zip(rows, rows[1:]):
        if not integer(a["start_ns"]) <= integer(a["end_ns"]) < integer(b["start_ns"]) <= integer(b["end_ns"]):
            raise ValueError("NIC/softnet snapshots are missing or out of order")
        nic = {}
        for iface in interfaces:
            nics = (a["nic"][iface], b["nic"][iface])
            keys = ("rx_packets", "tx_packets", "rx_bytes", "tx_bytes", "rx_dropped",
                    "rx_missed_errors", "rx_errors", "tx_dropped")
            nic[iface] = {key: counter_delta(*(n[key] for n in nics), f"{iface}/{key}") for key in keys}
        soft_a, soft_b = a["softnet"], b["softnet"]
        if len(soft_a) != 3 or len(soft_b) != 3:
            raise ValueError("incomplete /proc/net/softnet_stat counters")
        softnet = [counter_delta(a, b, f"softnet/{name}") for a, b, name in
                   zip(soft_a, soft_b, ("processed", "dropped", "squeezes"))]
        results.append({"nic": nic, "softnet": softnet})
    return results


def local_ipv4(interfaces):
    return {int(IPv4Address(address["local"])) for iface in interfaces for address in iface["addr_info"]
            if address["family"] == "inet"}


def packet_totals(root, validated, bounds, scope, local, classes, client=None):
    """Recount phase-level arrivals and routed TX directly from hashed PCAPs."""
    from ml_lapis.v3.compare_capture_v3 import decode

    gateway, server = (int(IPv4Address(scope[key])) for key in ("gateway_ip", "protected_ip"))
    results = [Counter() for _ in bounds[1:]]
    uncertain = [Counter() for _ in bounds[1:]]
    excluded = Counter()
    for name, clock_key in (("ingress", "xdp"), ("forwarded", "wall")):
        point = validated["capture"][name]
        clock = validated["clocks"][clock_key]
        bound = clock["bound_ns"]
        for stamp, size, frame in read_pcap_frames(root / point["pcap"]):
            stamp -= clock["offset_ns"]
            if not bounds[0] - bound <= stamp <= bounds[-1] + bound:
                continue
            phase = bisect_right(bounds, stamp) - 1
            try:
                parsed = decode(frame, 0, server, gateway)
            except ValueError:
                excluded[f"{name}_unclassified"] += 1
                continue
            parsed = parsed[0] if parsed else None
            if name == "forwarded":
                if not parsed or not forwarded_ipv4(parsed, server, local, client):
                    if 0 <= phase < len(results):
                        excluded["forwarded_other"] += 1
                        if parsed and not parsed["is_arp"] and parsed["src"] in local:
                            excluded["forwarded_local_node2"] += 1
                    continue
                metric = "forwarded"
            else:
                if not parsed:
                    continue
                metric = f"offered_{classes[parsed['cls']]}"
            if 0 <= phase < len(results):
                results[phase][f"{metric}_packets"] += 1
                results[phase][f"{metric}_bytes"] += size
            for edge in (phase, phase + 1):
                if 0 <= edge < len(bounds) and abs(bounds[edge] - stamp) <= bound:
                    for adjacent in (edge - 1, edge):
                        if 0 <= adjacent < len(results):
                            uncertain[adjacent][f"{metric}_packets"] += 1
                            uncertain[adjacent][f"{metric}_bytes"] += size
    return {"totals": results, "max_boundary_error": uncertain, "excluded": excluded}

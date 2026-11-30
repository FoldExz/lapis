#!/usr/bin/env python3
"""Reconcile independent capture and counter evidence for the benign probe."""

import collections
import json
import sys
from ipaddress import IPv4Address
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2]))
from eval_suite.v3_campaign_evidence import CLASSES, PHASES
from eval_suite.v3_capture_evidence import counter_report, lines, local_ipv4, packet_totals, read, validate_native_bundle
from eval_suite.v3_shadow_evidence import verdict_totals


def audit(root):
    legacy = read(root / "benign-validity.json")
    bounds = legacy["capture_phase_ns"]
    scope = read(root / "arp-support-plan.json")["scope"]
    interfaces = [("ens18", scope["outside_if"]), ("ens20", scope["inside_if"])]
    receipt = validate_native_bundle(root, interfaces, bounds[0], bounds[-1])
    local = local_ipv4(read(HERE / "node2-addresses.json"))
    client = int(IPv4Address(scope["peer_ip"]))
    packets = packet_totals(root, receipt, bounds, scope, local, CLASSES, client)
    for index, phase in enumerate(PHASES):
        for key, expected in legacy["samples"][phase].items():
            if key.startswith(("offered_", "forwarded_")) and packets["totals"][index][key] != expected:
                raise ValueError(f"raw packet normalization differs for {phase}/{key}")
    nic = collections.defaultdict(collections.Counter)
    softnet = collections.Counter()
    counters = counter_report(lines(root / "node2-counters.jsonl"), [name for name, _ in interfaces])
    for interval in counters:
        for name, stats in interval["nic"].items():
            nic[name].update(stats)
        softnet.update(dict(zip(("processed", "dropped", "squeezes"), interval["softnet"])))
    return {"receipt": receipt, "phases": dict(zip(PHASES, packets["totals"])),
            "phase_boundary_uncertainty": dict(zip(PHASES, packets["max_boundary_error"])),
            "excluded": packets["excluded"], "nic_deltas": nic, "softnet_deltas": softnet,
            "xdp_verdicts": verdict_totals(lines(root / "events.jsonl"), ()),
            "observer_replay": read(root / "observer-parity.json"), "transactions": legacy["transactions"]}


if __name__ == "__main__":
    print(json.dumps(audit(Path(sys.argv[1])), indent=2))

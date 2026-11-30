#!/usr/bin/env python3
"""Build the v2 candidate plan from the existing randomized 39-slot schedule."""

import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
OLD = HERE.parent / "resume-20261129"
sys.path.insert(0, str(REPO))
from eval_suite.v3_campaign_evidence import CLASSES, NS, PLAN_SCHEMA, required_arm_artifacts
from eval_suite.v3_capture_evidence import digest, read


def spec(path, base=HERE):
    return {"path": os.path.relpath(path, base), "sha256": digest(path)}


def write(name, data):
    path = HERE / name
    path.write_text(json.dumps(data, indent=2) + "\n")
    return spec(path)


def campaign():
    plan = read(OLD / "campaign-600-draft.json")
    original_source = read(OLD / "candidate-source.json")
    changed = {Path(line[3:]) for line in subprocess.check_output(
        ["git", "status", "--short", "--untracked-files=all", "--", "bpf", "eval_suite", "include",
         "ml_lapis/v3", "scripts", "testbed", "tests", "user"], cwd=REPO, text=True).splitlines()}
    inputs = {REPO / "Makefile"} | {REPO / path for path in changed if path.suffix != ".so"}
    inputs = sorted(path for path in inputs if path.is_file())
    source = write("candidate-source.json", {
        "revision": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip(),
        "worktree": "dirty", "worktree_files": [spec(path) for path in inputs],
        "format3_model_revision": original_source["format3_model_revision"],
    })
    collector = write("candidate-collector.json", {
        "method": "native-xdp-fentry",
        "original_inputs": spec(OLD / "candidate-collector.json"),
        "validator": spec(REPO / "eval_suite/v3_capture_evidence.py"),
        "live_pass_probe": spec(HERE / "probe-native-pass.py"),
        "benign_captures": {
            "lapis-r-observer": spec(HERE / "benign-native/observer-parity.json"),
            "none": spec(HERE / "benign-none-retry/native-pass-validity.json"),
            **{arm: spec(HERE / f"benign-{arm}/capture/native-pass-validity.json")
               for arm in ("nftables", "suricata", "snort3")},
        },
    })
    plan["schema"] = PLAN_SCHEMA
    plan["state"] = "draft"
    plan["offered_relative_tolerance"] = {
        cls: dict.fromkeys(("packets", "bytes"), plan["offered_relative_tolerance"]) for cls in CLASSES
    }
    plan["clock_contract"] = {"max_gap_ns": 20 * NS, "drift_ppm": 1000}
    plan["max_cpu_alignment_ns"] = NS // 4
    plan["capture_scope"] = {
        "interfaces": [{"ifname": "ens18", "ifindex": 2}, {"ifname": "ens20", "ifindex": 4}],
        "gateway_ip": "192.168.10.2", "protected_ip": "192.168.20.3",
    }
    plan["frozen"].update(source=source, collector=collector,
                          service_config=spec(OLD / "candidate-service-config.json"),
                          generator=spec(REPO / "testbed/node1/multi_attack_gen.py"),
                          capture_pass_object=spec(REPO / "tools/xdp-tools/lib/libxdp/tests/xdp_pass.o"))
    for arm, definition in plan["arms"].items():
        definition["effective"] = sorted(required_arm_artifacts(arm) - {"pilot_parity"})
        for item in definition["artifacts"].values():
            item["path"] = os.path.relpath((OLD / item["path"]).resolve(), HERE)
    plan["pending"] = [
        "per-seed per-class packet and L2-byte rates from workload qualification",
        "native capture qualification including loss and instrumentation cost at target load for every arm",
        "effective service configuration across all runs, including TLS, SSH, DNS and the deployed probe contract",
        "effective arm configs, installed external ruleset and binary identities",
        "testbed bank and an independent scored holdout transaction with replay parity",
        "shared core-arm BPF object and daemon built with the frozen testbed bank",
    ]
    return write("campaign-600-plan.json", plan)


if __name__ == "__main__":
    print(json.dumps(campaign(), indent=2))

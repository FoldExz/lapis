#!/usr/bin/env python3
"""Write the reproducible draft schedule and hash the currently available inputs."""

import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO))
from eval_suite.v3_campaign_evidence import ARMS, BASELINES, NS, PHASES, digest, schedule

SERVICES = ("arp", "icmp", "dns", "http", "https", "ssh", "udp")
SECONDS = (30, 600, 60)
SEEDS = (489168721, 816221763, 1233311521)
ORDER_SEED = 1548629123
FORMAT3 = Path("/tmp/lapis-v3-resume-format3")
FORMAT3_MODELS = Path("/tmp/lapis-v3-resume-format3-models")


def spec(path):
    path = Path(path)
    return {"path": str(path.relative_to(HERE)) if path.is_relative_to(HERE) else str(path), "sha256": digest(path)}


def write(name, data):
    path = HERE / name
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    return spec(path)


def git(*args):
    return subprocess.check_output(["git", *args], cwd=REPO, text=True).strip()


def main():
    changes = git("status", "--short", "--untracked-files=normal").splitlines()
    prefixes = ("bpf/", "eval_suite/", "include/", "ml_lapis/v3/", "scripts/", "testbed/", "tests/", "user/")
    tracked = [line[3:] for line in changes if line[3:].startswith(prefixes) and not line.endswith("_v3_ref.so")]
    source_files = [REPO / "Makefile", *(REPO / key for key in tracked)]
    source = write("candidate-source.json", {
        "revision": git("rev-parse", "HEAD"), "worktree": "dirty", "status": changes,
        "worktree_files": [spec(path) for path in source_files if path.is_file()],
        "format3_model_revision": git("rev-parse", "ac69f15"),
    })
    collector = write("candidate-collector.json", {
        "benign_inputs": [spec(HERE / name) for name in
                          ("collect-benign.py", "validate-benign.py", "xdpdump-monotonic.patch")],
        "validator": [spec(REPO / "eval_suite" / name) for name in
                      ("v3_campaign_evidence.py", "v3_shadow_evidence.py")],
        "xdp_tools_revision": subprocess.check_output(
            ["git", "-C", str(REPO / "tools/xdp-tools"), "rev-parse", "HEAD"], text=True).strip(),
        "remaining": "validate capture loss and instrumentation impact at intended offered load on all arms",
    })
    service = write("candidate-service-config.json", {
        "topology": spec(REPO / "testbed/config.env"),
        "observed_daemon": [spec(HERE / name) for name in
                            ("node3-effective-services.log", "node3-process-evidence.log", "node3-http-contract.log")],
        "node3_service_source": spec(REPO / "testbed/node3/node3_service.py"),
        "probe_contract": {"schedule": "one ordinary transaction per service per second per phase",
                           "services": list(SERVICES), "http_path": "/small.bin", "expected_http_bytes": 1024},
        "remaining": "freeze deployed service source and effective TLS, SSH, DNS, and service probe configuration",
    })
    arms = {}
    for name, (selector, observer, shadow) in ARMS.items():
        mode = "model-enforcement" if selector else "lapis-r"
        arms[name] = dict(mode=mode, selector=selector, xdp=["native", "native"], observer=observer, shadow=shadow,
                          artifacts={})
        if selector:
            arms[name]["artifacts"] = {"bpf_object": spec(FORMAT3 / "lapis.bpf.o"),
                                       "daemon": spec(FORMAT3 / "lapis_run"),
                                       "e13_bank": spec(FORMAT3_MODELS / "models.json")}
            if selector >= 4:
                arms[name]["artifacts"]["proposal_bank"] = spec(REPO / "models/models_prop.json")
            arms[name]["pending"] = ["effective arm configuration", "live event proof"]
        else:
            arms[name]["pending"] = ["shared daemon with frozen testbed bank", "shared BPF object", "effective configuration"]
            if shadow:
                arms[name]["pending"] += ["testbed bank SHA-256", "independent scored holdout parity"]
    for name in BASELINES:
        arms[name] = dict(mode="passthrough" if name == "none" else "enforce", artifacts={},
                          pending=["effective ruleset and engine version", "startup and end status evidence"])
    order = schedule(SEEDS, ORDER_SEED)
    write("campaign-600-draft.json", {
        "state": "draft; available artifacts hashed, full campaign freeze pending",
        "seeds": SEEDS, "order_seed": ORDER_SEED, "order": order, "arms": arms,
        "sustain_s": 600, "warmup_s": SECONDS[0], "recovery_s": SECONDS[2],
        "offered_relative_tolerance": 0.05, "max_sample_ns": 1_100_000_000,
        "max_phase_overrun_ns": 150_000_000, "max_arrival_gap_ns": 2 * NS,
        "max_clock_bound_ns": 50_000_000, "max_service_gap_ns": dict.fromkeys(SERVICES, 2 * NS),
        "services": SERVICES,
        "transaction_counts": {str(seed): {phase: dict.fromkeys(SERVICES, seconds)
                                           for phase, seconds in zip(PHASES, SECONDS)}
                               for seed in SEEDS},
        "frozen": {"source": source, "collector": collector, "service_config": service,
                   "generator": spec(REPO / "testbed/node1/multi_attack_gen.py")},
        "format5_diagnostic_only": {"model": spec(REPO / "models/models.json"),
                                    "expected_decision_mode": "e13-format5-shadow"},
        "pending": ["posture and hashes of each running arm", "offered rate verified at the intended load",
                    "arrival collector qualification for external engines", "testbed ARP data and live holdout"],
    })


if __name__ == "__main__":
    main()

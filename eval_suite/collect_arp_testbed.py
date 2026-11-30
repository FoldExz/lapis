#!/usr/bin/env python3
"""
collect_arp_testbed.py — Collect live testbed ARP sessions and produce lapis-v3-shadow
bank + pilot_parity with provenance="testbed".

Strategy:
  - Run v3_benign_v2_collector.collect_run() for each session (handles lapis_run,
    xdpdump fentry ingress+reverse, tcpdump forwarded, collection.json, commands.jsonl, etc.)
  - For positive windows: inject ARP spoofing from Node 1 via SSH using scapy
  - Build train-plan.json and holdout-plan.json for shadow_arp.py
  - Run shadow_arp.py train → bank.json
  - Run shadow_arp.py verify → pilot_parity.json

Requirements:
  - sudo -n access on Node 2 for lapis_run + xdpdump
  - SSH to Node 1 (fxz@192.168.10.100) with scapy available
  - XDP detached before starting (kill lapis_attach if running)

Usage:
  python3 eval_suite/collect_arp_testbed.py [--out-dir PATH] [--dry-run]
"""

import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import threading

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from eval_suite.v3_benign_v2_collector import collect_run, OUTSIDE, INSIDE
from ml_lapis.v3.shadow_arp import train as arp_train, verify as arp_verify

BUILD = pathlib.Path("/tmp/lapis-v3-abi12")
XDPDUMP = pathlib.Path("/tmp/lapis-v3-xdp-tools/xdp-dump/xdpdump")
NODE1_HOST = "fxz@192.168.10.100"
NODE1_IFACE = "ens21"
GATEWAY_IP = "192.168.10.2"
GATEWAY_MAC = "bc:24:11:62:80:25"
PEER_IP = "192.168.10.100"
PEER_MAC = "bc:24:11:81:19:8b"

# Session timing (seconds): warmup + sustain + cooldown
# 50s sustain → ~50 windows at 1s each
# Need ≥16 eligible benign AND ≥16 eligible positive per split
TRAIN_PHASE = (8, 60, 8)   # 76s total: 8 warmup, 60 sustain, 8 cooldown
CAL_PHASE   = (8, 60, 8)
HOLD_PHASE  = (8, 60, 8)

# Within sustain: first half benign (label=0), second half positive/spoof (label=1)
BENIGN_FRAC = 0.45   # 45% benign
SPOOF_FRAC  = 0.45   # 45% positive (spoof)

SCOPE = {
    "outside_if": 2,
    "inside_if": 4,
    "gateway_ip": GATEWAY_IP,
    "protected_ip": "192.168.20.3",
    "peer_ip": PEER_IP,
    "peer_mac": PEER_MAC,
    "l3_rate": 20,
}

CUTOFFS = {
    "min_packets": 1,
    "min_burst_packets": 1,
    "min_transactions": 1,
}

MAX_FALSE_ALARM = {"suspect": 0.05, "attack": 0.01}

# ARP spoof script run on Node 1 (via SSH)
# Sends ARP replies (op=2) claiming peer_ip at a spoofed MAC (!= peer_mac)
# so compare_capture_v3 / v3_capture classifies them as "unmatched" (not "unknown").
ARP_SPOOF_SCRIPT = r"""
import socket, struct, time, sys
iface = sys.argv[1]
gw_ip = sys.argv[2]
peer_ip = sys.argv[3]
spoof_mac = bytes.fromhex("020000000001")
duration = float(sys.argv[4])

def make_arp_spoof():
    dst = b'\xff\xff\xff\xff\xff\xff'
    eth = dst + spoof_mac + b'\x08\x06'
    spa = socket.inet_aton(peer_ip)
    tpa = socket.inet_aton(gw_ip)
    arp = struct.pack('!HHBBH', 1, 0x0800, 6, 4, 2)
    arp += spoof_mac + spa + b'\xff\xff\xff\xff\xff\xff' + tpa
    return (eth + arp).ljust(60, b'\x00')

frame = make_arp_spoof()
sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
sock.bind((iface, 0x0806))
t0 = time.monotonic()
count = 0
while time.monotonic() - t0 < duration:
    sock.send(frame)
    count += 1
    time.sleep(0.025)  # 40 pps ARP spoof (unmatched)
sock.close()
print(f'spoofed={count}')
"""

# Benign ARP script: send ARP requests to gateway at ~20 pps
ARP_BENIGN_SCRIPT = r"""
import socket, struct, time, sys
iface = sys.argv[1]
gw_ip = sys.argv[2]
our_ip = sys.argv[3]
our_mac = bytes.fromhex(sys.argv[4].replace(':', ''))
duration = float(sys.argv[5])

def make_arp_request():
    dst = b'\xff\xff\xff\xff\xff\xff'
    src = our_mac
    eth = dst + src + b'\x08\x06'
    spa = socket.inet_aton(our_ip)
    tpa = socket.inet_aton(gw_ip)
    arp = struct.pack('!HHBBH', 1, 0x0800, 6, 4, 1)
    arp += our_mac + spa + b'\x00'*6 + tpa
    return (eth + arp).ljust(60, b'\x00')

frame = make_arp_request()
sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
sock.bind((iface, 0x0806))
t0 = time.monotonic()
count = 0
while time.monotonic() - t0 < duration:
    sock.send(frame)
    count += 1
    time.sleep(0.05)  # 20 pps
sock.close()
print(f'benign={count}')
"""


def sha256(path: pathlib.Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def spec(path: pathlib.Path, relative_to: pathlib.Path) -> dict:
    return {"path": str(path.relative_to(relative_to)), "sha256": sha256(path)}


def run_node1_script(script: str, args: list[str], timeout: float = 120) -> str:
    """Run a Python script on Node 1 via SSH stdin (needs sudo for AF_PACKET), return stdout."""
    # Deliver script via stdin; sudo -n python3 /dev/stdin reads it from stdin
    remote_cmd = "sudo -n python3 /dev/stdin " + " ".join(str(a) for a in args)
    cmd = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
           "-o", "ConnectTimeout=4", NODE1_HOST, remote_cmd]
    result = subprocess.run(cmd, input=script, capture_output=True, text=True, timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(f"Node 1 script failed: {result.stderr[:500]}")
    return result.stdout.strip()


def detach_xdp():
    """Kill any running lapis_attach and detach XDP from ens18/ens20."""
    # Kill stale lapis_attach
    subprocess.run(["sudo", "-n", "pkill", "-9", "-f", "lapis_attach"],
                   capture_output=True, timeout=5)
    time.sleep(1)
    # Detach XDP
    for iface in (OUTSIDE, INSIDE):
        subprocess.run(["sudo", "-n", "ip", "link", "set", iface, "xdp", "off"],
                       capture_output=True, timeout=5)
    time.sleep(0.5)
    # Verify
    result = subprocess.run(["ip", "link", "show", OUTSIDE], capture_output=True, text=True)
    if "xdp" in result.stdout and "prog/xdp" in result.stdout:
        raise RuntimeError(f"XDP still attached on {OUTSIDE} after detach attempt")
    print("[detach_xdp] XDP detached OK")


def run_arp_traffic_on_node1(mode: str, duration_s: float) -> threading.Thread:
    """
    Launch ARP traffic (benign or spoof) from Node 1 in a background thread.
    mode: 'benign' | 'spoof'
    Returns thread (already started, runs for duration_s).
    """
    if mode == "benign":
        script = ARP_BENIGN_SCRIPT
        args = [NODE1_IFACE, GATEWAY_IP, PEER_IP, PEER_MAC, str(duration_s)]
    else:
        script = ARP_SPOOF_SCRIPT
        args = [NODE1_IFACE, GATEWAY_IP, PEER_IP, str(duration_s)]

    def run():
        try:
            out = run_node1_script(script, args, timeout=duration_s + 30)
            print(f"[node1 {mode}] {out}")
        except Exception as e:
            print(f"[node1 {mode}] WARNING: {e}", file=sys.stderr)

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


def collect_arp_session(
    out_dir: pathlib.Path,
    session_name: str,
    phase_seconds: tuple,
    arm: str = "lapis-r-observer",
    spoof_in_sustain: bool = False,
) -> pathlib.Path:
    """
    Run one ARP collection session using collect_run, with optional ARP spoofing.
    Returns path to session directory.
    """
    sess_dir = out_dir / session_name
    if sess_dir.exists():
        print(f"[{session_name}] Already exists, skipping")
        return sess_dir

    warmup_s, sustain_s, cooldown_s = phase_seconds
    total_s = sum(phase_seconds)
    benign_s = int(sustain_s * BENIGN_FRAC)
    spoof_s  = int(sustain_s * SPOOF_FRAC)

    print(f"[{session_name}] Starting collection: arm={arm}, total={total_s}s, "
          f"benign={benign_s}s, spoof={spoof_s}s (spoof_active={spoof_in_sustain})")

    # Start ARP benign traffic in background (whole session)
    benign_thread = run_arp_traffic_on_node1("benign", float(total_s))

    # Schedule spoof to start after warmup + benign phase
    if spoof_in_sustain:
        spoof_delay = warmup_s + benign_s
        def launch_spoof():
            time.sleep(spoof_delay)
            print(f"[{session_name}] Starting ARP spoof (delay={spoof_delay}s)")
            run_arp_traffic_on_node1("spoof", float(spoof_s))
        spoof_thread = threading.Thread(target=launch_spoof, daemon=True)
        spoof_thread.start()
    else:
        spoof_delay = 0
        spoof_s = 0

    # Run collect_run (synchronous, runs lapis_run + xdpdump for total_s)
    try:
        result = collect_run(
            root=sess_dir,
            build=BUILD,
            xdpdump=XDPDUMP,
            arm=arm,
            phase_seconds=phase_seconds,
            rates={"udp": 1.0, "dns": 1.0, "http": 1.0, "icmp": 1.0, "arp": 20.0},
            capture_enabled=True,
        )
    except Exception as e:
        print(f"[{session_name}] collect_run FAILED: {e}", file=sys.stderr)
        raise

    benign_thread.join(timeout=5)
    print(f"[{session_name}] Collection complete: {sess_dir}")
    return sess_dir


def compute_label_intervals(
    sess_dir: pathlib.Path,
    scope: dict,
    is_holdout: bool = False,
) -> tuple[list[dict], pathlib.Path, dict, pathlib.Path | None]:
    """
    Trim events.jsonl to enclosed windows with >=5.1s prior PCAP context,
    validate the native capture bundle, and compute exact benign (label=0)
    and spoof (label=1) intervals + stimulus.json from ingress.pcap.
    Returns (intervals, events_windowed_path, validated_bundle, stimulus_path).
    """
    import struct
    from ml_lapis.v3.compare_capture_v3 import load_windows, packets
    from eval_suite.v3_capture_evidence import validate_native_bundle

    meta = json.loads((sess_dir / "collection.json").read_text())
    b0, b1 = meta["boundaries"][0], meta["boundaries"][-1]
    ordered, _ = load_windows(sess_dir / "events.jsonl")
    ifaces = [("ens18", scope["outside_if"]), ("ens20", scope["inside_if"])]

    provisional = [k for k in ordered if k[0] >= b0 and k[1] <= b1]
    prov_val = validate_native_bundle(sess_dir, ifaces, provisional[0][0], provisional[-1][1])
    cap_start = max(prov_val["capture"][d]["start_mono_ns"] for d in ("ingress", "reverse"))
    cap_end = min(prov_val["capture"][d]["end_mono_ns"] for d in ("ingress", "reverse"))

    enclosed = [k for k in ordered if k[0] >= max(b0, cap_start + 5_100_000_000) and k[1] <= min(b1, cap_end)]
    if len(enclosed) < 40:
        raise RuntimeError(f"{sess_dir}: too few enclosed windows ({len(enclosed)})")

    win_set = set(enclosed)
    out_lines = []
    for line in (sess_dir / "events.jsonl").read_text().splitlines():
        if not line.strip():
            continue
        ev = json.loads(line)
        if ev.get("ev") == "v3_capture":
            if (ev["start_ns"], ev["end_ns"], ev["epoch"]) in win_set:
                out_lines.append(line)
        else:
            out_lines.append(line)
    events_windowed = sess_dir / "events-windowed.jsonl"
    events_windowed.write_text("\n".join(out_lines) + "\n")

    validated = validate_native_bundle(sess_dir, ifaces, enclosed[0][0], enclosed[-1][1])

    # Find spoof timestamps & unique frame SHA-256s in ingress.pcap
    import socket
    peer_bytes = socket.inet_aton(scope["peer_ip"])
    peer_mac_bytes = bytes.fromhex(scope["peer_mac"].replace(":", ""))
    spoof_times = []
    spoof_frames = set()
    for stamp, direction, frame in packets(sess_dir / "ingress.pcap", 0, 0):
        if len(frame) >= 42 and frame[12:14] == b"\x08\x06":
            _, _, _, _, op = struct.unpack_from("!HHBBH", frame, 14)
            if op == 2 and frame[28:32] == peer_bytes and frame[6:12] != peer_mac_bytes:
                spoof_times.append(stamp)
                spoof_frames.add(hashlib.sha256(frame).hexdigest())

    if not spoof_times:
        raise RuntimeError(f"{sess_dir}: no ARP spoof frames found in ingress.pcap")

    t_spoof_min, t_spoof_max = min(spoof_times), max(spoof_times)
    guard_ns = 200_000_000  # 200 ms guard band around transition
    # Skip enclosed[0] so holdout labels follow a complete replay history epoch
    candidate_start = 1 if is_holdout else 0
    benign_wins = [k for k in enclosed[candidate_start:] if k[1] < t_spoof_min - guard_ns]
    spoof_wins = [k for k in enclosed[candidate_start:] if k[0] > t_spoof_min + guard_ns and k[1] < t_spoof_max - guard_ns]

    if not benign_wins or not spoof_wins:
        raise RuntimeError(f"{sess_dir}: insufficient benign ({len(benign_wins)}) or spoof ({len(spoof_wins)}) windows")

    intervals = [
        {"start_ns": benign_wins[0][0], "end_ns": benign_wins[-1][1], "label": 0},
        {"start_ns": spoof_wins[0][0], "end_ns": spoof_wins[-1][1], "label": 1},
    ]

    stimulus_obj = {
        "campaign": sess_dir.name,
        "direction": "ingress",
        "scope": scope,
        "ingress_sha256": validated["capture"]["ingress"]["sha256"],
        "intervals": [
            {
                "start_ns": spoof_wins[0][0],
                "end_ns": spoof_wins[-1][1],
                "frames": sorted(spoof_frames),
            }
        ],
    }
    stimulus_path = sess_dir / "stimulus.json"
    stimulus_path.write_text(json.dumps(stimulus_obj, indent=2) + "\n")
    return intervals, events_windowed, validated, stimulus_path


def build_session_entry(
    plan_dir: pathlib.Path,
    sess_dir: pathlib.Path,
    split: str,
    campaign: str,
    scope: dict,
    is_holdout: bool = False,
) -> dict:
    """
    Build a session manifest entry for shadow_arp.py train/verify plan.
    Uses files in sess_dir (output of collect_run).
    """
    intervals, events_windowed, validated, stimulus_path = compute_label_intervals(
        sess_dir, scope, is_holdout=is_holdout
    )
    clock_bound_ns = validated["clocks"]["xdp"]["bound_ns"]
    pcap_minus_mono_ns = validated["clocks"]["xdp"]["offset_ns"]

    def pcap_meta(direction: str) -> dict:
        raw = validated["capture"][direction]
        pcap_path = sess_dir / raw["pcap"]
        return {
            "pcap": str(pcap_path.relative_to(plan_dir)),
            "sha256": raw["sha256"],
            "kernel_drops": raw["kernel_drops"],
            "start_mono_ns": raw["start_mono_ns"],
            "end_mono_ns": raw["end_mono_ns"],
        }

    required_files = ["collection.json", "commands.jsonl", "links-active.json",
                       "events.jsonl", "lapis.conf",
                       "ingress.log", "reverse.log", "forwarded.log", "forwarded.pcap"]
    capture_evidence = {
        "directory": str(sess_dir.relative_to(plan_dir)),
        "sha256": {f: sha256(sess_dir / f) for f in required_files if (sess_dir / f).exists()},
    }
    missing = [f for f in required_files if f not in capture_evidence["sha256"]]
    if missing:
        print(f"WARNING: session {campaign} missing capture files: {missing}", file=sys.stderr)

    entry = {
        "campaign": campaign,
        "split": split,
        "events": str(events_windowed.relative_to(plan_dir)),
        "ingress": pcap_meta("ingress"),
        "reverse": pcap_meta("reverse"),
        "pcap_minus_mono_ns": pcap_minus_mono_ns,
        "clock_bound_ns": clock_bound_ns,
        "pre_verdict": {"ingress": True, "reverse": True},
        "labels": intervals,
        "capture_evidence": capture_evidence,
    }
    if stimulus_path is not None:
        entry["stimulus"] = spec(stimulus_path, plan_dir)
    return entry


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=pathlib.Path,
                        default=REPO / "docs/lapis-v3-evaluation/closure-20261130/arp-testbed")
    parser.add_argument("--dry-run", action="store_true", help="Check prereqs only, no collection")
    parser.add_argument("--skip-collect", action="store_true", help="Skip collection, build plan from existing dirs")
    args = parser.parse_args()

    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    plan_dir = out_dir  # sessions are relative to plan dir

    print(f"[collect_arp_testbed] Output: {out_dir}")

    # --- Prereq checks ---
    if not BUILD.exists():
        print(f"ERROR: BUILD dir not found: {BUILD}", file=sys.stderr)
        sys.exit(1)
    if not XDPDUMP.exists():
        print(f"ERROR: xdpdump not found: {XDPDUMP}", file=sys.stderr)
        sys.exit(1)
    # Test SSH to Node 1
    r = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                        "-o", "ConnectTimeout=4", NODE1_HOST, "echo ok"],
                       capture_output=True, text=True, timeout=10)
    if r.stdout.strip() != "ok":
        print(f"ERROR: SSH to Node 1 failed: {r.stderr[:200]}", file=sys.stderr)
        sys.exit(1)
    print("[prereq] SSH to Node 1 OK")
    if args.dry_run:
        print("Dry run complete.")
        return

    # --- Phase 0: Detach any existing XDP ---
    print("[Phase 0] Detaching XDP...")
    detach_xdp()

    warmup_s, sustain_s, cooldown_s = TRAIN_PHASE
    benign_s = int(sustain_s * BENIGN_FRAC)
    spoof_s  = int(sustain_s * SPOOF_FRAC)

    # --- Phase 1: Collect train sessions (provenance=testbed, split=train) ---
    print("[Phase 1] Collecting train sessions...")
    if not args.skip_collect:
        collect_arp_session(out_dir, "train-1", TRAIN_PHASE, arm="lapis-r-observer", spoof_in_sustain=True)
        time.sleep(3)
        collect_arp_session(out_dir, "train-2", TRAIN_PHASE, arm="lapis-r-observer", spoof_in_sustain=True)
        time.sleep(3)

    # --- Phase 2: Collect calibration sessions ---
    print("[Phase 2] Collecting calibration sessions...")
    if not args.skip_collect:
        collect_arp_session(out_dir, "cal-1", CAL_PHASE, arm="lapis-r-observer", spoof_in_sustain=True)
        time.sleep(3)
        collect_arp_session(out_dir, "cal-2", CAL_PHASE, arm="lapis-r-observer", spoof_in_sustain=True)
        time.sleep(3)

    # --- Build train-plan.json ---
    print("[Phase 3] Building train-plan.json...")
    train_sessions = []
    for split, names in [("train", ["train-1", "train-2"]), ("calibration", ["cal-1", "cal-2"])]:
        for name in names:
            sess_dir = out_dir / name
            if not sess_dir.exists():
                raise FileNotFoundError(f"Session dir missing: {sess_dir}")
            entry = build_session_entry(plan_dir, sess_dir, split, name, SCOPE, is_holdout=False)
            train_sessions.append(entry)

    train_plan = {
        "scope": SCOPE,
        "sessions": train_sessions,
        **CUTOFFS,
        "max_calibration_false_alarm": MAX_FALSE_ALARM,
        "provenance": "testbed",
    }
    train_plan_path = out_dir / "train-plan.json"
    train_plan_path.write_text(json.dumps(train_plan, indent=2) + "\n")
    print(f"train-plan.json written: {train_plan_path}")

    # --- Phase 4: shadow_arp.py audit (check support) ---
    print("[Phase 4] Running shadow_arp.py audit...")
    result = subprocess.run(
        [sys.executable, str(REPO / "ml_lapis/v3/shadow_arp.py"), "audit", str(train_plan_path)],
        capture_output=True, text=True, cwd=REPO / "ml_lapis/v3",
    )
    print("AUDIT stdout:", result.stdout[:2000])
    if result.returncode != 0:
        print("AUDIT stderr:", result.stderr[:500], file=sys.stderr)
        raise RuntimeError("shadow_arp.py audit failed")

    # --- Phase 5: shadow_arp.py train ---
    print("[Phase 5] Running shadow_arp.py train...")
    bank_path = out_dir / "bank.json"
    if bank_path.exists():
        bank_path.unlink()
    result = subprocess.run(
        [sys.executable, str(REPO / "ml_lapis/v3/shadow_arp.py"),
         "train", str(train_plan_path), str(bank_path)],
        capture_output=True, text=True, cwd=REPO / "ml_lapis/v3",
    )
    print("TRAIN stdout:", result.stdout[:2000])
    if result.returncode != 0:
        print("TRAIN stderr:", result.stderr[:1000], file=sys.stderr)
        raise RuntimeError("shadow_arp.py train failed")
    if not bank_path.exists():
        raise FileNotFoundError("bank.json not produced by shadow_arp.py train")
    bank_sha = sha256(bank_path)
    print(f"bank.json written: {bank_path} (SHA256={bank_sha[:16]}...)")

    # --- Phase 5b: Rebuild /tmp/lapis-v3-abi12 with frozen V3_SHADOW_JSON ---
    print("[Phase 5b] Rebuilding ABI 12 binaries with frozen V3_SHADOW_JSON...")
    build_res = subprocess.run(
        ["make", "ABI=12", f"OUT={BUILD}", f"V3_SHADOW_JSON={bank_path}", "all"],
        capture_output=True, text=True, cwd=REPO,
    )
    if build_res.returncode != 0:
        print("BUILD stdout:", build_res.stdout[-1000:])
        print("BUILD stderr:", build_res.stderr[-1000:], file=sys.stderr)
        raise RuntimeError("make ABI=12 with V3_SHADOW_JSON failed")
    print(f"Rebuilt {BUILD} with V3_SHADOW_JSON={bank_path}")

    # --- Phase 6: Collect holdout session with --v3-shadow ---
    print("[Phase 6] Collecting holdout session (lapis-v3-shadow)...")
    if not args.skip_collect:
        collect_arp_session(out_dir, "holdout-1", HOLD_PHASE, arm="lapis-v3-shadow", spoof_in_sustain=True)

    # --- Build holdout-plan.json ---
    print("[Phase 7] Building holdout-plan.json...")
    holdout_sessions = []
    for name in ["holdout-1"]:
        sess_dir = out_dir / name
        if not sess_dir.exists():
            raise FileNotFoundError(f"Holdout session dir missing: {sess_dir}")
        entry = build_session_entry(plan_dir, sess_dir, "holdout", name, SCOPE, is_holdout=True)
        holdout_sessions.append(entry)

    holdout_plan = {
        "scope": SCOPE,
        "bank_sha256": bank_sha,
        "sessions": holdout_sessions,
        "provenance": "testbed",
    }
    holdout_plan_path = out_dir / "holdout-plan.json"
    holdout_plan_path.write_text(json.dumps(holdout_plan, indent=2) + "\n")
    print(f"holdout-plan.json written: {holdout_plan_path}")

    # --- Phase 8: shadow_arp.py verify ---
    print("[Phase 8] Running shadow_arp.py verify...")
    parity_path = out_dir / "pilot_parity.json"
    if parity_path.exists():
        parity_path.unlink()
    result = subprocess.run(
        [sys.executable, str(REPO / "ml_lapis/v3/shadow_arp.py"),
         "verify", str(holdout_plan_path), str(bank_path)],
        capture_output=True, text=True, cwd=REPO / "ml_lapis/v3",
    )
    print("VERIFY stdout:", result.stdout[:2000])
    if result.returncode != 0:
        print("VERIFY stderr:", result.stderr[:1000], file=sys.stderr)
        raise RuntimeError("shadow_arp.py verify failed")
    parity_data = json.loads(result.stdout)
    parity_path.write_text(json.dumps(parity_data, indent=2) + "\n")
    print(f"pilot_parity.json written: {parity_path}")
    print(f"  provenance: {parity_data.get('provenance')}")
    print(f"  scored: {parity_data.get('scored')}")

    # --- Phase 9: Update shared ABI 12 daemon/bpf_object SHAs + register bank/parity ---
    print("[Phase 9] Updating ABI 12 binary SHAs & registering bank + parity into plan...")
    plan_path = REPO / "docs/lapis-v3-evaluation/closure-20261130/campaign-600-plan-v2.json"
    plan_data = json.loads(plan_path.read_text())
    daemon_sha = sha256(BUILD / "lapis_run")
    bpf_sha = sha256(BUILD / "lapis.bpf.o")
    for arm_name in ("lapis-r", "lapis-r-observer", "lapis-v3-shadow"):
        arts = plan_data["arms"][arm_name]["artifacts"]
        if "daemon" in arts:
            arts["daemon"]["sha256"] = daemon_sha
        if "bpf_object" in arts:
            arts["bpf_object"]["sha256"] = bpf_sha
    plan_path.write_text(json.dumps(plan_data, indent=2) + "\n")

    result = subprocess.run(
        [sys.executable, str(REPO / "eval_suite/freeze_campaign.py"),
         "--bank", str(bank_path),
         "--pilot-parity", str(parity_path)],
        capture_output=True, text=True, cwd=REPO,
    )
    print(result.stdout)
    if result.returncode != 0:
        print("STDERR:", result.stderr[:500], file=sys.stderr)
        raise RuntimeError("freeze_campaign.py failed")

    # --- Final: --check-freeze ---
    print("[Final] Running --check-freeze...")
    plan_path = REPO / "docs/lapis-v3-evaluation/closure-20261130/campaign-600-plan-v2.json"
    result = subprocess.run(
        [sys.executable, str(REPO / "eval_suite/v3_campaign_evidence.py"),
         "--check-freeze", str(plan_path)],
        capture_output=True, text=True, cwd=REPO,
    )
    print(result.stdout)
    freeze = json.loads(result.stdout)
    if freeze.get("ready"):
        print("\n✅ SUCCESS: --check-freeze returned ready=true")
    else:
        print(f"\n⚠️  Still has blockers: {freeze.get('blockers')}", file=sys.stderr)


if __name__ == "__main__":
    main()

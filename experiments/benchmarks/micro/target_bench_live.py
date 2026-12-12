#!/usr/bin/env python3
"""Sustained multi-source closed-loop benchmark for LAPIS ABI 10 (Host 1-NIC, private namespace).

Supports comparing `demo` and `production` profiles under identical controlled parameters:
  1. Sustained duration crossing `ttl_ver_s` grant expiry and verifying post-TTL re-challenge.
  2. Multi-source independent peers across disjoint /24 subnets (verified steady peers + fresh
     unverified challenge peers) for statistically valid P50/P95/P99 latency and repeated
     `challenge_ok` verification.
  3. Strict separation of generator-sent packets, XDP hook RX counters, XDP verdict breakdown
     (XDP_PASS, XDP_TX, XDP_DROP, XDP_ABORTED, XDP_REDIRECT), and legitimate vs non-legitimate
     mitigation accounting, with full raw RTT/timestamp/BPF snapshot artifact export.
  4. Automated per-run pass/fail gate checks.

Run after `make all` (and optionally `make PROFILE=production all`):
  sudo unshare --mount --net --propagation private python3 tests/target_bench_live.py --mode quick
  sudo unshare --mount --net --propagation private python3 tests/target_bench_live.py --profile production --mode sustained
"""

import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import random
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tests" / "harness"))
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tests" / "live_netns"))
from live_harness import (  # noqa: E402
    BPFTOOL, HOST, IP, PEER, REPO, peer_run, require, run, setup_network, wait_for, wait_for_commit,
)

NSENTER = "/usr/bin/nsenter"
SYSCTL = "/usr/sbin/sysctl"
SERVER_PORT = 19002

CLS_NAMES = ("arp", "icmp", "tcp", "udp", "dns", "none")
WHY_NAMES = (
    "W_PASS_VERIFIED", "W_PASS_BUDGET", "W_PASS_DNS_MATCH", "W_PASS_REVERSE",
    "W_CHALLENGE_TX", "W_CHALLENGE_OK",
    "W_DROP_MALFORMED", "W_DROP_SPOOF", "W_DROP_BOGON", "W_DROP_FLAGS", "W_DROP_ICMPT",
    "W_DROP_FRAG", "W_DROP_BLOCKED", "W_DROP_GUARD", "W_DROP_DNS_UNM",
    "W_DROP_L1", "W_DROP_L2", "W_DROP_L3", "W_DROP_L4",
    "W_TX_CHALLENGE", "W_FAILOPEN_CAS", "W_FAILOPEN_FULL",
    "W_UNSUPPORTED", "W_OUT_OF_SCOPE",
    "W_DROP_PROTO", "W_PASS_FLOW",
    "W_OBS_DNS_INCOMPLETE", "W_PASS_DNS_BUDGET", "W_DROP_IPV6_EXT",
    "W_PASS_MGMT", "W_DROP_MGMT", "W_DROP_TCP_CPS",
    "W_DROP_ML_BLOCK", "W_DROP_ML_PROBATION",
    "W_DROP_ACL",
)
DROP_WHY_NAMES = tuple(w for w in WHY_NAMES if w.startswith("W_DROP_"))

MODE_PRESETS = {
    "sustained": {
        "duration": 120.0,
        "grant_ttl": 30,
        "verified_peers": 24,
        "challenge_peers": 64,
        "baseline_txns_per_peer": 5,
        "flood_pps": 4000,
        "verified_cadence_s": 1.5,
        "challenge_concurrency": 8,
        "challenge_followups": 3,
    },
    "quick": {
        "duration": 35.0,
        "grant_ttl": 10,
        "verified_peers": 12,
        "challenge_peers": 32,
        "baseline_txns_per_peer": 3,
        "flood_pps": 3000,
        "verified_cadence_s": 1.0,
        "challenge_concurrency": 6,
        "challenge_followups": 2,
    },
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    return h.hexdigest()


def resolve_build_dir(profile: str | None, build_dir: Path | None) -> Path:
    if build_dir is not None:
        return build_dir.resolve()
    if profile == "demo":
        return (REPO / "build").resolve()
    if profile == "production":
        return (REPO / "build-production").resolve()
    return (REPO / os.environ.get("LAPIS_TEST_OUT", "build")).resolve()


def generate_peer_ips(verified_peers: int, challenge_peers: int) -> tuple[list[str], list[str]]:
    """Assign each simulated peer its own /24 inside 198.20/16 or 198.21/16 to avoid L2 /24 contention."""
    if verified_peers > 1000 or challenge_peers > 1000:
        raise ValueError("peer count must be <= 1000 per group")
    verified_ips = [f"198.20.{10 + (i % 200)}.{10 + (i // 200)}" for i in range(verified_peers)]
    challenge_ips = [f"198.21.{10 + (i % 200)}.{10 + (i // 200)}" for i in range(challenge_peers)]
    return verified_ips, challenge_ips


def _call(sock: Path, command: str) -> str:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(5)
        client.connect(str(sock))
        client.sendall((command + "\n").encode())
        client.shutdown(socket.SHUT_WR)
        with client.makefile("r") as reply:
            return reply.read().strip()


def percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    s = sorted(values)
    k = (len(s) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return round(float(s[int(k)]), 3)
    return round(float(s[f] * (c - k) + s[c] * (k - f)), 3)


def compute_latency_stats(rtts: list[float]) -> dict:
    if not rtts:
        return {
            "count": 0,
            "mean_ms": None,
            "sd_ms": None,
            "min_ms": None,
            "p50_ms": None,
            "p95_ms": None,
            "p99_ms": None,
            "max_ms": None,
        }
    mean_v = sum(rtts) / len(rtts)
    sd_v = math.sqrt(sum((x - mean_v) ** 2 for x in rtts) / (len(rtts) - 1)) if len(rtts) >= 2 else 0.0
    return {
        "count": len(rtts),
        "mean_ms": round(mean_v, 3),
        "sd_ms": round(sd_v, 3),
        "min_ms": round(min(rtts), 3),
        "p50_ms": percentile(rtts, 50.0),
        "p95_ms": percentile(rtts, 95.0),
        "p99_ms": percentile(rtts, 99.0),
        "max_ms": round(max(rtts), 3),
    }


def _hex_bytes_to_bytes(val) -> bytes:
    if isinstance(val, (list, tuple)):
        return bytes(int(str(x), 16) for x in val)
    if isinstance(val, str):
        return bytes.fromhex(val.replace("0x", "").replace(" ", ""))
    raise ValueError(f"unexpected hex payload: {val!r}")


def _decode_u32(raw_key) -> int:
    if isinstance(raw_key, int):
        return raw_key
    b = _hex_bytes_to_bytes(raw_key)
    return int.from_bytes(b[:4], sys.byteorder)


def _decode_u64(raw_val) -> int:
    if isinstance(raw_val, int):
        return raw_val
    b = _hex_bytes_to_bytes(raw_val)
    return int.from_bytes(b[:8], sys.byteorder)


def parse_verdict_dump(dump_obj) -> dict[str, int]:
    """Parse `bpftool -j map dump` output of `verdict_cnt` PERCPU_ARRAY."""
    totals = {0: 0, 1: 0, 2: 0, 3: 0, 4: 0}
    if not isinstance(dump_obj, list):
        return {"rx": 0, "aborted": 0, "drop": 0, "pass": 0, "tx": 0, "redirect": 0}
    for row in dump_obj:
        if not isinstance(row, dict):
            continue
        fmt = row.get("formatted") if isinstance(row.get("formatted"), dict) else {}
        key_raw = fmt.get("key", row.get("key"))
        if key_raw is None:
            continue
        k = _decode_u32(key_raw)
        if k not in totals:
            continue
        values = fmt.get("values", row.get("values"))
        if isinstance(values, list):
            for cpu_ent in values:
                if isinstance(cpu_ent, dict) and "value" in cpu_ent:
                    totals[k] += _decode_u64(cpu_ent["value"])
        elif "value" in fmt or "value" in row:
            totals[k] += _decode_u64(fmt.get("value", row.get("value")))
    return {
        "rx": sum(totals.values()),
        "aborted": totals[0],
        "drop": totals[1],
        "pass": totals[2],
        "tx": totals[3],
        "redirect": totals[4],
    }


def parse_why_lookup(lookup_obj) -> dict[str, dict[str, int]]:
    """Parse `bpftool -j map lookup` output of `why_cnt` PERCPU_ARRAY (key 0)."""
    out = {cls_name: {} for cls_name in CLS_NAMES}
    if not isinstance(lookup_obj, dict):
        return out
    fmt = lookup_obj.get("formatted") if isinstance(lookup_obj.get("formatted"), dict) else {}
    values = fmt.get("values", lookup_obj.get("values"))
    if not isinstance(values, list):
        return out
    n_slots = len(CLS_NAMES) * len(WHY_NAMES)
    acc = [0] * n_slots
    for cpu_ent in values:
        if not isinstance(cpu_ent, dict):
            continue
        v = cpu_ent.get("value")
        if isinstance(v, dict) and isinstance(v.get("c"), list):
            arr = v["c"]
            for idx in range(min(n_slots, len(arr))):
                acc[idx] += int(arr[idx])
        elif isinstance(v, list):
            if v and isinstance(v[0], int):
                for idx in range(min(n_slots, len(v))):
                    acc[idx] += int(v[idx])
            else:
                raw = _hex_bytes_to_bytes(v)
                count = min(n_slots, len(raw) // 8)
                unpacked = struct.unpack(f"<{count}Q", raw[:count * 8])
                for idx in range(count):
                    acc[idx] += unpacked[idx]
    for c_idx, cls_name in enumerate(CLS_NAMES):
        base = c_idx * len(WHY_NAMES)
        for w_idx, why_name in enumerate(WHY_NAMES):
            val = acc[base + w_idx]
            if val:
                out[cls_name][why_name] = val
    return out


def parse_verified_dump(dump_obj, dst_ip: str = HOST, dport: int = SERVER_PORT) -> dict[str, int]:
    """Parse `bpftool -j map dump` of `verified` LRU_HASH into `{src_ip: exp_ns}` for TCP dst_ip:dport."""
    grants: dict[str, int] = {}
    if not isinstance(dump_obj, list):
        return grants
    dst_be_u32 = struct.unpack("=I", socket.inet_aton(dst_ip))[0]
    for row in dump_obj:
        if not isinstance(row, dict):
            continue
        fmt = row.get("formatted") if isinstance(row.get("formatted"), dict) else {}
        key_obj = fmt.get("key", row.get("key"))
        val_obj = fmt.get("value", row.get("value"))
        if key_obj is None or val_obj is None:
            continue
        if isinstance(key_obj, dict):
            skey_id = int(key_obj.get("id", 0))
            cls = int(key_obj.get("cls", -1))
            pad = int(key_obj.get("pad", 0))
        else:
            raw_k = _hex_bytes_to_bytes(key_obj)
            if len(raw_k) < 16:
                continue
            skey_id, cls, pad = struct.unpack("<QII", raw_k[:16])
        if cls != 2 or pad != dport:
            continue
        row_dst = (skey_id >> 32) & 0xFFFFFFFF
        if row_dst != dst_be_u32:
            continue
        src_u32 = skey_id & 0xFFFFFFFF
        src_ip = socket.inet_ntoa(struct.pack("=I", src_u32))
        if isinstance(val_obj, dict):
            exp_ns = int(val_obj.get("exp_ns", 0))
        else:
            raw_v = _hex_bytes_to_bytes(val_obj)
            if len(raw_v) < 8:
                continue
            exp_ns = struct.unpack("<Q", raw_v[:8])[0]
        if exp_ns > 0:
            grants[src_ip] = exp_ns
    return grants


def _bpftool_json(*args) -> object:
    proc = subprocess.run([BPFTOOL, "-j", *map(str, args)], capture_output=True, text=True, timeout=10)
    if proc.returncode != 0:
        raise RuntimeError(f"bpftool {' '.join(map(str, args))} failed: {proc.stderr.strip()}")
    return json.loads(proc.stdout)


def _read_netdev_stats(iface: str, peer_proc: subprocess.Popen | None = None) -> dict[str, int]:
    if peer_proc is None:
        raw = run(IP, "-s", "-j", "link", "show", "dev", iface)
    else:
        raw = peer_run(peer_proc, IP, "-s", "-j", "link", "show", "dev", iface)
    info = json.loads(raw)[0]
    st = info.get("stats64") or info.get("stats") or {}
    rx = st.get("rx") or {}
    tx = st.get("tx") or {}
    return {
        "rx_packets": int(rx.get("packets", 0)),
        "tx_packets": int(tx.get("packets", 0)),
        "rx_dropped": int(rx.get("dropped", 0)),
        "tx_dropped": int(tx.get("dropped", 0)),
    }


def snapshot_bpf_state(pins: Path, peer_proc: subprocess.Popen, sock: Path, label: str) -> dict:
    verdict = parse_verdict_dump(_bpftool_json("map", "dump", "pinned", pins / "maps/verdict_stats"))
    why = parse_why_lookup(_bpftool_json("map", "lookup", "pinned", pins / "maps/why_cnt",
                                         "key", "hex", "00", "00", "00", "00"))
    verified = parse_verified_dump(_bpftool_json("map", "dump", "pinned", pins / "maps/verified"))
    chal_dump = _bpftool_json("map", "dump", "pinned", pins / "maps/chal_verified")
    chal_count = len(chal_dump) if isinstance(chal_dump, list) else 0
    laphost_stats = _read_netdev_stats("laphost")
    lappeer_stats = _read_netdev_stats("lappeer", peer_proc=peer_proc)
    mode_reply = _call(sock, "GET mode")
    return {
        "label": label,
        "ts_utc": utc_now_iso(),
        "mono_s": round(time.monotonic(), 6),
        "verdict_cnt": verdict,
        "why_cnt": why,
        "verified_grants": verified,
        "verified_count": len(verified),
        "chal_verified_count": chal_count,
        "laphost_stats": laphost_stats,
        "lappeer_stats": lappeer_stats,
        "mode_reply": mode_reply,
    }


def diff_bpf_snapshots(before: dict, after: dict) -> dict:
    verdict_delta = {
        k: max(0, int(after["verdict_cnt"].get(k, 0)) - int(before["verdict_cnt"].get(k, 0)))
        for k in ("rx", "aborted", "drop", "pass", "tx", "redirect")
    }
    why_delta: dict[str, dict[str, int]] = {}
    for cls_name in CLS_NAMES:
        b_cls = (before.get("why_cnt") or {}).get(cls_name, {})
        a_cls = (after.get("why_cnt") or {}).get(cls_name, {})
        d_cls = {}
        for why_name in set(b_cls) | set(a_cls):
            delta = max(0, int(a_cls.get(why_name, 0)) - int(b_cls.get(why_name, 0)))
            if delta:
                d_cls[why_name] = delta
        why_delta[cls_name] = d_cls

    laphost_delta = {
        k: max(0, int(after["laphost_stats"].get(k, 0)) - int(before["laphost_stats"].get(k, 0)))
        for k in ("rx_packets", "tx_packets", "rx_dropped", "tx_dropped")
    }
    lappeer_delta = {
        k: max(0, int(after["lappeer_stats"].get(k, 0)) - int(before["lappeer_stats"].get(k, 0)))
        for k in ("rx_packets", "tx_packets", "rx_dropped", "tx_dropped")
    }
    return {
        "from_label": before.get("label"),
        "to_label": after.get("label"),
        "elapsed_s": round(float(after.get("mono_s", 0.0)) - float(before.get("mono_s", 0.0)), 3),
        "verdict_delta": verdict_delta,
        "why_delta": why_delta,
        "laphost_delta": laphost_delta,
        "lappeer_delta": lappeer_delta,
    }


def why_get(why_map: dict, cls_name: str, why_name: str) -> int:
    return int((why_map.get(cls_name) or {}).get(why_name, 0))


def _summarize_txn_group(rows: list[dict], *, mark_false_drop: bool = False) -> dict:
    attempted = len(rows)
    ok_rows = [r for r in rows if r.get("ok")]
    failed = attempted - len(ok_rows)
    rtts = [float(r["rtt_ms"]) for r in ok_rows if r.get("rtt_ms") is not None]
    sr_pct = round(100.0 * len(ok_rows) / attempted, 4) if attempted else 0.0
    out = {
        "attempted": attempted,
        "succeeded": len(ok_rows),
        "failed": failed,
        "success_pct": sr_pct,
        "latency_ms": compute_latency_stats(rtts),
        "errors_sample": [
            {"src_ip": r.get("src_ip"), "tx_class": r.get("tx_class"), "error": r.get("error")}
            for r in rows if not r.get("ok")
        ][:10],
    }
    if mark_false_drop:
        out["false_drop_pct"] = round(100.0 * failed / attempted, 4) if attempted else 0.0
    return out


def build_separated_metrics(
    attack_gen_stats: dict,
    diff_baseline: dict,
    diff_attack: dict,
    legit_rows: list[dict],
    echo_stats: dict | None = None,
) -> dict:
    """Strictly separate generator sent, XDP hook RX, verdict breakdown, non-legit mitigation, and legit traffic."""
    atk_why = diff_attack["why_delta"]
    base_why = diff_baseline["why_delta"]
    atk_v = diff_attack["verdict_delta"]
    base_v = diff_baseline["verdict_delta"]

    attack_pkts_sent = int(attack_gen_stats.get("attack_pkts_sent", 0))
    hh_syns_sent = int(attack_gen_stats.get("hh_syns_sent", 0))
    rot_syns_sent = int(attack_gen_stats.get("rot_syns_sent", 0))

    lappeer_tx_attack = int(diff_attack["lappeer_delta"].get("tx_packets", 0))
    lappeer_tx_baseline = int(diff_baseline["lappeer_delta"].get("tx_packets", 0))
    legit_pkts_sent_attack_est = max(0, lappeer_tx_attack - attack_pkts_sent)
    attack_xdp_rx = int(atk_v.get("rx", 0))
    attack_pkts_arrived_xdp_est = max(0, attack_xdp_rx - legit_pkts_sent_attack_est)

    # Breakdown of XDP_DROP: policy drops (W_DROP_*) vs legitimate challenge-proof RST absorbed (W_CHALLENGE_OK)
    def _drop_accounting(verdict_d: dict, why_d: dict) -> dict:
        policy_by_reason: dict[str, int] = {}
        policy_total = 0
        for cls_name in CLS_NAMES:
            for w_name in DROP_WHY_NAMES:
                val = why_get(why_d, cls_name, w_name)
                if val:
                    key = f"{cls_name}.{w_name}"
                    policy_by_reason[key] = val
                    policy_total += val
        chal_rst_absorbed = why_get(why_d, "tcp", "W_CHALLENGE_OK")
        xdp_drop = int(verdict_d.get("drop", 0))
        return {
            "xdp_drop_total": xdp_drop,
            "policy_drops_total": policy_total,
            "challenge_rst_absorbed": chal_rst_absorbed,
            "accounting_gap": xdp_drop - (policy_total + chal_rst_absorbed),
            "policy_drops_by_reason": policy_by_reason,
        }

    atk_drop_acct = _drop_accounting(atk_v, atk_why)
    base_drop_acct = _drop_accounting(base_v, base_why)

    # Legitimate rows split by phase & class (never mixed into attack mitigation numerator/denominator)
    baseline_rows = [r for r in legit_rows if r.get("phase") == "baseline"]
    attack_rows = [r for r in legit_rows if r.get("phase") == "attack"]
    verified_steady_rows = [r for r in attack_rows if r.get("tx_class") == "verified_steady"]
    initial_chal_rows = [r for r in attack_rows if r.get("tx_class") == "initial_challenge"]
    rechallenge_rows = [r for r in attack_rows if r.get("tx_class") == "rechallenge_post_ttl"]

    legit_chal_attempts = len(initial_chal_rows) + len(rechallenge_rows)
    total_chal_tx = why_get(atk_why, "tcp", "W_CHALLENGE_TX")
    total_chal_ok = why_get(atk_why, "tcp", "W_CHALLENGE_OK")
    attack_challenges_tx_est = max(0, total_chal_tx - legit_chal_attempts)

    policy_drops = atk_drop_acct["policy_drops_total"]
    attack_mitigated_pkts = policy_drops + attack_challenges_tx_est
    denom = attack_pkts_arrived_xdp_est if attack_pkts_arrived_xdp_est > 0 else attack_pkts_sent
    raw_mit_pct = (100.0 * attack_mitigated_pkts / denom) if denom > 0 else 0.0
    raw_drop_pct = (100.0 * policy_drops / denom) if denom > 0 else 0.0

    accepted_by_group = (echo_stats or {}).get("accepted_by_group") or {}
    attack_app_conns = int(accepted_by_group.get("attack_subnet", 0))

    total_v = {
        k: int(base_v.get(k, 0)) + int(atk_v.get(k, 0))
        for k in ("rx", "aborted", "drop", "pass", "tx", "redirect")
    }

    return {
        "generator_sent": {
            "baseline_lappeer_tx_packets": lappeer_tx_baseline,
            "attack_phase_lappeer_tx_packets": lappeer_tx_attack,
            "attack_pkts_sent": attack_pkts_sent,
            "attack_hh_syns_sent": hh_syns_sent,
            "attack_rot_syns_sent": rot_syns_sent,
            "legit_pkts_sent_attack_est": legit_pkts_sent_attack_est,
            "legit_txns_baseline_attempted": len(baseline_rows),
            "legit_txns_attack_attempted": len(attack_rows),
        },
        "xdp_hook_received": {
            "baseline_xdp_rx": int(base_v.get("rx", 0)),
            "attack_xdp_rx": attack_xdp_rx,
            "total_xdp_rx": int(total_v["rx"]),
            "attack_pkts_arrived_xdp_est": attack_pkts_arrived_xdp_est,
            "laphost_rx_packets_baseline": int(diff_baseline["laphost_delta"].get("rx_packets", 0)),
            "laphost_rx_packets_attack": int(diff_attack["laphost_delta"].get("rx_packets", 0)),
        },
        "xdp_verdict_breakdown": {
            "baseline_phase": {
                **base_v,
                "drop_accounting": base_drop_acct,
                "why_cnt": base_why,
            },
            "attack_phase": {
                **atk_v,
                "drop_accounting": atk_drop_acct,
                "why_cnt": atk_why,
            },
            "total": total_v,
        },
        "non_legit_mitigation": {
            "denominator_pkts": denom,
            "policy_drops": policy_drops,
            "blocked_hh_drops": why_get(atk_why, "tcp", "W_DROP_BLOCKED"),
            "challenge_tx_total": total_chal_tx,
            "legit_challenge_attempts_excluded": legit_chal_attempts,
            "attack_challenges_tx_est": attack_challenges_tx_est,
            "attack_mitigated_pkts": attack_mitigated_pkts,
            "attack_mitigation_ratio_pct": round(min(100.0, raw_mit_pct), 4),
            "attack_mitigation_ratio_unclipped_pct": round(raw_mit_pct, 4),
            "attack_drop_only_ratio_pct": round(min(100.0, raw_drop_pct), 4),
            "attack_unverified_budget_pass": why_get(atk_why, "tcp", "W_PASS_BUDGET"),
            "attack_app_connections_admitted": attack_app_conns,
            "note": (
                "Legitimate challenge RST proofs (W_CHALLENGE_OK) return XDP_DROP by design and are "
                "excluded from policy_drops; legitimate challenge SYNs are excluded from attack_challenges_tx_est."
            ),
        },
        "legit_traffic": {
            "baseline": _summarize_txn_group(baseline_rows, mark_false_drop=True),
            "attack_verified_steady": _summarize_txn_group(verified_steady_rows, mark_false_drop=True),
            "attack_fresh_challenge": _summarize_txn_group(initial_chal_rows),
            "attack_rechallenge_post_ttl": _summarize_txn_group(rechallenge_rows),
            "attack_overall_legit": _summarize_txn_group(attack_rows),
            "all_legit_combined": _summarize_txn_group(legit_rows),
            "echo_server_stats": echo_stats or {},
        },
        "challenge_counters": {
            "baseline_challenge_tx": why_get(base_why, "tcp", "W_CHALLENGE_TX"),
            "baseline_challenge_ok": why_get(base_why, "tcp", "W_CHALLENGE_OK"),
            "attack_challenge_tx": total_chal_tx,
            "attack_challenge_ok": total_chal_ok,
            "attack_pass_verified": why_get(atk_why, "tcp", "W_PASS_VERIFIED"),
            "attack_pass_flow": why_get(atk_why, "tcp", "W_PASS_FLOW"),
            "attack_pass_budget": why_get(atk_why, "tcp", "W_PASS_BUDGET"),
        },
    }


def build_rechallenge_proof(
    verified_ips: list[str],
    challenge_ips: list[str],
    exp_ns_history: dict[str, list[int]],
    legit_rows: list[dict],
    grant_ttl: int,
    challenge_ok_total: int,
) -> dict:
    """Correlate BPF `verified` map `exp_ns` renewals with client-observed post-TTL re-challenge transactions."""
    per_peer = {}
    peers_with_bpf_renewal = 0
    total_bpf_renewals = 0
    for ip in verified_ips + challenge_ips:
        exps = sorted(set(exp_ns_history.get(ip, [])))
        renewals = max(0, len(exps) - 1)
        if renewals > 0:
            peers_with_bpf_renewal += 1
            total_bpf_renewals += renewals
        rechal_txns = [
            r for r in legit_rows
            if r.get("src_ip") == ip and r.get("tx_class") == "rechallenge_post_ttl"
        ]
        per_peer[ip] = {
            "group": "verified" if ip in verified_ips else "challenge",
            "observed_exp_ns": exps,
            "bpf_grant_renewals": renewals,
            "max_exp_advance_s": round((exps[-1] - exps[0]) / 1e9, 3) if len(exps) >= 2 else 0.0,
            "client_rechallenge_txns": len(rechal_txns),
            "client_rechallenge_ok": sum(1 for r in rechal_txns if r.get("ok")),
        }

    rechal_all = [r for r in legit_rows if r.get("tx_class") == "rechallenge_post_ttl"]
    rechal_ok = [r for r in rechal_all if r.get("ok")]
    unique_rechal_peers = len({r.get("src_ip") for r in rechal_ok})
    initial_peers_cnt = len({
        r.get("src_ip") for r in legit_rows
        if r.get("tx_class") == "initial_challenge" and r.get("ok")
    })
    return {
        "grant_ttl_s": grant_ttl,
        "verified_peers_count": len(verified_ips),
        "challenge_peers_count": len(challenge_ips),
        "peers_with_bpf_grant_renewal": peers_with_bpf_renewal,
        "total_bpf_grant_renewals": total_bpf_renewals,
        "client_rechallenge_txns_attempted": len(rechal_all),
        "client_rechallenge_txns_succeeded": len(rechal_ok),
        "unique_peers_client_rechallenged": unique_rechal_peers,
        "challenge_ok_total": challenge_ok_total,
        "initial_challenge_peers_succeeded": initial_peers_cnt,
        "challenge_ok_above_initial_peers": max(0, challenge_ok_total - initial_peers_cnt),
        "per_peer": per_peer,
    }


def evaluate_run_gates(summary: dict, thresholds: dict) -> dict:
    """Evaluate automatic LULUS/GAGAL gates for a single benchmark run."""
    metrics = summary["metrics"]
    legit = metrics["legit_traffic"]
    non_legit = metrics["non_legit_mitigation"]
    rechal = summary["rechallenge_proof"]
    verdict_atk = metrics["xdp_verdict_breakdown"]["attack_phase"]

    legit_overall_sr = float(legit["all_legit_combined"]["success_pct"])
    verified_false_drop = float(legit["attack_verified_steady"]["false_drop_pct"])
    verified_p99 = legit["attack_verified_steady"]["latency_ms"]["p99_ms"]
    attack_mit_pct = float(non_legit["attack_mitigation_ratio_pct"])
    attack_app_conns = int(non_legit["attack_app_connections_admitted"])
    aborted = int(verdict_atk.get("aborted", 0))
    drop_gap = abs(int(verdict_atk["drop_accounting"]["accounting_gap"]))
    min_rechal_peers = max(1, int(math.ceil(
        float(thresholds["min_rechallenge_ratio"]) * max(1, int(rechal["verified_peers_count"]))
    )))

    gates = [
        {
            "name": "legit_overall_success_rate",
            "actual": legit_overall_sr,
            "threshold": f">= {thresholds['min_legit_sr_pct']}%",
            "passed": legit_overall_sr >= float(thresholds["min_legit_sr_pct"]),
        },
        {
            "name": "verified_peer_false_drop",
            "actual": verified_false_drop,
            "threshold": f"<= {thresholds['max_verified_false_drop_pct']}%",
            "passed": verified_false_drop <= float(thresholds["max_verified_false_drop_pct"]),
        },
        {
            "name": "verified_peer_p99_ms",
            "actual": verified_p99,
            "threshold": f"<= {thresholds['max_verified_p99_ms']} ms",
            "passed": verified_p99 is not None and float(verified_p99) <= float(thresholds["max_verified_p99_ms"]),
        },
        {
            "name": "grant_expiry_bpf_rechallenge_proven",
            "actual": rechal["peers_with_bpf_grant_renewal"],
            "threshold": f">= {min_rechal_peers} peers (and challenge_ok_above_initial > 0)",
            "passed": (
                rechal["peers_with_bpf_grant_renewal"] >= min_rechal_peers
                and rechal["client_rechallenge_txns_succeeded"] >= min_rechal_peers
                and rechal["challenge_ok_above_initial_peers"] > 0
            ),
        },
        {
            "name": "fresh_challenge_peers_verified",
            "actual": rechal["initial_challenge_peers_succeeded"],
            "threshold": f"== {rechal['challenge_peers_count']}",
            "passed": rechal["initial_challenge_peers_succeeded"] == rechal["challenge_peers_count"],
        },
        {
            "name": "attack_mitigation_ratio",
            "actual": attack_mit_pct,
            "threshold": f">= {thresholds['min_attack_mitigation_pct']}%",
            "passed": attack_mit_pct >= float(thresholds["min_attack_mitigation_pct"]),
        },
        {
            "name": "attack_app_connections_admitted",
            "actual": attack_app_conns,
            "threshold": f"<= {thresholds['max_attack_app_conns']}",
            "passed": attack_app_conns <= int(thresholds["max_attack_app_conns"]),
        },
        {
            "name": "xdp_no_aborted_and_exact_drop_accounting",
            "actual": {"aborted": aborted, "drop_accounting_gap": drop_gap},
            "threshold": "aborted == 0 and drop_accounting_gap == 0",
            "passed": aborted == 0 and drop_gap == 0,
        },
    ]
    all_ok = all(g["passed"] for g in gates)
    return {
        "status": "LULUS" if all_ok else "GAGAL",
        "passed": all_ok,
        "gates": gates,
    }


def _configure_multi_source_routing(peer_proc: subprocess.Popen):
    for subnet in ("198.20.0.0/16", "198.21.0.0/16"):
        run(IP, "route", "replace", subnet, "via", PEER, "dev", "laphost")
        peer_run(peer_proc, IP, "route", "replace", "local", subnet, "dev", "lappeer")
    for key, val in (
        ("net.ipv4.conf.all.rp_filter", "0"),
        ("net.ipv4.conf.default.rp_filter", "0"),
        ("net.ipv4.conf.lappeer.rp_filter", "0"),
        ("net.ipv4.tcp_tw_reuse", "1"),
        ("net.ipv4.ip_local_port_range", "10000 65000"),
    ):
        peer_run(peer_proc, SYSCTL, "-w", f"{key}={val}")


def _start_echo_server(stats_path: Path) -> subprocess.Popen:
    srv_code = f"""
import json, selectors, signal, socket
from pathlib import Path

HOST = {HOST!r}
PORT = {SERVER_PORT}
STATS_PATH = Path({str(stats_path)!r})

def classify_src(ip):
    if ip.startswith("198.20."):
        return "verified_subnet"
    if ip.startswith("198.21."):
        return "challenge_subnet"
    if ip.startswith("45.33."):
        return "attack_subnet"
    return "other"

accepted = {{"verified_subnet": 0, "challenge_subnet": 0, "attack_subnet": 0, "other": 0}}
echoed = {{"verified_subnet": 0, "challenge_subnet": 0, "attack_subnet": 0, "other": 0}}
errors = 0
running = True

def stop_handler(_signum, _frame):
    global running
    running = False

signal.signal(signal.SIGTERM, stop_handler)
signal.signal(signal.SIGINT, stop_handler)

sel = selectors.DefaultSelector()
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.setblocking(False)
srv.bind((HOST, PORT))
srv.listen(1024)
sel.register(srv, selectors.EVENT_READ, data=None)
print("ready", flush=True)

def close_conn(conn):
    try:
        sel.unregister(conn)
    except Exception:
        pass
    try:
        conn.close()
    except Exception:
        pass

while running:
    events = sel.select(timeout=0.2)
    for key, _ in events:
        if key.data is None:
            while True:
                try:
                    conn, addr = srv.accept()
                except BlockingIOError:
                    break
                except OSError:
                    break
                conn.setblocking(False)
                grp = classify_src(addr[0])
                accepted[grp] += 1
                sel.register(conn, selectors.EVENT_READ, data=grp)
        else:
            conn = key.fileobj
            grp = key.data
            try:
                data = conn.recv(4096)
                if not data:
                    close_conn(conn)
                else:
                    conn.sendall(data)
                    echoed[grp] += 1
            except OSError:
                errors += 1
                close_conn(conn)

for key in list(sel.get_map().values()):
    try:
        key.fileobj.close()
    except Exception:
        pass
sel.close()

tmp = STATS_PATH.with_suffix(".tmp")
tmp.write_text(json.dumps({{
    "accepted_by_group": accepted,
    "echoed_by_group": echoed,
    "errors": errors,
}}, indent=2))
tmp.replace(STATS_PATH)
"""
    srv = subprocess.Popen(["/usr/bin/python3", "-c", srv_code], stdout=subprocess.PIPE, text=True)
    require(srv.stdout.readline().strip() == "ready", "echo server failed to start")
    return srv


def _run_baseline_workload(
    peer_proc: subprocess.Popen,
    verified_ips: list[str],
    txns_per_peer: int,
    out_jsonl: Path,
) -> list[dict]:
    cli_code = f"""
from datetime import datetime, timezone
import json, socket, time
from pathlib import Path

VERIFIED_IPS = {verified_ips!r}
TXNS_PER_PEER = {txns_per_peer}
HOST = {HOST!r}
PORT = {SERVER_PORT}
OUT_PATH = Path({str(out_jsonl)!r})

rows = []
seq = 0
for round_idx in range(TXNS_PER_PEER):
    for ip in VERIFIED_IPS:
        seq += 1
        ts_start = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        m0 = time.monotonic()
        ok = False
        err = ""
        rtt_ms = None
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3.0)
        try:
            s.bind((ip, 0))
            s.connect((HOST, PORT))
            msg = f"base-{{seq:06d}}".encode()
            s.sendall(msg)
            recvd = s.recv(64)
            m1 = time.monotonic()
            ts_end = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
            if recvd == msg:
                ok = True
                rtt_ms = round((m1 - m0) * 1000.0, 3)
            else:
                err = "echo_mismatch"
        except Exception as exc:
            m1 = time.monotonic()
            ts_end = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
            err = str(exc)
        finally:
            s.close()
        rows.append({{
            "run_seq": seq,
            "phase": "baseline",
            "peer_group": "verified",
            "tx_class": "baseline_verified",
            "src_ip": ip,
            "grant_cycle": 1,
            "ts_start_utc": ts_start,
            "ts_end_utc": ts_end,
            "mono_start_s": round(m0, 6),
            "mono_end_s": round(m1, 6),
            "rtt_ms": rtt_ms,
            "ok": ok,
            "error": err,
        }})
OUT_PATH.write_text("\\n".join(json.dumps(r) for r in rows) + ("\\n" if rows else ""))
print(json.dumps({{"count": len(rows), "ok": sum(1 for r in rows if r["ok"])}}), flush=True)
"""
    subprocess.run(
        [NSENTER, f"--net=/proc/{peer_proc.pid}/ns/net", "--", "/usr/bin/python3", "-c", cli_code],
        capture_output=True, text=True, check=True, timeout=max(60, len(verified_ips) * txns_per_peer),
    )
    return [json.loads(line) for line in out_jsonl.read_text().splitlines() if line.strip()]


def _start_syn_flood_worker(peer_proc: subprocess.Popen, duration_s: float, flood_pps: int, seed: int) -> subprocess.Popen:
    """Send deterministic raw spoofed-source SYN flood (30% 5 heavy-hitter IPs + 70% rotating IPs)."""
    flood_code = f"""
from datetime import datetime, timezone
import random, signal, socket, struct, time

def csum(b):
    if len(b) & 1:
        b += b"\\x00"
    s = sum(struct.unpack("!" + "H" * (len(b) // 2), b))
    s = (s >> 16) + (s & 0xffff)
    s += s >> 16
    return (~s) & 0xffff

running = True
def stop_handler(_signum, _frame):
    global running
    running = False

signal.signal(signal.SIGTERM, stop_handler)
signal.signal(signal.SIGINT, stop_handler)

rng = random.Random({seed})
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
dst = socket.inet_aton({HOST!r})
hh_ips = [struct.pack("!BBBB", 45, 33, 0, i) for i in range(1, 6)]

target_pps = {flood_pps}
ts_start = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
t0 = time.monotonic()
end = t0 + {duration_s}
sent = 0
hh_sent = 0
rot_sent = 0

while running and time.monotonic() < end:
    for _ in range(50):
        if not running or time.monotonic() >= end:
            break
        if (sent % 10) < 3:
            src = hh_ips[sent % len(hh_ips)]
            hh_sent += 1
        else:
            src = struct.pack("!BBBB", 45, 33, rng.randint(1, 254), rng.randint(1, 250))
            rot_sent += 1
        sport = 10000 + ((sent * 7 + rng.randint(0, 31)) % 50000)
        seq_no = (1000 + sent) & 0xffffffff
        tcp_no_csum = struct.pack("!HHIIBBHHH", sport, {SERVER_PORT}, seq_no, 0, 5 << 4, 0x02, 65535, 0, 0)
        pseudo = src + dst + struct.pack("!BBH", 0, 6, len(tcp_no_csum))
        t_csum = csum(pseudo + tcp_no_csum)
        tcp = struct.pack("!HHIIBBHHH", sport, {SERVER_PORT}, seq_no, 0, 5 << 4, 0x02, 65535, t_csum, 0)
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), sent & 0xffff, 0x4000, 64, 6, 0, src, dst)
        try:
            s.sendto(ip + tcp, ({HOST!r}, 0))
            sent += 1
        except OSError:
            pass
    if target_pps > 0:
        expected_elapsed = sent / float(target_pps)
        actual_elapsed = time.monotonic() - t0
        if expected_elapsed > actual_elapsed:
            time.sleep(min(0.05, expected_elapsed - actual_elapsed))

t1 = time.monotonic()
ts_end = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
s.close()
dur = max(1e-6, t1 - t0)
import json
print(json.dumps({{
    "attack_pkts_sent": sent,
    "hh_syns_sent": hh_sent,
    "rot_syns_sent": rot_sent,
    "duration_s": round(dur, 3),
    "achieved_pps": round(sent / dur, 2),
    "ts_start_utc": ts_start,
    "ts_end_utc": ts_end,
    "mono_start_s": round(t0, 6),
    "mono_end_s": round(t1, 6),
}}), flush=True)
"""
    return subprocess.Popen(
        [NSENTER, f"--net=/proc/{peer_proc.pid}/ns/net", "--", "/usr/bin/python3", "-c", flood_code],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )


def _start_attack_legit_workload(
    peer_proc: subprocess.Popen,
    verified_ips: list[str],
    challenge_ips: list[str],
    grant_issued_mono: dict[str, float],
    duration_s: float,
    grant_ttl: int,
    verified_cadence_s: float,
    challenge_concurrency: int,
    challenge_followups: int,
    out_jsonl: Path,
) -> subprocess.Popen:
    """Run sustained multi-source verified + fresh-challenge client workload in peer netns."""
    cli_code = f"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json, socket, threading, time
from pathlib import Path

VERIFIED_IPS = {verified_ips!r}
CHALLENGE_IPS = {challenge_ips!r}
GRANT_ISSUED = {grant_issued_mono!r}
DURATION_S = {duration_s}
GRANT_TTL = {grant_ttl}
VERIFIED_CADENCE_S = {verified_cadence_s}
CHALLENGE_CONCURRENCY = {challenge_concurrency}
CHALLENGE_FOLLOWUPS = {challenge_followups}
HOST = {HOST!r}
PORT = {SERVER_PORT}
OUT_PATH = Path({str(out_jsonl)!r})

lock = threading.Lock()
seq_counter = 0
rows = []

def do_tx(src_ip: str, timeout_s: float = 7.5):
    global seq_counter
    with lock:
        seq_counter += 1
        seq = seq_counter
    ts_start = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    m0 = time.monotonic()
    ok = False
    err = ""
    rtt_ms = None
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout_s)
    try:
        s.bind((src_ip, 0))
        s.connect((HOST, PORT))
        msg = f"atk-{{seq:06d}}".encode()
        s.sendall(msg)
        recvd = s.recv(64)
        m1 = time.monotonic()
        ts_end = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        if recvd == msg:
            ok = True
            rtt_ms = round((m1 - m0) * 1000.0, 3)
        else:
            err = "echo_mismatch"
    except Exception as exc:
        m1 = time.monotonic()
        ts_end = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        err = str(exc)
    finally:
        s.close()
    return seq, ts_start, ts_end, m0, m1, rtt_ms, ok, err

phase_start = time.monotonic()
phase_end = phase_start + DURATION_S

def verified_worker(ip_slice: list[str], worker_idx: int):
    grant_mono = {{ip: float(GRANT_ISSUED.get(ip, phase_start)) for ip in ip_slice}}
    grant_cycle = {{ip: 1 for ip in ip_slice}}
    next_due = {{
        ip: phase_start + 0.15 + (worker_idx * 0.05) + (idx * (VERIFIED_CADENCE_S / max(1, len(ip_slice))))
        for idx, ip in enumerate(ip_slice)
    }}
    local_rows = []
    while True:
        now = time.monotonic()
        if now >= phase_end:
            break
        ip = min(ip_slice, key=lambda k: next_due[k])
        due = next_due[ip]
        if due >= phase_end:
            break
        if due > now:
            time.sleep(min(0.25, due - now))
            continue
        seq, ts_s, ts_e, m0, m1, rtt_ms, ok, err = do_tx(ip, timeout_s=7.5)
        age = m0 - grant_mono[ip]
        is_post_ttl = age >= (GRANT_TTL - 0.5) and (not ok or (rtt_ms is not None and rtt_ms >= 200.0))
        if is_post_ttl:
            tx_class = "rechallenge_post_ttl"
            if ok:
                grant_cycle[ip] += 1
                grant_mono[ip] = m1
        else:
            tx_class = "verified_steady"
        local_rows.append({{
            "run_seq": seq,
            "phase": "attack",
            "peer_group": "verified",
            "tx_class": tx_class,
            "src_ip": ip,
            "grant_cycle": grant_cycle[ip],
            "ts_start_utc": ts_s,
            "ts_end_utc": ts_e,
            "mono_start_s": round(m0, 6),
            "mono_end_s": round(m1, 6),
            "rtt_ms": rtt_ms,
            "ok": ok,
            "error": err,
        }})
        next_due[ip] = max(time.monotonic(), due) + VERIFIED_CADENCE_S
    with lock:
        rows.extend(local_rows)

def challenge_peer_lifecycle(idx: int, ip: str, start_delay: float):
    target_start = phase_start + start_delay
    if target_start > phase_end - 2.0:
        return
    while time.monotonic() < target_start:
        if time.monotonic() >= phase_end:
            return
        time.sleep(min(0.2, target_start - time.monotonic()))
    local_rows = []
    seq, ts_s, ts_e, m0, m1, rtt_ms, ok, err = do_tx(ip, timeout_s=7.5)
    cycle = 1
    grant_mono = m1
    local_rows.append({{
        "run_seq": seq,
        "phase": "attack",
        "peer_group": "challenge",
        "tx_class": "initial_challenge",
        "src_ip": ip,
        "grant_cycle": cycle,
        "ts_start_utc": ts_s,
        "ts_end_utc": ts_e,
        "mono_start_s": round(m0, 6),
        "mono_end_s": round(m1, 6),
        "rtt_ms": rtt_ms,
        "ok": ok,
        "error": err,
    }})
    if ok:
        for _ in range(CHALLENGE_FOLLOWUPS):
            if time.monotonic() + 0.8 >= phase_end:
                break
            time.sleep(0.4)
            seq, ts_s, ts_e, m0, m1, rtt_ms, f_ok, f_err = do_tx(ip, timeout_s=7.5)
            local_rows.append({{
                "run_seq": seq,
                "phase": "attack",
                "peer_group": "challenge",
                "tx_class": "verified_steady",
                "src_ip": ip,
                "grant_cycle": cycle,
                "ts_start_utc": ts_s,
                "ts_end_utc": ts_e,
                "mono_start_s": round(m0, 6),
                "mono_end_s": round(m1, 6),
                "rtt_ms": rtt_ms,
                "ok": f_ok,
                "error": f_err,
            }})
        # Wait past grant expiry to exercise post-TTL re-challenge if enough duration remains
        rechal_target = grant_mono + GRANT_TTL + 1.2
        if rechal_target < phase_end - 3.0:
            while time.monotonic() < rechal_target:
                if time.monotonic() >= phase_end - 2.0:
                    break
                time.sleep(min(0.25, rechal_target - time.monotonic()))
            if time.monotonic() < phase_end - 2.0:
                seq, ts_s, ts_e, m0, m1, rtt_ms, r_ok, r_err = do_tx(ip, timeout_s=7.5)
                if r_ok:
                    cycle += 1
                local_rows.append({{
                    "run_seq": seq,
                    "phase": "attack",
                    "peer_group": "challenge",
                    "tx_class": "rechallenge_post_ttl",
                    "src_ip": ip,
                    "grant_cycle": cycle,
                    "ts_start_utc": ts_s,
                    "ts_end_utc": ts_e,
                    "mono_start_s": round(m0, 6),
                    "mono_end_s": round(m1, 6),
                    "rtt_ms": rtt_ms,
                    "ok": r_ok,
                    "error": r_err,
                }})
    with lock:
        rows.extend(local_rows)

stagger_s = min(DURATION_S * 0.45, max(4.0, DURATION_S - GRANT_TTL - 6.0)) if DURATION_S > (GRANT_TTL + 10.0) else DURATION_S * 0.55
n_v_workers = min(8, max(1, len(VERIFIED_IPS)))
v_slices = [VERIFIED_IPS[i::n_v_workers] for i in range(n_v_workers) if VERIFIED_IPS[i::n_v_workers]]

with ThreadPoolExecutor(max_workers=len(v_slices) + CHALLENGE_CONCURRENCY) as pool:
    v_futs = [pool.submit(verified_worker, sl, idx) for idx, sl in enumerate(v_slices)]
    c_futs = []
    n_c = len(CHALLENGE_IPS)
    for idx, ip in enumerate(CHALLENGE_IPS):
        delay = (stagger_s * idx / max(1, n_c - 1)) if n_c > 1 else 0.0
        c_futs.append(pool.submit(challenge_peer_lifecycle, idx, ip, delay))
    for fut in v_futs + c_futs:
        fut.result()

rows.sort(key=lambda r: (r["mono_start_s"], r["run_seq"]))
OUT_PATH.write_text("\\n".join(json.dumps(r) for r in rows) + ("\\n" if rows else ""))
print(json.dumps({{"count": len(rows), "ok": sum(1 for r in rows if r["ok"])}}), flush=True)
"""
    return subprocess.Popen(
        [NSENTER, f"--net=/proc/{peer_proc.pid}/ns/net", "--", "/usr/bin/python3", "-c", cli_code],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )


def _write_raw_csv(path: Path, rows: list[dict]):
    fieldnames = [
        "run_seq", "phase", "peer_group", "tx_class", "src_ip", "grant_cycle",
        "ts_start_utc", "ts_end_utc", "mono_start_s", "mono_end_s", "rtt_ms", "ok", "error",
    ]
    with path.open("w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for r in rows:
            writer.writerow({k: r.get(k, "") for k in fieldnames})


def run_benchmark(root: Path, bpffs: Path, peer_proc: subprocess.Popen, args: argparse.Namespace) -> dict:
    build_dir = resolve_build_dir(args.profile, args.build_dir)
    lapis_run_bin = build_dir / "lapis_run"
    lapis_obj = build_dir / "lapis.bpf.o"
    xdp_pass_obj = build_dir / "xdp_pass.bpf.o"
    for p in (lapis_run_bin, lapis_obj, xdp_pass_obj):
        require(p.is_file(), f"missing build artifact: {p}")

    _configure_multi_source_routing(peer_proc)
    peer_run(peer_proc, IP, "link", "set", "dev", "lappeer", "xdpdrv", "obj", str(xdp_pass_obj), "sec", "xdp")

    verified_ips, challenge_ips = generate_peer_ips(args.verified_peers, args.challenge_peers)
    pins = bpffs / "lapis"
    sock = root / "lapisd.sock"
    events_path = root / "events.jsonl"
    stderr_log = root / "daemon.stderr"
    echo_stats_path = root / "echo_server_stats.json"
    baseline_jsonl = root / "baseline_txns.jsonl"
    attack_jsonl = root / "attack_txns.jsonl"

    srv = _start_echo_server(echo_stats_path)
    cmd = [
        str(lapis_run_bin),
        str(lapis_obj),
        "--host", "laphost",
        str(events_path), "--replace-log",
        "--control-socket", str(sock),
        "--config", str(root / "config"),
        "--audit", str(root / "audit"),
        "--pin-dir", str(pins),
        "--tc-lease", str(root / "tc_lease.json"),
    ]
    with stderr_log.open("w") as fh:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=fh)

    snapshots: list[dict] = []
    exp_ns_history: dict[str, list[int]] = {}
    flood_proc = None
    workload_proc = None
    echo_stats: dict | None = None

    def record_snapshot(label: str) -> dict:
        snap = snapshot_bpf_state(pins, peer_proc, sock, label)
        snapshots.append(snap)
        for ip, exp_ns in snap["verified_grants"].items():
            exp_ns_history.setdefault(ip, []).append(exp_ns)
        return snap

    try:
        wait_for(lambda: _call(sock, "STATUS") if sock.exists() else "",
                 lambda r: "attached=yes" in r and "health=ready" in r,
                 "benchmark daemon ready", timeout=15)

        running_cfg_before = _call(sock, "GET running-config")
        header_tokens = dict(tok.split("=", 1) for tok in running_cfg_before.splitlines()[0].split()[1:] if "=" in tok)
        build_profile = header_tokens.get("build_profile", "unknown")
        if args.profile:
            require(build_profile == args.profile,
                    f"requested --profile {args.profile} but {build_dir} reported build_profile={build_profile}")

        require(_call(sock, "SET mode enforce").startswith("OK"), "SET mode enforce")
        require(_call(sock, "SET flag challenge 1").startswith("OK"), "SET flag challenge 1")
        require(_call(sock, "SET gcra challenge 100000 10000").startswith("OK"), "SET gcra challenge")
        require(_call(sock, "SET window-ms 500").startswith("OK"), "SET window-ms 500")
        require(_call(sock, "SET escalate 1").startswith("OK"), "SET escalate 1")
        require(_call(sock, "SET floor tcp 50").startswith("OK"), "SET floor tcp 50")
        require(_call(sock, f"SET ttl verified {args.grant_ttl}").startswith("OK"), "SET ttl verified")
        if build_profile == "v5":
            eng = {"r": "r-plus", "rule": "r-plus"}.get(args.model, args.model)
            require(_call(sock, f"SET macro-engine {eng}").startswith("OK"), f"SET macro-engine {eng}")
        else:
            require(_call(sock, f"SET model tcp {args.model}").startswith("OK"), f"SET model tcp {args.model}")
        require(_call(sock, f"SET service add {HOST} {SERVER_PORT} tcp server").startswith("OK"), "SET service")
        c_rep = _call(sock, "COMMIT 30")
        require(c_rep in ("OK committed-confirmed", "OK preparing-commit"), f"COMMIT: {c_rep}")
        wait_for_commit(lambda c: _call(sock, c))
        require(_call(sock, "CONFIRM").startswith("OK confirmed"), "CONFIRM")
        wait_for(lambda: _call(sock, "GET running"), lambda r: "pending_confirm=0" in r, "confirm saved")
        running_cfg_after = _call(sock, "GET running-config")

        snap_start = record_snapshot("pre_baseline")
        run_ts_start = utc_now_iso()

        # Phase 1: Benign multi-source baseline (establish initial verified grants across all verified_ips)
        baseline_rows = _run_baseline_workload(peer_proc, verified_ips, args.baseline_txns_per_peer, baseline_jsonl)
        mode_after_benign = _call(sock, "GET mode")
        require("class=tcp mode=NORMAL" in mode_after_benign, f"unexpected mode after baseline: {mode_after_benign}")

        snap_post_baseline = record_snapshot("post_baseline")
        grant_issued_mono = {}
        for row in baseline_rows:
            if row.get("ok"):
                grant_issued_mono[row["src_ip"]] = float(row["mono_end_s"])

        # Phase 2: Sustained attack + concurrent verified/fresh/post-TTL-rechallenge multi-source traffic
        flood_proc = _start_syn_flood_worker(peer_proc, args.duration + 6.0, args.flood_pps, args.seed)
        wait_for(lambda: _call(sock, "GET mode"), lambda r: "class=tcp mode=ATTACK" in r,
                 "TCP M_ATTACK mode during SYN flood", timeout=10.0)

        snap_attack_start = record_snapshot("attack_start")
        workload_proc = _start_attack_legit_workload(
            peer_proc=peer_proc,
            verified_ips=verified_ips,
            challenge_ips=challenge_ips,
            grant_issued_mono=grant_issued_mono,
            duration_s=args.duration,
            grant_ttl=args.grant_ttl,
            verified_cadence_s=args.verified_cadence_s,
            challenge_concurrency=args.challenge_concurrency,
            challenge_followups=args.challenge_followups,
            out_jsonl=attack_jsonl,
        )

        checkpoint_s = max(4.0, min(12.0, args.grant_ttl / 2.5))
        cp_idx = 0
        attack_mode_checks = 0
        attack_mode_active = 0
        while workload_proc.poll() is None:
            time.sleep(min(checkpoint_s, 1.0))
            if workload_proc.poll() is not None:
                break
            if len(snapshots) == 3 or (time.monotonic() - snapshots[-1]["mono_s"]) >= checkpoint_s:
                cp_idx += 1
                cp_snap = record_snapshot(f"checkpoint_{cp_idx}")
                attack_mode_checks += 1
                if "class=tcp mode=ATTACK" in cp_snap["mode_reply"]:
                    attack_mode_active += 1

        wk_out, wk_err = workload_proc.communicate(timeout=30)
        require(workload_proc.returncode == 0, f"workload failed (rc={workload_proc.returncode}): {wk_err}")
        attack_rows = [json.loads(line) for line in attack_jsonl.read_text().splitlines() if line.strip()]

        if flood_proc.poll() is None:
            flood_proc.terminate()
        fl_out, fl_err = flood_proc.communicate(timeout=15)
        attack_gen_stats = json.loads(fl_out.strip().splitlines()[-1])

        time.sleep(0.7)
        snap_post_attack = record_snapshot("post_attack")
        run_ts_end = utc_now_iso()

        srv.terminate()
        srv.wait(timeout=5)
        if echo_stats_path.exists():
            echo_stats = json.loads(echo_stats_path.read_text())

        require(_call(sock, "DETACH").startswith("OK"), "DETACH")
        proc.terminate()
        proc.wait(timeout=5)

        # Combine rows cleanly and re-number run_seq sequentially
        all_rows = baseline_rows + attack_rows
        for idx, row in enumerate(all_rows, start=1):
            row["run_seq"] = idx

        diff_baseline = diff_bpf_snapshots(snap_start, snap_post_baseline)
        diff_attack = diff_bpf_snapshots(snap_post_baseline, snap_post_attack)
        metrics = build_separated_metrics(attack_gen_stats, diff_baseline, diff_attack, all_rows, echo_stats)
        rechal_proof = build_rechallenge_proof(
            verified_ips=verified_ips,
            challenge_ips=challenge_ips,
            exp_ns_history=exp_ns_history,
            legit_rows=all_rows,
            grant_ttl=args.grant_ttl,
            challenge_ok_total=metrics["challenge_counters"]["attack_challenge_ok"],
        )

        summary = {
            "profile": build_profile,
            "build_dir": str(build_dir),
            "kernel": os.uname().release,
            "cpus": os.cpu_count(),
            "sha256": {
                "lapis_bpf_o": sha256_file(lapis_obj),
                "lapis_run": sha256_file(lapis_run_bin),
            },
            "params": {
                "mode": args.mode,
                "duration_s": args.duration,
                "grant_ttl_s": args.grant_ttl,
                "verified_peers": args.verified_peers,
                "challenge_peers": args.challenge_peers,
                "baseline_txns_per_peer": args.baseline_txns_per_peer,
                "flood_pps": args.flood_pps,
                "verified_cadence_s": args.verified_cadence_s,
                "challenge_concurrency": args.challenge_concurrency,
                "challenge_followups": args.challenge_followups,
                "model": args.model,
                "seed": args.seed,
            },
            "timestamps": {
                "run_start_utc": run_ts_start,
                "run_end_utc": run_ts_end,
                "baseline_elapsed_s": diff_baseline["elapsed_s"],
                "attack_elapsed_s": diff_attack["elapsed_s"],
                "attack_mode_checks": attack_mode_checks,
                "attack_mode_active_checks": attack_mode_active,
            },
            "running_config": running_cfg_after,
            "metrics": metrics,
            "rechallenge_proof": rechal_proof,
            "diff_baseline": diff_baseline,
            "diff_attack": diff_attack,
        }
        thresholds = {
            "min_legit_sr_pct": args.min_legit_sr_pct,
            "max_verified_p99_ms": args.max_verified_p99_ms,
            "max_verified_false_drop_pct": args.max_verified_false_drop_pct,
            "min_attack_mitigation_pct": args.min_attack_mitigation_pct,
            "max_attack_app_conns": args.max_attack_app_conns,
            "min_rechallenge_ratio": args.min_rechallenge_ratio,
        }
        evaluation = evaluate_run_gates(summary, thresholds)
        summary["thresholds"] = thresholds
        summary["evaluation"] = evaluation
        summary["ok"] = evaluation["passed"]

        if args.artifacts_dir is not None:
            art = args.artifacts_dir.resolve()
            art.mkdir(parents=True, exist_ok=True)
            _write_raw_csv(art / "raw_transactions.csv", all_rows)
            (art / "bpf_snapshots.json").write_text(json.dumps(snapshots, indent=2) + "\n")
            (art / "rechallenge_events.json").write_text(json.dumps(rechal_proof, indent=2) + "\n")
            (art / "run_summary.json").write_text(json.dumps(summary, indent=2) + "\n")
            if events_path.exists():
                (art / "events.jsonl").write_bytes(events_path.read_bytes())
            if stderr_log.exists():
                (art / "daemon.stderr").write_bytes(stderr_log.read_bytes())

        return summary
    finally:
        for p in (workload_proc, flood_proc):
            if p is not None and p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait(timeout=5)
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        if srv.poll() is None:
            srv.terminate()
            srv.wait(timeout=5)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--profile", choices=("demo", "production"), default=None)
    p.add_argument("--build-dir", type=Path, default=None)
    p.add_argument("--mode", choices=("sustained", "quick"), default="sustained")
    p.add_argument("--duration", type=float, default=None, help="Attack+legit phase duration (seconds)")
    p.add_argument("--grant-ttl", type=int, default=None, help="Verified grant TTL in seconds (ttl_ver_s)")
    p.add_argument("--verified-peers", type=int, default=None)
    p.add_argument("--challenge-peers", type=int, default=None)
    p.add_argument("--baseline-txns-per-peer", type=int, default=None)
    p.add_argument("--flood-pps", type=int, default=None, help="Target SYN flood PPS (0 = unpaced)")
    p.add_argument("--verified-cadence-s", type=float, default=None)
    p.add_argument("--challenge-concurrency", type=int, default=None)
    p.add_argument("--challenge-followups", type=int, default=None)
    p.add_argument("--model", default="r", help="TCP detector model selector (e.g. r, dt, rf, mlp)")
    p.add_argument("--seed", type=int, default=202601)
    p.add_argument("--artifacts-dir", type=Path, default=None)
    p.add_argument("--min-legit-sr-pct", type=float, default=99.5)
    p.add_argument("--max-verified-p99-ms", type=float, default=50.0)
    p.add_argument("--max-verified-false-drop-pct", type=float, default=0.0)
    p.add_argument("--min-attack-mitigation-pct", type=float, default=95.0)
    p.add_argument("--max-attack-app-conns", type=int, default=0)
    p.add_argument("--min-rechallenge-ratio", type=float, default=0.5)
    p.add_argument("--no-fail-exit", action="store_true", help="Exit 0 even when evaluation status is GAGAL")
    return p


def _apply_preset_defaults(args: argparse.Namespace) -> argparse.Namespace:
    preset = MODE_PRESETS[args.mode]
    for k, v in preset.items():
        if getattr(args, k) is None:
            setattr(args, k, v)
    return args


def main(argv=None):
    args = _apply_preset_defaults(build_parser().parse_args(argv))
    require(os.geteuid() == 0, "root is required")
    for kind in ("mnt", "net"):
        require(os.readlink(f"/proc/self/ns/{kind}") != os.readlink(f"/proc/1/ns/{kind}"),
                "run with unshare --mount --net --propagation private")
    Path("/proc/sys/net/ipv4/ip_forward").write_text("0\n")
    with tempfile.TemporaryDirectory(prefix="lapis-target-bench-") as tmp:
        root = Path(tmp)
        bpffs = root / "bpf"
        bpffs.mkdir()
        run("/usr/bin/mount", "-t", "bpf", "bpf", bpffs)
        peer = subprocess.Popen(["/usr/bin/unshare", "--net", "/usr/bin/python3", "-c", "import signal; signal.pause()"])
        try:
            setup_network(peer)
            summary = run_benchmark(root, bpffs, peer, args)
        finally:
            peer.terminate()
            try:
                peer.wait(timeout=5)
            except subprocess.TimeoutExpired:
                peer.kill()
                peer.wait(timeout=5)
            run("/usr/bin/umount", bpffs)

    print(json.dumps(summary, indent=2), flush=True)
    if not summary["evaluation"]["passed"] and not args.no_fail_exit:
        sys.exit(1)


if __name__ == "__main__":
    main()

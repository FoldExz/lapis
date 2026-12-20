"""Pure BPF map parsers, latency statistics, and separated benchmark metric helpers.

Shared across live netns tests, benchmark evaluation harnesses, and unit tests
without depending on any retired legacy runner script.
"""

from __future__ import annotations

from datetime import datetime, timezone
import math
from pathlib import Path
import socket
import struct
import sys

SERVER_PORT = 19002
DEFAULT_HOST = "192.168.10.3"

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


def _decode_u32(raw_key, byteorder: str = "little") -> int:
    if isinstance(raw_key, int):
        return raw_key
    b = _hex_bytes_to_bytes(raw_key)
    if len(b) != 4:
        raise ValueError(f"expected 4-byte u32 BPF payload, got {len(b)} bytes")
    return int.from_bytes(b, byteorder)


def _decode_u64(raw_val, byteorder: str = "little") -> int:
    if isinstance(raw_val, int):
        return raw_val
    b = _hex_bytes_to_bytes(raw_val)
    if len(b) != 8:
        raise ValueError(f"expected 8-byte u64 BPF payload, got {len(b)} bytes")
    return int.from_bytes(b, byteorder)


def parse_verdict_dump_directional(dump_obj, byteorder: str = "little", strict: bool = False,
                                   *, topology: str | None = None) -> dict[str, dict[str, int]]:
    """Decode ABI 15 verdict_stats totals and direction slots without double counting."""
    if not isinstance(dump_obj, list):
        raise ValueError(f"expected list for verdict_stats dump, got {type(dump_obj).__name__}")
    actions = ("aborted", "drop", "pass", "tx", "redirect")
    slots = {base + i: (name, action)
             for base, name in ((0, "total"), (8, "outside"), (16, "inside"))
             for i, action in enumerate(actions)}
    totals = {side: dict.fromkeys(actions, 0) for side in ("total", "outside", "inside")}
    matched_slots = 0
    seen_by_side: dict[str, set[str]] = {side: set() for side in ("total", "outside", "inside")}
    for row in dump_obj:
        if not isinstance(row, dict):
            continue
        fmt = row.get("formatted") if isinstance(row.get("formatted"), dict) else {}
        key_raw = fmt.get("key", row.get("key"))
        if key_raw is None:
            continue
        slot = slots.get(_decode_u32(key_raw, byteorder=byteorder))
        if slot is None:
            continue
        matched_slots += 1
        side, action = slot
        seen_by_side[side].add(action)
        values = fmt.get("values", row.get("values"))
        if isinstance(values, list):
            totals[side][action] += sum(_decode_u64(entry["value"], byteorder=byteorder) for entry in values
                                        if isinstance(entry, dict) and "value" in entry)
        elif "value" in fmt or "value" in row:
            totals[side][action] += _decode_u64(fmt.get("value", row.get("value")), byteorder=byteorder)
    if matched_slots == 0:
        raise ValueError("verdict_stats dump contained no valid ABI 15 verdict slots")
    if strict:
        # Audit F20 / B18: verify required direction slots per topology so truncated outside/inside dumps fail closed.
        required_sides = ("total", "outside", "inside") if topology == "inline" else (
            ("total", "outside") if topology == "host" else ("total",)
        )
        for req_side in required_sides:
            if len(seen_by_side[req_side]) < len(actions):
                raise ValueError(
                    f"verdict_stats dump incomplete for {req_side}: "
                    f"{len(seen_by_side[req_side])}/{len(actions)} slots"
                )
        for opt_side in ("outside", "inside"):
            if opt_side not in required_sides and 0 < len(seen_by_side[opt_side]) < len(actions):
                raise ValueError(
                    f"verdict_stats dump partial for {opt_side}: "
                    f"{len(seen_by_side[opt_side])}/{len(actions)} slots"
                )
    return {side: {"rx": sum(counts.values()), **counts} for side, counts in totals.items()}


def parse_verdict_dump(dump_obj, byteorder: str = "little") -> dict[str, int]:
    """Return the aggregate ABI 15 verdict counters."""
    return parse_verdict_dump_directional(dump_obj, byteorder=byteorder)["total"]


def parse_why_lookup(lookup_obj, byteorder: str = "little") -> dict[str, dict[str, int]]:
    """Parse `bpftool -j map lookup` output of `why_cnt` PERCPU_ARRAY (key 0)."""
    out = {cls_name: {} for cls_name in CLS_NAMES}
    if not isinstance(lookup_obj, dict):
        raise ValueError(f"expected dict for why_cnt lookup, got {type(lookup_obj).__name__}")
    fmt = lookup_obj.get("formatted") if isinstance(lookup_obj.get("formatted"), dict) else {}
    values = fmt.get("values", lookup_obj.get("values"))
    if not isinstance(values, list) or not values:
        raise ValueError("why_cnt lookup missing per-CPU values list")
    n_slots = len(CLS_NAMES) * len(WHY_NAMES)
    expected_bytes = n_slots * 8
    endian_prefix = "<" if byteorder == "little" else ">"
    acc = [0] * n_slots
    decoded_cpus = 0
    for cpu_ent in values:
        if not isinstance(cpu_ent, dict):
            continue
        v = cpu_ent.get("value")
        if isinstance(v, dict) and isinstance(v.get("c"), list):
            arr = v["c"]
            if len(arr) != n_slots:
                raise ValueError(f"why_cnt formatted array length mismatch: expected {n_slots}, got {len(arr)}")
            for idx in range(n_slots):
                acc[idx] += int(arr[idx])
            decoded_cpus += 1
        elif isinstance(v, list):
            if v and isinstance(v[0], int):
                if len(v) != n_slots:
                    raise ValueError(f"why_cnt int array length mismatch: expected {n_slots}, got {len(v)}")
                for idx in range(n_slots):
                    acc[idx] += int(v[idx])
                decoded_cpus += 1
            else:
                raw = _hex_bytes_to_bytes(v)
                if len(raw) != expected_bytes:
                    raise ValueError(f"why_cnt raw byte length mismatch: expected {expected_bytes}, got {len(raw)}")
                unpacked = struct.unpack(f"{endian_prefix}{n_slots}Q", raw)
                for idx in range(n_slots):
                    acc[idx] += unpacked[idx]
                decoded_cpus += 1
    if decoded_cpus == 0:
        raise ValueError("why_cnt lookup contained no decodable per-CPU entries")
    for c_idx, cls_name in enumerate(CLS_NAMES):
        base = c_idx * len(WHY_NAMES)
        for w_idx, why_name in enumerate(WHY_NAMES):
            val = acc[base + w_idx]
            if val:
                out[cls_name][why_name] = val
    return out


def parse_verified_dump(
    dump_obj,
    dst_ip: str = DEFAULT_HOST,
    dport: int = SERVER_PORT,
    byteorder: str = "little",
) -> dict[str, int]:
    """Parse `bpftool -j map dump` of `verified` LRU_HASH into `{src_ip: exp_ns}` for TCP dst_ip:dport."""
    grants: dict[str, int] = {}
    if not isinstance(dump_obj, list):
        raise ValueError(f"expected list for verified dump, got {type(dump_obj).__name__}")
    endian_prefix = "<" if byteorder == "little" else ">"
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
            if len(raw_k) != 16:
                raise ValueError(f"expected 16-byte struct skey, got {len(raw_k)} bytes")
            skey_id, cls, pad = struct.unpack(f"{endian_prefix}QII", raw_k)
        if isinstance(val_obj, dict):
            exp_ns = int(val_obj.get("exp_ns", 0))
        else:
            raw_v = _hex_bytes_to_bytes(val_obj)
            if len(raw_v) != 24:
                raise ValueError(f"expected 24-byte struct verified_ent, got {len(raw_v)} bytes")
            exp_ns = struct.unpack(f"{endian_prefix}Q", raw_v[:8])[0]
        if cls != 2 or pad != dport:
            continue
        row_dst = (skey_id >> 32) & 0xFFFFFFFF
        if row_dst != dst_be_u32:
            continue
        src_u32 = skey_id & 0xFFFFFFFF
        src_ip = socket.inet_ntoa(struct.pack("=I", src_u32))
        if exp_ns > 0:
            grants[src_ip] = exp_ns
    return grants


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


# Exact little-endian layout of struct v4_cls_state (712 bytes) from include/lapis/ml/macro_detector.h
_NORM_STRUCT = struct.Struct("<I5i5I8HB3x")     # 64 B
_HST_STRUCT = struct.Struct("<128H128HHH")      # 516 B
_HEAD_STRUCT = struct.Struct("<I4BI")           # 12 B
_DIAG_STRUCT = struct.Struct("<Q10I10I5I6B6x")  # 120 B
V4_CLS_STATE_SIZE = (
    _NORM_STRUCT.size + _HST_STRUCT.size + _HEAD_STRUCT.size + _DIAG_STRUCT.size
)
assert V4_CLS_STATE_SIZE == 712


def unpack_v4_cls_state(raw: bytes) -> dict:
    """Decode one 712-byte struct v4_cls_state entry from BPF map v4_state."""
    if len(raw) != V4_CLS_STATE_SIZE:
        raise ValueError(f"expected {V4_CLS_STATE_SIZE} bytes for v4_cls_state, got {len(raw)}")
    off = 0
    norm_u = _NORM_STRUCT.unpack_from(raw, off)
    off += _NORM_STRUCT.size
    hst_u = _HST_STRUCT.unpack_from(raw, off)
    off += _HST_STRUCT.size
    head_u = _HEAD_STRUCT.unpack_from(raw, off)
    off += _HEAD_STRUCT.size
    diag_u = _DIAG_STRUCT.unpack_from(raw, off)

    return {
        "norm": {
            "ready_wins": norm_u[0],
            "mu": list(norm_u[1:6]),
            "mad": list(norm_u[6:11]),
            "sz_hist": list(norm_u[11:19]),
            "initialized": norm_u[19],
        },
        "hst": {
            "seen_cur": hst_u[256],
            "total_ref": hst_u[257],
        },
        "cusum": head_u[0],
        "mode": head_u[1],
        "calm": head_u[2],
        "shadow_mode": head_u[3],
        "abstained": head_u[4],
        "eval_count": head_u[5],
        "diag": {
            "r_pps": diag_u[0],
            "raw10": list(diag_u[1:11]),
            "z10": list(diag_u[11:21]),
            "pool_tot": diag_u[21],
            "r_score": diag_u[22],
            "a_score": diag_u[23],
            "fused": diag_u[24],
            "cusum": diag_u[25],
            "mode": diag_u[26],
            "abstained": diag_u[27],
            "ver_overload": diag_u[28],
            "allow_attack": diag_u[29],
            "updated": diag_u[30],
            "override_triggered": bool(diag_u[31]),
        },
    }


def _decode_bpftool_bytes(val) -> bytes:
    if isinstance(val, (bytes, bytearray)):
        return bytes(val)
    if isinstance(val, list):
        out = bytearray()
        for item in val:
            if isinstance(item, str):
                out.append(int(item, 16))
            else:
                out.append(int(item) & 0xFF)
        return bytes(out)
    raise ValueError(f"unsupported bpftool byte list: {type(val).__name__}")

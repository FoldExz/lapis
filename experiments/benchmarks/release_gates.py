"""Evaluate LAPIS 0.1.0 release evidence for a single preregistered profile."""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
import math
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from experiments.testbed.node1.benign import probes


GATES = {
    "A": (1, 2, 3, 4, 5, 6, 7, 8, 12, 13, 14),
    "B": (1, 2, 3, 4, 5, 6, 7, 8, 11, 12, 13, 14),
    "C": (4, 5, 7, 8, 13, 14),
    "D": (6, 9, 10, 13, 14),
    "E": (1, 2, 4, 5, 6, 8, 12, 13, 14),
    "F": (1, 2, 4, 5, 6, 8, 11, 12, 13, 14),
}
CASES = {
    1: ("multicpu", "cpu_cap", "non_ethernet"),
    2: ("offloads_vlan", "dns_tc", "dns_fragments", "pmtud"),
    3: ("host_endpoints", "wildcard_udp", "class_isolation"),
    4: ("socket_metrics", "stack_cookie", "stateless_challenge", "s4_evidence"),
    5: ("tcx_lifecycle", "virtio_modes", "foreign_xdp", "sk_lookup"),
    6: ("coherent_bundle", "frozen_maps", "pin_schema", "invalid_models"),
    7: ("enobufs", "dump_intr", "pending_address_move", "link_replacement"),
    8: ("crash_and_deadline", "http2_probe", "suspend", "policy_rollback"),
    9: ("live_policy_feedback", "shadow_quality_freeze"),
    10: ("bit_exact_q14", "generation_transition"),
    11: ("ipv6_verdicts", "ipv6_endpoint"),
    12: ("inline_host", "inline_kernel", "inline_live", "webui"),
}
CAPACITY = {"pps": "offered_packets", "bps": "offered_bits", "cps": "new_connections"}
NS = 1_000_000_000
MIN_RELEASE_SOAK_SECONDS = 600


def require(condition, message):
    if not condition:
        raise ValueError(message)


def integer(value, name, minimum=0):
    require(type(value) is int and value >= minimum, f"{name} must be an integer >= {minimum}")
    return value


def number(value, name, minimum=0, maximum=math.inf):
    require(type(value) in (int, float) and minimum <= value <= maximum and math.isfinite(value),
            f"invalid {name}")
    return value


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def unique_entries(records, key):
    seen = set()
    for item in records:
        value = item[key]
        require(isinstance(value, str) and value and value not in seen, f"missing or duplicate {key}")
        seen.add(value)
        yield item


def object_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key {key}")
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError(f"invalid JSON number {value}")


def decode_json(raw):
    return json.loads(raw, object_pairs_hook=object_pairs, parse_constant=reject_constant)


def read_json(path):
    return decode_json(path.read_bytes())


def artifact_path(root, ref):
    path = (root / ref["path"]).resolve()
    require(path.is_relative_to(root) and path.is_file(), f"unavailable evidence {ref['path']}")
    return path


def verify_artifact(root, ref):
    require(digest(artifact_path(root, ref)) == ref["sha256"], f"evidence digest mismatch for {ref['path']}")


def read_artifact(root, ref):
    raw = artifact_path(root, ref).read_bytes()
    require(hashlib.sha256(raw).hexdigest() == ref["sha256"], f"evidence digest mismatch for {ref['path']}")
    return decode_json(raw)


def identifier(value, name):
    require(isinstance(value, str) and value.strip() and value != "unknown", f"missing {name}")
    return value


def capture_span(report):
    start = integer(report["mono_start_ns"], "capture start")
    return start, integer(report["mono_sustain_end_ns"], "capture end", start + 1)


def validate_plan(plan):
    profile = plan["profile"]
    require(profile in GATES, "unknown release profile")
    integer(plan["gen_id"], "gen_id", 1)
    deployment = plan["deployment"]
    require(deployment.get("version") == "0.1.0", "profile requires LAPIS 0.1.0")
    for key in ("kernel", "hardware", "hook", "topology", "feature_set"):
        require(isinstance(deployment[key], str) and deployment[key].strip(), f"missing deployment {key}")
    for key in ("object_sha256", "config_sha256"):
        value = deployment[key]
        require(isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value),
                f"invalid deployment {key}")
    if profile in ("A", "B", "C"):
        require(deployment["topology"] == "host", "profile requires Host topology")
    version = re.match(r"^(\d+)\.(\d+)(?=[.\-+]|$)", deployment["kernel"])
    require(version is not None, "invalid kernel release")
    kernel = tuple(int(part) for part in version.groups())
    if profile in ("A", "B"):
        require(kernel >= (6, 6) and deployment["hook"] == "tcx", "profile requires TCX on Linux >= 6.6")
        require(deployment["ipv6_guard"] is (profile == "B") and deployment["dnat"] is False,
                "IPv6 guard or DNAT setting differs from profile")
    if profile == "C":
        require(kernel == (6, 1) and deployment["hook"] == "clsact",
                "profile C requires clsact on Linux 6.1")
        require(deployment["dnat"] is True, "profile C requires an actual Host+DNAT path")
    if profile in ("E", "F"):
        require(deployment["topology"] == "inline" and deployment["hook"] == "xdp-native",
                f"profile {profile} requires Inline topology with native XDP")
        require(deployment["ipv6_guard"] is (profile == "F"), "IPv6 guard differs from profile")
    slo = plan["slo"]
    require(isinstance(slo["services"], dict) and len(slo["services"]) >= 2, "declare at least two services")
    for name, limits in slo["services"].items():
        integer(limits["min_requests"], f"{name} min_requests", 1)
        require(number(limits["max_p99_ms"], f"{name} max_p99_ms") > 0, "P99 limit must be positive")
    for key in (*CAPACITY, "sessions", "measurement_max_seconds", "timer_jitter_ns"):
        integer(slo[key], key, 1)
    integer(slo["soak_seconds"], "soak_seconds", MIN_RELEASE_SOAK_SECONDS)
    integer(slo["min_benign_sessions"], "min_benign_sessions", 20)
    integer(slo["min_attack_sessions"], "min_attack_sessions", 1)
    for key in ("max_fpr_upper95", "max_fnr_upper95"):
        number(slo[key], key, maximum=1)
    require(isinstance(plan["development_sessions"], list) and
            all(isinstance(x, str) and x for x in plan["development_sessions"]), "invalid development session IDs")


def outcome(status, **detail):
    return {"status": status, **detail}


def check_cases(profile, gate, records, root):
    cases = CASES[gate]
    if profile == "D" and gate == 6:
        cases += ("promotion_rollback",)
    if profile == "C" and gate == 4:
        cases += ("dnat_backend",)
    if profile == "C" and gate == 5:
        cases = ("clsact_lifecycle", "virtio_modes", "foreign_xdp", "sk_lookup")
    if profile in ("E", "F") and gate == 4:
        cases = ("stack_cookie", "stateless_challenge", "s4_evidence")
    if profile in ("E", "F") and gate == 5:
        cases = ("native_pair_lifecycle", "foreign_xdp")
    if profile in ("E", "F") and gate == 12:
        cases += ("inline_endpoints",)
    missing, failed = [], []
    for name in cases:
        item = records.get(name)
        if item is None:
            missing.append(name)
            continue
        verify_artifact(root, item)
        require(item["status"] in ("pass", "fail"), f"invalid result for {name}")
        # Audit F17 / B15: fail-closed — JSON artifacts MUST carry a valid verdict 'status'
        # matching the manifest claim; non-JSON artifacts rely on SHA-256 digest verification above.
        try:
            body = read_artifact(root, item)
        except ValueError:
            body = None  # not a JSON artifact: digest check above is all that can be verified
        if isinstance(body, dict):
            require("status" in body and body["status"] in ("pass", "fail"),
                    f"{name} JSON artifact missing valid verdict 'status'")
            require(body["status"] == item["status"],
                    f"{name} claimed {item['status']} but artifact says {body['status']}")
        elif body is not None:
            raise ValueError(f"{name} JSON artifact must be an object with 'status'")
        if item["status"] == "fail":
            failed.append(name)
    return outcome("fail" if failed else "incomplete" if missing else "pass", missing=missing, failed=failed)


def services(report, slo):
    """Read outcomes and nearest-rank P99 from the existing benign probe format."""
    rebuilt = None
    if "operations" in report:
        start = integer(report["mono_start_ns"], "probe start")
        end = integer(report.get("mono_sustain_end_ns", report.get("mono_end_ns")), "probe end", start + 1)
        rebuilt = probes.report(report["operations"], [("during", start, end)])
    metrics = {}
    for name, limits in slo["services"].items():
        row = report["protocols"][name]["during"]
        requested = integer(row["requested"], f"{name} requested", limits["min_requests"])
        counts = row["outcomes"]
        require(sum(integer(v, f"{name} outcome") for v in counts.values()) == requested,
                f"{name} outcomes do not match requested")
        require(row["service_effect_usable"] is True and not counts.get("generator_miss"),
                f"{name} client failed to produce the planned workload")
        success = counts.get("success", 0)
        if rebuilt is not None:
            raw = rebuilt[name]["during"]
            require(raw["requested"] == requested and raw["outcomes"] == counts,
                    f"{name} recorded operations disagree with the summary")
            p99 = raw["p99_success_ms"]
            require(row.get("p99_success_ms", p99) == p99, f"{name} recorded P99 disagrees with the operations")
        else:
            p99 = row["p99_success_ms"]
        if success:
            p99 = number(p99, f"{name} P99")
            require(p99 > 0, f"missing positive {name} P99")
        else:
            require(p99 is None, f"unexpected {name} latency with zero successful requests")
        metrics[name] = {"requested": requested, "success": success, "p99_ms": p99,
                         "pass": 200 * success >= 199 * requested and p99 <= limits["max_p99_ms"]}
    return metrics


def binomial_upper95(failures, trials):
    """One-sided Clopper–Pearson upper bound for independent sessions."""
    if failures == trials:
        return 1.0
    if failures == 0:
        return -math.expm1(math.log(0.05) / trials)
    denom = math.lgamma(trials + 1)
    log_choose = [denom - math.lgamma(k + 1) - math.lgamma(trials - k + 1) for k in range(failures + 1)]
    lo, hi = failures / trials, 1.0
    for _ in range(50):
        p = (lo + hi) / 2
        log_p, log_q = math.log(p), math.log1p(-p)
        cdf = sum(math.exp(c + k * log_p + (trials - k) * log_q) for k, c in enumerate(log_choose))
        if cdf > 0.05:
            lo = p
        else:
            hi = p
    return hi


def check_flash(plan, records, root):
    slo = plan["slo"]
    confusion, shapes = Counter(), set()
    failed = []
    capture_ids, capture_digests, probe_digests = set(), set(), set()
    spans = defaultdict(list)
    development = set(plan["development_sessions"])
    for row in unique_entries(records, "session_id"):
        require(row["session_id"] not in development, "session was used for development")
        require(type(row["attack"]) is bool, "invalid ground-truth label")
        require(row["sha256"] not in capture_digests, "duplicate session evidence")
        capture_digests.add(row["sha256"])
        report = read_artifact(root, row)
        capture_id = identifier(report["capture_id"], "capture ID")
        require(capture_id not in development, "capture was used for development")
        require(capture_id not in capture_ids, "duplicate capture ID")
        capture_ids.add(capture_id)
        start, end = capture_span(report)
        spans[identifier(report["clock_id"], "capture clock ID")].append((start, end))
        windows = report.get("classification_windows")
        require(isinstance(windows, list) and windows, "missing captured classification windows")
        for window in windows:
            begin = integer(window["start_ns"], "classification start", start)
            finish = integer(window["end_ns"], "classification end", begin + 1)
            require(finish <= end, "classification window lies outside capture")
            require(window["mode"] in ("NORMAL", "SUSPECT", "ATTACK"), "invalid captured classification")
        predicted_attack = any(window["mode"] == "ATTACK" for window in windows)
        if "predicted_attack" in row:
            require(row["predicted_attack"] is predicted_attack, "prediction differs from captured classifications")
        operations = report["operations"]
        require(isinstance(operations, list) and operations, "missing benign probe operations")
        digest_key = hashlib.sha256(json.dumps(operations, sort_keys=True).encode()).hexdigest()
        require(digest_key not in probe_digests, "duplicate benign probe operations")
        probe_digests.add(digest_key)
        if row["attack"]:
            confusion["tp" if predicted_attack else "fn"] += 1
        else:
            confusion["fp" if predicted_attack else "tn"] += 1
            shapes.add(row["shape"])
        if not all(m["pass"] for m in services(report, slo).values()):
            failed.append(row["session_id"])
    for intervals in spans.values():
        ordered = sorted(intervals)
        require(all(left[1] <= right[0] for left, right in zip(ordered, ordered[1:])),
                "session captures overlap on the same clock")
    benign = confusion["fp"] + confusion["tn"]
    attack = confusion["tp"] + confusion["fn"]
    matrix = {key: confusion[key] for key in ("tp", "fn", "fp", "tn")}
    if not ({"flash_crowd", "shared_source"} <= shapes and benign >= slo["min_benign_sessions"] and
            attack >= slo["min_attack_sessions"]):
        return outcome("fail" if failed else "incomplete", confusion=matrix, failed_sessions=failed,
                       reason="independent session counts or flash-crowd scenarios incomplete")
    fp = binomial_upper95(confusion["fp"], benign)
    fn = binomial_upper95(confusion["fn"], attack)
    passed = not failed and fp <= slo["max_fpr_upper95"] and fn <= slo["max_fnr_upper95"]
    return outcome("pass" if passed else "fail", confusion=matrix, fpr_upper95=fp, fnr_upper95=fn,
                   failed_sessions=failed)


def sustain_services(report, trace, start, end, root, slo):
    probe_clock = identifier(report["clock_id"], "probe clock ID")
    load_clock = identifier(trace["clock_id"], "load clock ID")
    offset = error = 0
    if probe_clock != load_clock:
        alignment = read_artifact(root, trace["probe_clock_alignment"])
        require(alignment["probe_clock_id"] == probe_clock and alignment["load_clock_id"] == load_clock,
                "clock alignment belongs to another clock")
        offset = alignment["offset_ns"]
        require(type(offset) is int, "invalid probe clock offset")
        error = integer(alignment["uncertainty_ns"], "probe alignment uncertainty")
        first = integer(alignment["valid_from_ns"], "alignment start")
        last = integer(alignment["valid_until_ns"], "alignment end", first + 1)
        require(first <= start < end <= last, "clock alignment does not cover sustain")
    probe_start, probe_end = capture_span(report)
    if probe_start + offset + error > start or probe_end + offset - error < end:
        return None
    begin, finish = start - offset + error, end - offset - error
    require(begin < finish, "clock uncertainty exceeds sustain coverage")
    operations = []
    scheduled_by_service = defaultdict(list)
    for row in report["operations"]:
        scheduled = integer(row["scheduled_ns"], "scheduled probe time")
        if begin <= scheduled < finish:
            scheduled_by_service[row["kind"]].append(scheduled)
            if row["outcome"] == "success":
                observed_start = integer(row["start_ns"], "actual probe start", scheduled)
                observed_end = integer(row["end_ns"], "actual probe end", observed_start)
                row = ({**row, "latency_ns": observed_end - observed_start} if observed_end <= finish else
                       {**row, "outcome": "timeout"})
            operations.append(row)
    max_gap = slo["measurement_max_seconds"] * NS
    for name in slo["services"]:
        times = [begin, *sorted(scheduled_by_service[name]), finish]
        require(all(right - left <= max_gap for left, right in zip(times, times[1:])),
                f"{name} probes do not cover sustain at the declared resolution")
    return services({"protocols": probes.report(operations, [("during", begin, finish)])}, slo)


def check_soak(slo, record, root):
    if not record:
        return outcome("incomplete", reason="missing sustained capacity evidence")
    quiet = services(read_artifact(root, record["quiet"]), slo)
    service_report = read_artifact(root, record["services"])
    require(record["quiet"]["sha256"] != record["services"]["sha256"], "quiet and soak evidence must differ")
    trace = read_artifact(root, record["measurements"])
    scenarios = ("lru_full", "conntrack_active")
    missing = [key for key in scenarios if trace.get(key) is not True]
    if not any(trace.get(mode) is True for mode in ("rss_single_queue", "rss_multi_queue")):
        missing.append("RSS queue configuration")
    failures = []
    samples = trace["intervals"]
    require(isinstance(samples, list) and samples, "sustain trace has no intervals")
    start = integer(samples[0]["start_ns"], "first sustain start")
    end = start
    minima = dict.fromkeys((*CAPACITY, "sessions"), math.inf)
    overloaded, sampled, management_reserved = False, False, 0
    for interval in samples:
        require(integer(interval["start_ns"], "interval start") == end, "gap or overlap in sustain measurements")
        next_end = integer(interval["end_ns"], "interval end", end + 1)
        duration = next_end - end
        require(duration <= slo["measurement_max_seconds"] * NS, "sustain interval exceeds declared resolution")
        end = next_end
        require(interval["offered_valid"] is True, "generator or offered-load measurement failed")
        for unit, key in CAPACITY.items():
            rate = integer(interval[key], key) * NS // duration
            minima[unit] = min(minima[unit], rate)
        minima["sessions"] = min(minima["sessions"], integer(interval["min_active_sessions"], "active sessions"))
        management = integer(interval["management_requests"], "management requests", 1)
        responses = integer(interval["management_success"], "management success")
        require(responses <= management, "management outcomes exceed requests")
        if responses != management:
            failures.append("management availability")
        factor = integer(interval["sketch_factor"], "recorded sketch factor", 1)
        require(factor <= 256 and not (factor & (factor - 1)), "invalid recorded sketch factor")
        overload = interval.get("overload_active", factor > 1)
        require(type(overload) is bool, "invalid recorded overload flag")
        overloaded |= overload
        sampled |= overload and factor > 1
        management_reserved += integer(interval["mgmt_reserved_passes"], "management reserve admissions")
        for key in ("oom", "softlockup", "event_drops"):
            if integer(interval[key], key):
                failures.append(key)
        if integer(interval["timer_jitter_ns"], "timer jitter") > slo["timer_jitter_ns"]:
            failures.append("timer jitter")
    shortfall = [key for key, val in minima.items() if val < slo[key]]
    if end - start < slo["soak_seconds"] * NS:
        missing.append("sustain duration")
    steady = sustain_services(service_report, trace, start, end, root, slo)
    if steady is None:
        missing.append("probe coverage over sustain interval")
    else:
        failures.extend(name for name, m in steady.items() if not quiet[name]["pass"] or not m["pass"] or
                        m["p99_ms"] > 2 * quiet[name]["p99_ms"])
    if overloaded and not sampled:
        missing.append("observed sketch sampling")
    if not management_reserved:
        missing.append("observed management reserve admission")
    return outcome("fail" if failures else "incomplete" if (missing or shortfall) else "pass",
                   failures=sorted(set(failures)), missing=missing, load_shortfall=shortfall,
                   sustain_seconds=(end - start) / NS, load_minima=minima, quiet=quiet, services=steady)


def assess(plan_path, evidence_path=None):
    raw_plan = plan_path.read_bytes()
    plan = decode_json(raw_plan)
    validate_plan(plan)
    plan_hash = hashlib.sha256(raw_plan).hexdigest()
    evidence = read_json(evidence_path) if evidence_path else {}
    root = evidence_path.resolve().parent if evidence_path else plan_path.resolve().parent
    if evidence_path:
        require(evidence["plan_sha256"] == plan_hash and evidence["gen_id"] == plan["gen_id"] and
                evidence["deployment"] == plan["deployment"], "evidence belongs to another plan, deployment or generation")
    profile = plan["profile"]
    gates = {}
    for gate in GATES[profile]:
        key = f"V{gate}"
        try:
            if gate == 13:
                gates[key] = check_flash(plan, evidence.get("flash", []), root)
            elif gate == 14:
                gates[key] = check_soak(plan["slo"], evidence.get("soak"), root)
            else:
                gates[key] = check_cases(profile, gate, evidence.get("gates", {}).get(key, {}), root)
        except (ValueError, TypeError, KeyError, AttributeError, OverflowError, OSError) as exc:
            gates[key] = outcome("incomplete", reason=f"invalid evidence: {exc}")
    statuses = {g["status"] for g in gates.values()}
    return outcome("fail" if "fail" in statuses else "incomplete" if "incomplete" in statuses else "pass",
                   profile=profile, gen_id=plan["gen_id"], plan_sha256=plan_hash, gates=gates,
                   deployment=plan["deployment"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("--evidence", type=Path)
    args = parser.parse_args(argv)
    try:
        result = assess(args.plan, args.evidence)
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError, OSError) as exc:
        parser.exit(2, f"release_gates: {exc}\n")
    print(json.dumps(result, indent=2, allow_nan=False))
    return {"pass": 0, "fail": 1, "incomplete": 2}[result["status"]]


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Multi-run controlled benchmark comparing LAPIS `demo` vs `production` profiles.

Runs `tests/target_bench_live.py` across N independent repetitions with identical parameters
and matched seeds, aggregates cross-run Mean / SD / P95 / P99, computes paired deltas,
saves raw/aggregated artifacts (JSON, CSV, Markdown), and determines automated LULUS/GAGAL verdict.
"""

import argparse
import csv
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "experiments" / "benchmarks" / "micro"))

import target_bench_live as tbl  # noqa: E402


def _stat_summary(values: list[float | int | None]) -> dict | None:
    vals = [float(v) for v in values if v is not None and math.isfinite(float(v))]
    if not vals:
        return None
    sd = statistics.stdev(vals) if len(vals) >= 2 else 0.0
    return {
        "n": len(vals),
        "mean": round(statistics.mean(vals), 3),
        "sd": round(sd, 3),
        "min": round(min(vals), 3),
        "p50": tbl.percentile(vals, 50.0),
        "p95": tbl.percentile(vals, 95.0),
        "p99": tbl.percentile(vals, 99.0),
        "max": round(max(vals), 3),
    }


def load_pooled_rtts_from_csv(csv_paths: list[Path]) -> dict[str, list[float]]:
    """Read raw RTTs grouped by tx_class across multiple runs' raw_transactions.csv files."""
    buckets: dict[str, list[float]] = {
        "baseline_verified": [],
        "verified_steady": [],
        "initial_challenge": [],
        "rechallenge_post_ttl": [],
        "all_legit_attack": [],
    }
    for path in csv_paths:
        if not path.is_file():
            continue
        with path.open("r", newline="") as fh:
            for row in csv.DictReader(fh):
                if row.get("ok") not in ("True", "true", "1"):
                    continue
                rtt_str = row.get("rtt_ms", "")
                if not rtt_str:
                    continue
                rtt = float(rtt_str)
                tx_cls = row.get("tx_class", "")
                if tx_cls in buckets:
                    buckets[tx_cls].append(rtt)
                if row.get("phase") == "attack":
                    buckets["all_legit_attack"].append(rtt)
    return buckets


def _extract_run_flat(summary: dict, rep_idx: int) -> dict:
    m = summary["metrics"]
    legit = m["legit_traffic"]
    non_legit = m["non_legit_mitigation"]
    rechal = summary["rechallenge_proof"]
    gen = m["generator_sent"]
    rx = m["xdp_hook_received"]
    atk_v = m["xdp_verdict_breakdown"]["attack_phase"]
    return {
        "profile": summary["profile"],
        "repeat": rep_idx,
        "seed": summary["params"]["seed"],
        "status": summary["evaluation"]["status"],
        "passed": summary["evaluation"]["passed"],
        "legit_overall_sr_pct": legit["all_legit_combined"]["success_pct"],
        "baseline_sr_pct": legit["baseline"]["success_pct"],
        "verified_steady_sr_pct": legit["attack_verified_steady"]["success_pct"],
        "verified_false_drop_pct": legit["attack_verified_steady"]["false_drop_pct"],
        "verified_p50_ms": legit["attack_verified_steady"]["latency_ms"]["p50_ms"],
        "verified_p95_ms": legit["attack_verified_steady"]["latency_ms"]["p95_ms"],
        "verified_p99_ms": legit["attack_verified_steady"]["latency_ms"]["p99_ms"],
        "fresh_challenge_sr_pct": legit["attack_fresh_challenge"]["success_pct"],
        "fresh_challenge_p95_ms": legit["attack_fresh_challenge"]["latency_ms"]["p95_ms"],
        "fresh_challenge_p99_ms": legit["attack_fresh_challenge"]["latency_ms"]["p99_ms"],
        "rechallenge_sr_pct": legit["attack_rechallenge_post_ttl"]["success_pct"],
        "rechallenge_p95_ms": legit["attack_rechallenge_post_ttl"]["latency_ms"]["p95_ms"],
        "rechallenge_p99_ms": legit["attack_rechallenge_post_ttl"]["latency_ms"]["p99_ms"],
        "peers_with_bpf_grant_renewal": rechal["peers_with_bpf_grant_renewal"],
        "total_bpf_grant_renewals": rechal["total_bpf_grant_renewals"],
        "client_rechallenge_succeeded": rechal["client_rechallenge_txns_succeeded"],
        "challenge_ok_total": rechal["challenge_ok_total"],
        "challenge_ok_above_initial": rechal["challenge_ok_above_initial_peers"],
        "attack_pkts_sent": gen["attack_pkts_sent"],
        "attack_xdp_rx": rx["attack_xdp_rx"],
        "attack_pkts_arrived_xdp_est": rx["attack_pkts_arrived_xdp_est"],
        "xdp_pass_attack": atk_v["pass"],
        "xdp_tx_attack": atk_v["tx"],
        "xdp_drop_attack": atk_v["drop"],
        "policy_drops_attack": non_legit["policy_drops"],
        "challenge_rst_absorbed": atk_v["drop_accounting"]["challenge_rst_absorbed"],
        "drop_accounting_gap": atk_v["drop_accounting"]["accounting_gap"],
        "attack_mitigation_ratio_pct": non_legit["attack_mitigation_ratio_pct"],
        "attack_drop_only_ratio_pct": non_legit["attack_drop_only_ratio_pct"],
        "attack_app_conns": non_legit["attack_app_connections_admitted"],
        "xdp_aborted_attack": atk_v["aborted"],
    }


def aggregate_profile_runs(
    profile: str,
    run_summaries: list[dict],
    pooled_rtts: dict[str, list[float]] | None = None,
) -> dict:
    flats = [_extract_run_flat(s, idx + 1) for idx, s in enumerate(run_summaries)]
    metric_keys = (
        "legit_overall_sr_pct",
        "baseline_sr_pct",
        "verified_steady_sr_pct",
        "verified_false_drop_pct",
        "verified_p50_ms",
        "verified_p95_ms",
        "verified_p99_ms",
        "fresh_challenge_sr_pct",
        "fresh_challenge_p95_ms",
        "fresh_challenge_p99_ms",
        "rechallenge_sr_pct",
        "rechallenge_p95_ms",
        "rechallenge_p99_ms",
        "peers_with_bpf_grant_renewal",
        "total_bpf_grant_renewals",
        "client_rechallenge_succeeded",
        "challenge_ok_total",
        "challenge_ok_above_initial",
        "attack_pkts_sent",
        "attack_xdp_rx",
        "attack_pkts_arrived_xdp_est",
        "xdp_pass_attack",
        "xdp_tx_attack",
        "xdp_drop_attack",
        "policy_drops_attack",
        "challenge_rst_absorbed",
        "attack_mitigation_ratio_pct",
        "attack_drop_only_ratio_pct",
        "attack_app_conns",
    )
    run_stats = {k: _stat_summary([f[k] for f in flats]) for k in metric_keys}
    pooled_stats = {}
    if pooled_rtts:
        for k, vals in pooled_rtts.items():
            pooled_stats[k] = tbl.compute_latency_stats(vals)

    return {
        "profile": profile,
        "runs_count": len(run_summaries),
        "runs_passed": sum(1 for f in flats if f["passed"]),
        "run_level_stats": run_stats,
        "pooled_transaction_latency_ms": pooled_stats,
        "per_run_flat": flats,
    }


def evaluate_comparison_gates(agg_profile: dict, thresholds: dict) -> dict:
    """Evaluate automated LULUS/GAGAL gates across N runs of a profile."""
    rs = agg_profile["run_level_stats"]
    runs_count = agg_profile["runs_count"]
    runs_passed = agg_profile["runs_passed"]

    legit_sr_min = rs["legit_overall_sr_pct"]["min"] if rs.get("legit_overall_sr_pct") else 0.0
    legit_sr_mean = rs["legit_overall_sr_pct"]["mean"] if rs.get("legit_overall_sr_pct") else 0.0
    false_drop_max = rs["verified_false_drop_pct"]["max"] if rs.get("verified_false_drop_pct") else 100.0
    verified_p99_p99 = rs["verified_p99_ms"]["p99"] if rs.get("verified_p99_ms") else None
    verified_p99_mean = rs["verified_p99_ms"]["mean"] if rs.get("verified_p99_ms") else None
    attack_mit_min = rs["attack_mitigation_ratio_pct"]["min"] if rs.get("attack_mitigation_ratio_pct") else 0.0
    attack_app_max = rs["attack_app_conns"]["max"] if rs.get("attack_app_conns") else 999999
    rechal_min_peers = rs["peers_with_bpf_grant_renewal"]["min"] if rs.get("peers_with_bpf_grant_renewal") else 0
    chal_above_min = rs["challenge_ok_above_initial"]["min"] if rs.get("challenge_ok_above_initial") else 0

    gates = [
        {
            "name": "all_individual_runs_passed",
            "actual": f"{runs_passed}/{runs_count}",
            "threshold": f"{runs_count}/{runs_count}",
            "passed": runs_count > 0 and runs_passed == runs_count,
        },
        {
            "name": "cross_run_min_legit_success_rate",
            "actual": legit_sr_min,
            "mean": legit_sr_mean,
            "threshold": f">= {thresholds['min_legit_sr_pct']}%",
            "passed": legit_sr_min >= float(thresholds["min_legit_sr_pct"]),
        },
        {
            "name": "cross_run_verified_false_drop",
            "actual": false_drop_max,
            "threshold": f"<= {thresholds['max_verified_false_drop_pct']}%",
            "passed": false_drop_max <= float(thresholds["max_verified_false_drop_pct"]),
        },
        {
            "name": "cross_run_verified_p99_latency_ms",
            "actual": verified_p99_p99,
            "mean": verified_p99_mean,
            "threshold": f"<= {thresholds['max_verified_p99_ms']} ms",
            "passed": verified_p99_p99 is not None and float(verified_p99_p99) <= float(thresholds["max_verified_p99_ms"]),
        },
        {
            "name": "cross_run_grant_expiry_rechallenge",
            "actual": {"min_bpf_renewed_peers": rechal_min_peers, "min_challenge_ok_above_initial": chal_above_min},
            "threshold": "all runs renew grants and challenge_ok > initial peers",
            "passed": rechal_min_peers >= 1 and chal_above_min > 0,
        },
        {
            "name": "cross_run_attack_mitigation_ratio",
            "actual": attack_mit_min,
            "threshold": f">= {thresholds['min_attack_mitigation_pct']}%",
            "passed": attack_mit_min >= float(thresholds["min_attack_mitigation_pct"]),
        },
        {
            "name": "cross_run_attack_app_connections_admitted",
            "actual": attack_app_max,
            "threshold": f"<= {thresholds['max_attack_app_conns']}",
            "passed": attack_app_max <= int(thresholds["max_attack_app_conns"]),
        },
    ]
    passed = all(g["passed"] for g in gates)
    return {
        "status": "LULUS" if passed else "GAGAL",
        "passed": passed,
        "gates": gates,
    }


def compute_paired_delta(demo_agg: dict, prod_agg: dict) -> dict:
    """Compute matched-seed paired difference (`production - demo`) across repeated runs."""
    demo_by_seed = {r["seed"]: r for r in demo_agg["per_run_flat"]}
    prod_by_seed = {r["seed"]: r for r in prod_agg["per_run_flat"]}
    shared_seeds = sorted(set(demo_by_seed) & set(prod_by_seed))
    metrics = (
        "legit_overall_sr_pct",
        "verified_false_drop_pct",
        "verified_p50_ms",
        "verified_p95_ms",
        "verified_p99_ms",
        "fresh_challenge_p99_ms",
        "rechallenge_p99_ms",
        "attack_mitigation_ratio_pct",
        "challenge_ok_total",
        "peers_with_bpf_grant_renewal",
    )
    deltas = {}
    for m in metrics:
        diffs = []
        for s in shared_seeds:
            dv = demo_by_seed[s].get(m)
            pv = prod_by_seed[s].get(m)
            if dv is not None and pv is not None:
                diffs.append(float(pv) - float(dv))
        deltas[m] = _stat_summary(diffs)
    return {
        "paired_seeds": shared_seeds,
        "delta_production_minus_demo": deltas,
    }


def _fmt_stat(stat: dict | None, suffix: str = "") -> str:
    if not stat:
        return "-"
    return f"{stat['mean']:.3f} ± {stat['sd']:.3f}{suffix} (P95={stat['p95']}, P99={stat['p99']})"


def render_comparison_markdown(report: dict) -> str:
    params = report["environment_params"]
    lines = [
        "# LAPIS Profile Comparison Report (`demo` vs `production`)",
        "",
        f"- **Generated UTC**: `{report['generated_utc']}`",
        f"- **Overall Verdict**: **{report['overall_status']}**",
        f"- **Kernel / CPUs**: `{params['kernel']}` / `{params['cpus']}` CPUs",
        f"- **Pairing**: `{params['pairing']}`, `runs={params['runs']}`, `seed_base={params['seed_base']}`",
        f"- **Controlled Parameters**: `mode={params['mode']}`, `duration={params['duration']}s`, "
        f"`grant_ttl={params['grant_ttl']}s`, `verified_peers={params['verified_peers']}`, "
        f"`challenge_peers={params['challenge_peers']}`, `flood_pps={params['flood_pps']}`, `model={params['model']}`",
        "",
        "## 1. Automated Gate Verdict (`LULUS` / `GAGAL`)",
        "",
        "| Profile | Runs Passed | Status | Failed Gates |",
        "|---|---:|---|---|",
    ]
    for prof, ev in report["profile_evaluations"].items():
        agg = report["profiles"][prof]
        failed = [g["name"] for g in ev["gates"] if not g["passed"]]
        lines.append(
            f"| `{prof}` | {agg['runs_passed']}/{agg['runs_count']} | **{ev['status']}** | "
            f"{', '.join(failed) if failed else '-'} |"
        )

    lines += [
        "",
        "## 2. Cross-Run Summary (`mean ± sd`, `P95`, `P99` across runs)",
        "",
        "| Metric | `demo` | `production` |",
        "|---|---|---|",
    ]
    d_rs = report["profiles"].get("demo", {}).get("run_level_stats", {})
    p_rs = report["profiles"].get("production", {}).get("run_level_stats", {})
    metric_rows = [
        ("Legit Overall SR (%)", "legit_overall_sr_pct", "%"),
        ("Verified False-Drop (%)", "verified_false_drop_pct", "%"),
        ("Verified Steady P50 (ms)", "verified_p50_ms", " ms"),
        ("Verified Steady P95 (ms)", "verified_p95_ms", " ms"),
        ("Verified Steady P99 (ms)", "verified_p99_ms", " ms"),
        ("Fresh Challenge P99 (ms)", "fresh_challenge_p99_ms", " ms"),
        ("Post-TTL Re-Challenge P99 (ms)", "rechallenge_p99_ms", " ms"),
        ("Peers w/ BPF Grant Renewal", "peers_with_bpf_grant_renewal", ""),
        ("challenge_ok Total", "challenge_ok_total", ""),
        ("Attack Mitigation Ratio (%)", "attack_mitigation_ratio_pct", "%"),
        ("Attack App Conns Admitted", "attack_app_conns", ""),
    ]
    for label, key, sfx in metric_rows:
        lines.append(f"| {label} | {_fmt_stat(d_rs.get(key), sfx)} | {_fmt_stat(p_rs.get(key), sfx)} |")

    lines += [
        "",
        "## 3. Pooled Raw Transaction Latency (`all N runs combined`)",
        "",
        "| Profile | Txn Class | Count | Mean (ms) | P50 (ms) | P95 (ms) | P99 (ms) | Max (ms) |",
        "|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    for prof, agg in report["profiles"].items():
        for cls_key in ("baseline_verified", "verified_steady", "initial_challenge", "rechallenge_post_ttl"):
            st = (agg.get("pooled_transaction_latency_ms") or {}).get(cls_key) or {}
            lines.append(
                f"| `{prof}` | `{cls_key}` | {st.get('count', 0)} | {st.get('mean_ms', '-')} | "
                f"{st.get('p50_ms', '-')} | {st.get('p95_ms', '-')} | {st.get('p99_ms', '-')} | {st.get('max_ms', '-')} |"
            )

    lines += [
        "",
        "## 4. Per-Run Detail: Traffic Separation, XDP Verdicts & Re-Challenge Proof",
        "",
        "| Profile | Run | Seed | Status | Legit SR% | False Drop% | Ver P99 (ms) | Atk Sent | XDP RX (Atk) | XDP_PASS | XDP_TX | XDP_DROP (Policy / ChalRST) | Mit Ratio% | BPF Renewed Peers | `challenge_ok` |",
        "|---|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|",
    ]
    for prof, agg in report["profiles"].items():
        for f in agg["per_run_flat"]:
            lines.append(
                f"| `{prof}` | {f['repeat']} | {f['seed']} | **{f['status']}** | "
                f"{f['legit_overall_sr_pct']:.2f}% | {f['verified_false_drop_pct']:.3f}% | "
                f"{f['verified_p99_ms']} | {f['attack_pkts_sent']} | {f['attack_xdp_rx']} | "
                f"{f['xdp_pass_attack']} | {f['xdp_tx_attack']} | "
                f"{f['xdp_drop_attack']} ({f['policy_drops_attack']} / {f['challenge_rst_absorbed']}) | "
                f"{f['attack_mitigation_ratio_pct']:.2f}% | {f['peers_with_bpf_grant_renewal']} | {f['challenge_ok_total']} |"
            )

    if report.get("paired_delta"):
        lines += [
            "",
            "## 5. Paired Difference (`production - demo` on matched seeds)",
            "",
            "| Metric | Mean Delta | SD | Min | Max |",
            "|---|---:|---:|---:|---:|",
        ]
        for k, st in report["paired_delta"]["delta_production_minus_demo"].items():
            if st:
                lines.append(f"| `{k}` | {st['mean']:+.4f} | {st['sd']:.4f} | {st['min']:+.4f} | {st['max']:+.4f} |")

    return "\n".join(lines) + "\n"


def _write_all_runs_csv(path: Path, profiles: dict[str, dict]):
    rows = []
    for agg in profiles.values():
        rows.extend(agg["per_run_flat"])
    if not rows:
        return
    fieldnames = list(rows[0].keys())
    with path.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fieldnames)
        w.writeheader()
        for r in rows:
            w.writerow(r)


def _run_single_isolated(
    profile: str,
    build_dir: Path,
    rep_idx: int,
    seed: int,
    args: argparse.Namespace,
    run_artifacts_dir: Path,
) -> dict:
    cmd = [
        "sudo", "-n",
        "/usr/bin/unshare", "--mount", "--net", "--propagation", "private",
        "/usr/bin/python3", str(ROOT / "experiments" / "benchmarks" / "micro" / "target_bench_live.py"),
        "--profile", profile,
        "--build-dir", str(build_dir),
        "--mode", args.mode,
        "--model", args.model,
        "--seed", str(seed),
        "--artifacts-dir", str(run_artifacts_dir),
        "--min-legit-sr-pct", str(args.min_legit_sr_pct),
        "--max-verified-p99-ms", str(args.max_verified_p99_ms),
        "--max-verified-false-drop-pct", str(args.max_verified_false_drop_pct),
        "--min-attack-mitigation-pct", str(args.min_attack_mitigation_pct),
        "--max-attack-app-conns", str(args.max_attack_app_conns),
        "--min-rechallenge-ratio", str(args.min_rechallenge_ratio),
        "--no-fail-exit",
    ]
    for flag, val in (
        ("--duration", args.duration),
        ("--grant-ttl", args.grant_ttl),
        ("--verified-peers", args.verified_peers),
        ("--challenge-peers", args.challenge_peers),
        ("--baseline-txns-per-peer", args.baseline_txns_per_peer),
        ("--flood-pps", args.flood_pps),
        ("--verified-cadence-s", args.verified_cadence_s),
        ("--challenge-concurrency", args.challenge_concurrency),
        ("--challenge-followups", args.challenge_followups),
    ):
        if val is not None:
            cmd.extend([flag, str(val)])

    timeout_s = max(180, int((args.duration or tbl.MODE_PRESETS[args.mode]["duration"]) * 2.5 + 90))
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Run failed for profile={profile} repeat={rep_idx} (rc={proc.returncode}):\n"
            f"STDOUT: {proc.stdout[-1000:]}\nSTDERR: {proc.stderr[-1000:]}"
        )
    summary_file = run_artifacts_dir / "run_summary.json"
    if not summary_file.is_file():
        raise RuntimeError(f"Missing {summary_file} after run")
    return json.loads(summary_file.read_text())


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--profiles", nargs="+", choices=("demo", "production"), default=["demo", "production"])
    p.add_argument("--demo-build", type=Path, default=ROOT / "build")
    p.add_argument("--production-build", type=Path, default=ROOT / "build-production")
    p.add_argument("--runs", type=int, default=3, help="Number of independent repetitions per profile")
    p.add_argument("--mode", choices=("sustained", "quick"), default="sustained")
    p.add_argument("--duration", type=float, default=None)
    p.add_argument("--grant-ttl", type=int, default=None)
    p.add_argument("--verified-peers", type=int, default=None)
    p.add_argument("--challenge-peers", type=int, default=None)
    p.add_argument("--baseline-txns-per-peer", type=int, default=None)
    p.add_argument("--flood-pps", type=int, default=None)
    p.add_argument("--verified-cadence-s", type=float, default=None)
    p.add_argument("--challenge-concurrency", type=int, default=None)
    p.add_argument("--challenge-followups", type=int, default=None)
    p.add_argument("--model", default="r")
    p.add_argument("--seed-base", type=int, default=202601)
    p.add_argument("--pairing", choices=("interleaved", "sequential"), default="interleaved")
    p.add_argument("--cooldown-s", type=float, default=2.0)
    p.add_argument("--min-legit-sr-pct", type=float, default=99.5)
    p.add_argument("--max-verified-p99-ms", type=float, default=50.0)
    p.add_argument("--max-verified-false-drop-pct", type=float, default=0.0)
    p.add_argument("--min-attack-mitigation-pct", type=float, default=95.0)
    p.add_argument("--max-attack-app-conns", type=int, default=0)
    p.add_argument("--min-rechallenge-ratio", type=float, default=0.5)
    p.add_argument("--out-dir", type=Path, default=None)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.runs < 1:
        raise SystemExit("--runs must be >= 1")
    if subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode != 0:
        raise SystemExit("Passwordless sudo (`sudo -n true`) is required for isolated namespace execution.")

    build_map = {
        "demo": args.demo_build.resolve(),
        "production": args.production_build.resolve(),
    }
    for prof in args.profiles:
        bdir = build_map[prof]
        for fname in ("lapis_run", "lapis.bpf.o", "xdp_pass.bpf.o"):
            if not (bdir / fname).is_file():
                raise SystemExit(f"Missing {bdir / fname} for profile={prof}. Build it first.")

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = (args.out_dir or (ROOT / "experiments/results" / f"profile_compare_{stamp}")).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    schedule: list[tuple[str, int, int]] = []
    if args.pairing == "interleaved":
        for rep in range(1, args.runs + 1):
            seed = args.seed_base + rep - 1
            for prof in args.profiles:
                schedule.append((prof, rep, seed))
    else:
        for prof in args.profiles:
            for rep in range(1, args.runs + 1):
                seed = args.seed_base + rep - 1
                schedule.append((prof, rep, seed))

    summaries_by_profile: dict[str, list[dict]] = {p: [] for p in args.profiles}
    csvs_by_profile: dict[str, list[Path]] = {p: [] for p in args.profiles}

    for idx, (prof, rep, seed) in enumerate(schedule):
        run_art = out_dir / prof / f"run_{rep}"
        print(f"[{idx + 1}/{len(schedule)}] Running profile={prof} repeat={rep}/{args.runs} seed={seed}...", flush=True)
        summary = _run_single_isolated(prof, build_map[prof], rep, seed, args, run_art)
        summaries_by_profile[prof].append(summary)
        csvs_by_profile[prof].append(run_art / "raw_transactions.csv")
        m = summary["metrics"]
        print(
            f"  -> status={summary['evaluation']['status']} "
            f"legit_sr={m['legit_traffic']['all_legit_combined']['success_pct']}% "
            f"ver_p99={m['legit_traffic']['attack_verified_steady']['latency_ms']['p99_ms']}ms "
            f"mit={m['non_legit_mitigation']['attack_mitigation_ratio_pct']}% "
            f"bpf_renewed={summary['rechallenge_proof']['peers_with_bpf_grant_renewal']} "
            f"chal_ok={summary['rechallenge_proof']['challenge_ok_total']}",
            flush=True,
        )
        if idx + 1 < len(schedule) and args.cooldown_s > 0:
            time.sleep(args.cooldown_s)

    thresholds = {
        "min_legit_sr_pct": args.min_legit_sr_pct,
        "max_verified_p99_ms": args.max_verified_p99_ms,
        "max_verified_false_drop_pct": args.max_verified_false_drop_pct,
        "min_attack_mitigation_pct": args.min_attack_mitigation_pct,
        "max_attack_app_conns": args.max_attack_app_conns,
        "min_rechallenge_ratio": args.min_rechallenge_ratio,
    }
    preset = tbl.MODE_PRESETS[args.mode]
    env_params = {
        "mode": args.mode,
        "duration": args.duration if args.duration is not None else preset["duration"],
        "grant_ttl": args.grant_ttl if args.grant_ttl is not None else preset["grant_ttl"],
        "verified_peers": args.verified_peers if args.verified_peers is not None else preset["verified_peers"],
        "challenge_peers": args.challenge_peers if args.challenge_peers is not None else preset["challenge_peers"],
        "baseline_txns_per_peer": (
            args.baseline_txns_per_peer
            if args.baseline_txns_per_peer is not None else preset["baseline_txns_per_peer"]
        ),
        "flood_pps": args.flood_pps if args.flood_pps is not None else preset["flood_pps"],
        "verified_cadence_s": (
            args.verified_cadence_s if args.verified_cadence_s is not None else preset["verified_cadence_s"]
        ),
        "challenge_concurrency": (
            args.challenge_concurrency if args.challenge_concurrency is not None else preset["challenge_concurrency"]
        ),
        "challenge_followups": (
            args.challenge_followups if args.challenge_followups is not None else preset["challenge_followups"]
        ),
        "model": args.model,
        "runs": args.runs,
        "seed_base": args.seed_base,
        "pairing": args.pairing,
        "kernel": os.uname().release,
        "cpus": os.cpu_count(),
    }

    agg_profiles = {}
    evals = {}
    for prof in args.profiles:
        pooled = load_pooled_rtts_from_csv(csvs_by_profile[prof])
        agg = aggregate_profile_runs(prof, summaries_by_profile[prof], pooled)
        agg_profiles[prof] = agg
        evals[prof] = evaluate_comparison_gates(agg, thresholds)

    paired = None
    if "demo" in agg_profiles and "production" in agg_profiles:
        paired = compute_paired_delta(agg_profiles["demo"], agg_profiles["production"])

    overall_passed = all(ev["passed"] for ev in evals.values())
    report = {
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "overall_status": "LULUS" if overall_passed else "GAGAL",
        "overall_passed": overall_passed,
        "environment_params": env_params,
        "thresholds": thresholds,
        "profiles": agg_profiles,
        "profile_evaluations": evals,
        "paired_delta": paired,
    }

    (out_dir / "comparison_report.json").write_text(json.dumps(report, indent=2) + "\n")
    (out_dir / "comparison_report.md").write_text(render_comparison_markdown(report))
    _write_all_runs_csv(out_dir / "all_runs_summary.csv", agg_profiles)

    print(f"\nComparison complete: overall_status={report['overall_status']} -> {out_dir}", flush=True)
    return 0 if overall_passed else 1


if __name__ == "__main__":
    sys.exit(main())

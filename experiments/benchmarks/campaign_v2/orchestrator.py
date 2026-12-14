"""Plan LAPIS campaigns and evaluate recorded measurements."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from . import live_exec, manifest, metrics_v2, scenarios_v2

COMPARISON_METRICS = (
    "security.pure_benign_bsr_pct", "security.cgnat_benign_bsr_pct", "security.adr_pct",
    "security.collateral_false_block_pct", "classification.macro_epoch.macro_average_recall",
    "classification.micro_source.macro_average_recall",
)


def resolve_binary(name, *, root=manifest.ROOT, environ=None, sbin=Path("/usr/local/sbin")):
    if name not in {"lapis_run", "lapisctl"}:
        raise ValueError(f"unknown LAPIS executable {name}")
    environ = os.environ if environ is None else environ
    configured = environ.get("LAPIS_BIN_DIR")
    paths = [sbin / name, root / "build" / name]
    if configured:
        paths.insert(0, Path(configured).resolve() / name)
    return next((path for path in paths if path.is_file() and os.access(path, os.X_OK)), paths[-1])


def protocol_digest(protocol):
    payload = json.dumps(protocol, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


def resume_result(path, run, digest):
    if not path.is_file():
        return None
    try:
        recorded = manifest.read_json(path)
        if (recorded.get("status") == "valid" and recorded.get("run") == run
                and recorded.get("protocol_sha256") == digest and isinstance(recorded["metrics"], dict)):
            return recorded
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return None
    return None


def analyze_run(protocol, run, archived):
    manifest.require(archived["run_id"] == run["run_id"] and archived["seed"] == run["seed"]
                     and archived["engine"] == run["engine"], "evidence does not identify this run")
    evidence_head = archived["git_head"]
    manifest.require(isinstance(evidence_head, str) and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}",
                                                                     evidence_head),
                     "invalid evidence Git HEAD")
    hardware = archived["hardware_profile"]
    manifest.require(hardware in protocol["hardware_profiles"], "unknown evidence hardware profile")
    preflight = archived["preflight"]
    manifest.require(type(preflight["ok"]) is bool, "preflight must state its result")
    ethtool = archived.get("ethtool_k", {})
    expected_ports = {
        "inline": {"node1:ens21", "node2:ens18", "node2:ens20", "node3:ens18"},
        "host": {"node1:ens21", "node2:ens18"},
        "offline": set(),
    }[run["topology"]]
    if preflight["ok"]:
        manifest.require(expected_ports <= ethtool.keys() and
                         all(isinstance(ethtool[port], str) and ethtool[port].strip()
                             for port in expected_ports), "missing ethtool -k snapshot")
    result = {"git_head": evidence_head, "hardware_profile": hardware,
              "hardware_profile_spec": protocol["hardware_profiles"][hardware],
              "ethtool_k": ethtool, "preflight": preflight}
    if not preflight["ok"]:
        return {**result, "status": "invalid", "invalid_reasons": ["preflight_failed"], "metrics": {}}
    if archived.get("invalid_reasons"):
        reasons = [str(r) for r in archived["invalid_reasons"]]
        out = {**result, "status": "invalid", "invalid_reasons": reasons, "metrics": {}}
        if archived.get("evidence_error"):
            out["evidence_error"] = str(archived["evidence_error"])
        return out
    calibration = archived["calibration"]
    for flag in ("target_saturated_first", "unexpected_crash"):
        manifest.require(type(calibration[flag]) is bool, f"calibration must state {flag}")
    generator_tx_loss_pct = (None if run["topology"] == "offline"
                             else metrics_v2.generator_loss_pct(**calibration["generator"]))
    validity = metrics_v2.validity(
        generator_tx_loss_pct=0 if generator_tx_loss_pct is None else generator_tx_loss_pct,
        target_saturated_first=calibration["target_saturated_first"], preflight_ok=True,
        unexpected_crash=calibration["unexpected_crash"],
    )
    result = {**result, **validity, "generator_tx_loss_pct": generator_tx_loss_pct, "metrics": {}}
    if validity["status"] == "valid":
        try:
            result["metrics"] = scenarios_v2.evaluate_measurements(protocol, run, archived)
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            result.update(status="invalid", invalid_reasons=["unusable_measurements"],
                          evidence_error=str(exc))
    return result


def run_evidence(protocol, plans, *, evidence_dir, out_dir, resume):
    digest = protocol_digest(protocol)
    analyzer_head = manifest.git_head()
    rows = []
    invalid = skipped = completed = 0
    for run in plans:
        if run["status"] != "ready":
            continue
        target = out_dir / run["run_id"] / "run_manifest.json"
        existing = resume_result(target, run, digest) if resume else None
        if existing is not None:
            skipped += 1
            rows.append({**run, **existing})
            continue
        source = evidence_dir / f"{run['run_id']}.json"
        provenance = {
            "run": run, "analyzer_git_head": analyzer_head, "prng_seed": run["seed"],
            "allow_supervised_engines": run["allow_supervised_engines"], "protocol_sha256": digest,
        }
        try:
            archived = manifest.read_json(source)
            result = analyze_run(protocol, run, archived)
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            result = {"status": "invalid", "invalid_reasons": ["unusable_evidence"],
                      "evidence_error": str(exc), "metrics": {}}
        manifest.write_json(target, {**provenance, **result})
        rows.append({**run, **result})
        invalid += result["status"] == "invalid"
        completed += result["status"] == "valid"

    comparisons = [
        row for metric in COMPARISON_METRICS
        for row in metrics_v2.paired_comparisons(rows, ref_engine="lapis-two-tier-rule",
                                                metric=f"metrics.{metric}", protocol=protocol)
    ]
    manifest.write_json(out_dir / "analysis.json", {"completed": completed, "resumed": skipped,
                                                    "invalid": invalid, "comparisons": comparisons})
    print(f"Evidence analyzed: {completed} valid, {skipped} resumed, {invalid} invalid.")
    return int(bool(invalid))


def _parse_repeat_indices(spec: str, max_repeat: int) -> set[int]:
    selected: set[int] = set()
    for part in (spec or "").split(","):
        tok = part.strip()
        if not tok:
            continue
        if "-" in tok:
            lo_s, hi_s = tok.split("-", 1)
            lo, hi = int(lo_s), int(hi_s)
            if lo < 1 or hi < lo or hi > max_repeat:
                raise ValueError(f"repeat index range {tok!r} out of 1..{max_repeat}")
            selected.update(range(lo, hi + 1))
        else:
            idx = int(tok)
            if idx < 1 or idx > max_repeat:
                raise ValueError(f"repeat index {idx} out of 1..{max_repeat}")
            selected.add(idx)
    if not selected:
        raise ValueError("empty --repeat-indices selection")
    return selected


def parser():
    cli = argparse.ArgumentParser(
        description=__doc__,
        epilog=(
            "Each evidence record uses the plan run_id, seed and engine, the measured git_head, "
            "hardware_profile, preflight.ok, ethtool_k keyed by node:interface, calibration, "
            "scenario observations, and measurement samples keyed by metric."
        ),
    )
    cli.add_argument("--profile", choices=("smoke", "core", "extended", "soak"), default="smoke")
    cli.add_argument("--groups", help="comma-separated scenario groups")
    cli.add_argument("--scenarios", help="comma-separated scenario IDs (e.g. S1.1,S1.3)")
    cli.add_argument("--repeats", type=int)
    cli.add_argument("--repeat-indices",
                     help="slice 1-based repeat indices from the full plan without changing run_id/seed (e.g. 1 or 2-5)")
    cli.add_argument("--seed", type=int, default=2026)
    cli.add_argument("--allow-supervised-engines", action="store_true")
    cli.add_argument("--finalist-wire-max", help="comma-separated finalists for the 600-second case")
    cli.add_argument("--soak-seconds", type=int)
    cli.add_argument("--in-domain-retrain", action="store_true")
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--run", action="store_true", help="evaluate archived evidence or execute live campaign")
    mode.add_argument("--validate-only", action="store_true")
    cli.add_argument("--live", action="store_true", help="execute live 3-VM/2-VM scenarios S1-S11 (requires --run)")
    cli.add_argument("--resume", action="store_true")
    cli.add_argument("--evidence-dir", type=Path, help="directory of recorded <run_id>.json files")
    cli.add_argument("--config", type=Path, default=live_exec.DEFAULT_CONFIG_PATH,
                     help="path to testbed config.env for --live execution")
    cli.add_argument("--hardware-profile", default="virtio_single_queue",
                     help="declared hardware profile for --live manifests")
    cli.add_argument("--ssh-user", default=None, help="SSH user for benign probes on node1")
    cli.add_argument("--ssh-key", type=Path, default=None, help="SSH key for benign probes on node1")
    cli.add_argument("--out-dir", type=Path,
                     default=manifest.ROOT / "experiments/results/campaign")
    return cli


def main(argv=None):
    cli = parser()
    args = cli.parse_args(argv)
    if args.resume and not args.run:
        cli.error("--resume requires --run")
    if args.live and not args.run:
        cli.error("--live requires --run")
    if args.run and not args.live and (args.evidence_dir is None or not args.evidence_dir.is_dir()):
        cli.error("--run requires --live or an existing --evidence-dir")
    try:
        protocol = manifest.load_protocol()
        if args.validate_only:
            print(f"Protocol valid: {len(protocol['engines'])} configurations, "
                  f"{len(manifest.GROUPS)} groups, {len(protocol['profiles'])} profiles.")
            return 0
        if args.live and args.hardware_profile not in protocol["hardware_profiles"]:
            cli.error(f"unknown --hardware-profile {args.hardware_profile!r}")
        repeats = protocol["profiles"][args.profile]["repeats"] if args.repeats is None else args.repeats
        runs = scenarios_v2.build_plan(
            protocol, args.profile, groups=args.groups.split(",") if args.groups else None,
            repeats=repeats, seed=args.seed, allow_supervised_engines=args.allow_supervised_engines,
            finalist_engines=args.finalist_wire_max.split(",") if args.finalist_wire_max else (),
            soak_seconds=args.soak_seconds, in_domain_retrain=args.in_domain_retrain,
        )
        if args.scenarios:
            wanted_scenarios = {s.strip() for s in args.scenarios.split(",") if s.strip()}
            unknown = sorted(wanted_scenarios - set(protocol["scenarios"]))
            if unknown:
                raise ValueError(f"unknown scenarios: {unknown}")
            runs = [r for r in runs if r["scenario"] in wanted_scenarios]
        if args.repeat_indices:
            max_rep = max((r["repeat"] for r in runs), default=repeats)
            wanted_reps = _parse_repeat_indices(args.repeat_indices, max(max_rep, repeats))
            runs = [r for r in runs if r["repeat"] in wanted_reps]
        budget = scenarios_v2.plan_budget(protocol, args.profile, runs, repeats)
        plan = {"profile": args.profile, "seed": args.seed, "repeats": repeats, **budget,
                "binaries": {binary: str(resolve_binary(binary)) for binary in ("lapis_run", "lapisctl")},
                "runs": runs}
        if args.run:
            if args.live:
                import signal

                def _sigterm_to_exit(_signum, _frame):
                    raise SystemExit(143)

                signal.signal(signal.SIGTERM, _sigterm_to_exit)
            with manifest.testbed_lock():
                manifest.write_json(args.out_dir / "plan.json", plan)
                if args.live:
                    return live_exec.run_live_campaign(
                        protocol, runs,
                        out_dir=args.out_dir,
                        resume=args.resume,
                        config_path=args.config,
                        hardware_profile=args.hardware_profile,
                        ssh_user=args.ssh_user,
                        ssh_key=args.ssh_key,
                        evidence_dir=args.evidence_dir,
                    )
                return run_evidence(protocol, runs, evidence_dir=args.evidence_dir,
                                    out_dir=args.out_dir, resume=args.resume)
        manifest.write_json(args.out_dir / "plan.json", plan)
    except BlockingIOError:
        print("Campaign invalid: testbed lock contested.", file=sys.stderr)
        return 1
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"Campaign error: {exc}", file=sys.stderr)
        return 1

    name = protocol["profiles"][args.profile]["name"]
    if "reference_budget_hours" in budget:
        duration = f"~{budget['reference_budget_hours']:.1f} hr reference budget"
    else:
        divisor, unit = (60, "min") if args.profile in {"smoke", "soak"} else (3600, "hr")
        duration = f"~{budget['scheduled_seconds'] / divisor:.1f} {unit} scheduled"
    counts = ", ".join(f"{count} {status}" for status, count in sorted(budget["status_counts"].items()))
    print(f"Profile {name} ({args.profile}): {len(runs)} runs, {duration} ({counts}).")
    sustain = sorted({run["schedule"]["sustain_s"] for run in runs
                      if run["variant"].startswith("wire_max")})
    if sustain:
        print("S1.3 Extended Wire-Max sustain: " + ", ".join(f"{period}s" for period in sustain) + ".")
    if "full_matrix_budget_hours_range" in budget:
        low, high = budget["full_matrix_budget_hours_range"]
        print(f"Full Extended matrix reference budget: ~{low}–{high} hr.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

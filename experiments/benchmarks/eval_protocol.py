#!/usr/bin/env python3
"""Centralized, zero-hardcode evaluation protocol loader, validator, and launcher.

Reads all tunable parameters (durations, repeats, PPS rates, warmup/recovery bounds,
seeds, engines, and statistical gates) from a single JSON config file
(`experiments/protocols/eval_protocol.json` by default) so experiments can be adjusted
without editing runner code.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import shlex
import subprocess
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_PATH = ROOT / "experiments" / "protocols" / "eval_protocol.json"


def load_protocol(path: Path | str = DEFAULT_CONFIG_PATH) -> dict[str, Any]:
    cfg_path = Path(path)
    data = json.loads(cfg_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Protocol config must be a JSON object: {cfg_path}")
    return data


def _resolve_repo_path(rel_or_abs: str | Path) -> Path:
    p = Path(rel_or_abs)
    return p.resolve() if p.is_absolute() else (ROOT / p).resolve()


def _wilcoxon_two_sided_min_p(n: int) -> float:
    if n <= 0:
        return 1.0
    return 2.0 * (0.5 ** n)


def validate_protocol(cfg: dict[str, Any]) -> list[str]:
    """Validate scientific, RFC 9411/2544, recovery, and statistical invariants.

    Returns a list of violation strings (empty list means valid).
    """
    errors: list[str] = []

    if "scenarios" in cfg and "profiles" in cfg and "pillar2_network_3vm" not in cfg:
        from experiments.benchmarks.campaign import manifest as campaign_manifest
        try:
            campaign_manifest.validate_protocol(cfg)
        except ValueError as exc:
            errors.append(str(exc))
        return errors

    gates = cfg.get("standards_and_gates") or {}
    stats = cfg.get("statistics") or {}
    p2 = cfg.get("pillar2_network_3vm") or {}
    p3 = cfg.get("pillar3_host_2vm") or {}

    # 1. Protected output directories
    out_root = _resolve_repo_path(cfg.get("output_root", ""))
    for prot in cfg.get("protected_output_dirs") or []:
        prot_abs = _resolve_repo_path(prot)
        if out_root == prot_abs or str(out_root).startswith(str(prot_abs) + "/"):
            errors.append(
                f"output_root ({out_root}) overlaps protected directory ({prot_abs})"
            )

    # 2. RFC 9411 sampling & RX gap bounds
    samp_s = float(gates.get("sampling_interval_s", 0))
    samp_max = float(gates.get("rfc9411_sampling_interval_max_s", 2.0))
    if samp_s <= 0 or samp_s >= samp_max:
        errors.append(
            f"sampling_interval_s={samp_s} must be in (0, {samp_max}) per RFC 9411"
        )

    rx_gap_max = float(gates.get("rfc9411_rx_gap_max_pct", 0))
    if rx_gap_max <= 0 or rx_gap_max > 5.0:
        errors.append(
            f"rfc9411_rx_gap_max_pct={rx_gap_max} must be in (0, 5.0] per RFC 9411 §7.6.3.3"
        )

    # 3. Warmup & recovery bounds
    w_min = float(gates.get("warmup_min_s", 0))
    w_max = float(gates.get("warmup_max_s", 0))
    if w_min <= 0 or w_max < w_min:
        errors.append(f"Invalid warmup bounds: warmup_min_s={w_min}, warmup_max_s={w_max}")

    pop_min = int(gates.get("v5_warmup_min_pop_obs", 0))
    if pop_min < 128:
        errors.append(f"v5_warmup_min_pop_obs={pop_min} must be >= 128 (V5_WARMUP_MIN)")

    block_ttl = float(gates.get("v5_block_ttl_s", 30.0))
    rec_margin = float(gates.get("recovery_min_margin_s", 15.0))
    min_rec = block_ttl + rec_margin
    global_rec = float(gates.get("recovery_s", 0))
    if global_rec < min_rec:
        errors.append(
            f"standards_and_gates.recovery_s={global_rec} < block_ttl+margin ({min_rec}s)"
        )

    sustain_min = float(gates.get("rfc9411_sustain_min_s", 300.0))
    sweep_min = float(gates.get("rfc2544_sweep_trial_min_s", 60.0))
    alpha = float(stats.get("alpha", 0.05))
    min_n_w = int(stats.get("min_n_wilcoxon_two_sided", 6))

    # 4. Pillar 2 campaign invariants
    campaigns = p2.get("campaigns") or {}
    for name, c in campaigns.items():
        if not isinstance(c, dict):
            continue
        mode = c.get("statistical_mode", "")
        sustain_s = float(c.get("sustain_s", 0))
        rec_s = float(c.get("recovery_s", global_rec))
        reps = int(c.get("repeats", 0))

        if "recovery_s" in c and rec_s < min_rec:
            errors.append(f"{name}: recovery_s={rec_s} < block_ttl+margin ({min_rec}s)")

        if mode == "confirmatory_wilcoxon_holm":
            if sustain_s < sustain_min:
                errors.append(
                    f"{name}: sustain_s={sustain_s} < rfc9411_sustain_min_s ({sustain_min}s)"
                )
            if reps < min_n_w:
                errors.append(
                    f"{name}: repeats={reps} < min_n_wilcoxon_two_sided ({min_n_w})"
                )
            engines = _campaign_engines(c)
            m_comp = max(1, len(engines) - 1)
            p_min = _wilcoxon_two_sided_min_p(reps)
            holm_floor = alpha / m_comp
            if p_min > holm_floor:
                errors.append(
                    f"{name}: repeats={reps} gives min two-sided Wilcoxon p={p_min:.5f} > "
                    f"Holm-Bonferroni floor alpha/{m_comp}={holm_floor:.5f} "
                    f"(increase repeats or reduce simultaneous confirmatory engines)"
                )
        elif mode == "sweep_with_msr_confirmation":
            if sustain_s < sweep_min:
                errors.append(
                    f"{name}: sweep sustain_s={sustain_s} < rfc2544_sweep_trial_min_s ({sweep_min}s)"
                )
            msr_s = float(c.get("msr_confirm_sustain_s", 0))
            if msr_s < sustain_min:
                errors.append(
                    f"{name}: msr_confirm_sustain_s={msr_s} < rfc9411_sustain_min_s ({sustain_min}s)"
                )
            if reps < min_n_w:
                errors.append(f"{name}: sweep repeats={reps} < {min_n_w}")

    # 5. Pillar 3 campaign invariants
    for name, c in (p3.get("campaigns") or {}).items():
        if not isinstance(c, dict):
            continue
        if float(c.get("sustain_s", 0)) < sustain_min:
            errors.append(
                f"pillar3.{name}: sustain_s={c.get('sustain_s')} < {sustain_min}s"
            )
        if float(c.get("recovery_s", 0)) < min_rec:
            errors.append(
                f"pillar3.{name}: recovery_s={c.get('recovery_s')} < {min_rec}s"
            )
        if int(c.get("repeats", 0)) < min_n_w:
            errors.append(f"pillar3.{name}: repeats={c.get('repeats')} < {min_n_w}")

    return errors


def _campaign_engines(c: dict[str, Any]) -> list[str]:
    if "engines" in c:
        return list(c["engines"])
    eng = list(c.get("primary_engines") or [])
    if c.get("use_extended_engines"):
        eng.extend(c.get("extended_engines") or [])
    return eng


def _resolve_msr_pps(cfg: dict[str, Any]) -> int:
    """Determine Maximum Sustainable Rate from N3 sweep summary, or fallback to config default."""
    out_root = _resolve_repo_path(cfg["output_root"])
    c = cfg["pillar2_network_3vm"]["campaigns"]["N3_breaking_point_sweep"]
    rx_max = float(cfg["standards_and_gates"]["rfc9411_rx_gap_max_pct"])
    sweep_json = out_root / c["out_subdir"] / "breaking_summary.json"
    if sweep_json.is_file():
        try:
            rows = json.loads(sweep_json.read_text(encoding="utf-8"))
            valid_rates = []
            for pps in c["pps_list"]:
                if int(pps) <= 0:
                    continue
                lapis_rows = [
                    r for r in rows
                    if isinstance(r, dict)
                    and r.get("target_pps") == int(pps)
                    and r.get("engine") in ("lapis-two-tier-rule", "lapis-v5-twotier")
                ]
                if lapis_rows and all(
                    r.get("rx_gap_pct") is not None and abs(float(r["rx_gap_pct"])) < rx_max
                    for r in lapis_rows
                ):
                    valid_rates.append(int(pps))
            if valid_rates:
                return max(valid_rates)
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            pass
    return int(c.get("msr_confirm_default_pps", 50000))


def verify_stage0_smoke(cfg: dict[str, Any], smoke_dir: Path | None = None) -> tuple[bool, list[str]]:
    """Verify Stage 0 smoke output meets zero-gen-miss, RX gap, ml_ready, and recovery gates."""
    out_root = _resolve_repo_path(cfg["output_root"])
    gates = cfg["standards_and_gates"]
    s0 = cfg["stage0_preflight"]
    s_dir = smoke_dir or (out_root / "stage0_smoke")
    sum_path = s_dir / "multi5_summary.json"
    reasons: list[str] = []
    if not sum_path.is_file():
        return False, [f"Missing Stage 0 smoke summary: {sum_path}"]
    rows = json.loads(sum_path.read_text(encoding="utf-8"))
    if not isinstance(rows, list) or len(rows) < len(s0["smoke_engines"]):
        reasons.append(f"Expected >= {len(s0['smoke_engines'])} smoke rows, found {len(rows) if isinstance(rows, list) else 0}")
    rx_max = float(gates["rfc9411_rx_gap_max_pct"])
    req_zero_miss = bool(gates.get("require_zero_gen_miss_in_stage0", True))
    for r in rows if isinstance(rows, list) else []:
        rid = r.get("run_id", "?")
        if req_zero_miss and int(r.get("benign_generator_miss") or 0) > 0:
            reasons.append(f"{rid}: benign_generator_miss={r.get('benign_generator_miss')} > 0")
        gap = r.get("rx_gap_pct")
        if gap is None or abs(float(gap)) >= rx_max:
            reasons.append(f"{rid}: rx_gap_pct={gap} exceeds < {rx_max}%")
        if r.get("ml_ready_gate_ok") is False:
            reasons.append(f"{rid}: ml_ready_gate_ok=False")
        rec = r.get("recovery") or {}
        if rec.get("recovery_stuck_blocks") not in (None, 0):
            reasons.append(f"{rid}: recovery_stuck_blocks={rec.get('recovery_stuck_blocks')}")
    return len(reasons) == 0, reasons


@contextmanager
def _monitoring_guard(cfg: dict[str, Any], active: bool):
    services = list(cfg["standards_and_gates"].get("manage_monitoring_services") or [])
    if not active or not services:
        yield
        return
    stopped: list[str] = []
    try:
        for svc in services:
            rc = subprocess.run(["systemctl", "is-active", "--quiet", svc]).returncode
            if rc == 0:
                subprocess.run(["sudo", "-n", "systemctl", "stop", svc], check=False)
                stopped.append(svc)
        yield
    finally:
        for svc in stopped:
            subprocess.run(["sudo", "-n", "systemctl", "start", svc], check=False)


def build_stage_commands(
    cfg: dict[str, Any],
    stage: str,
    *,
    config_path: Path = DEFAULT_CONFIG_PATH,
    resume: bool = False,
    dry_run: bool = False,
) -> list[list[str]]:
    """Construct exact CLI commands from the JSON protocol with zero hardcoded numbers."""
    out_root = _resolve_repo_path(cfg["output_root"])
    gates = cfg["standards_and_gates"]
    stats = cfg["statistics"]
    p1 = cfg["pillar1_ml"]
    p2 = cfg["pillar2_network_3vm"]
    p3 = cfg["pillar3_host_2vm"]
    s0 = cfg["stage0_preflight"]
    py = sys.executable or "python3"

    if stage == "stage0":
        cmds: list[list[str]] = [["bash", "-lc", cmd] for cmd in s0.get("commands") or []]
        smoke_dir = out_root / "stage0_smoke"
        smoke_cmd = [
            py,
            str(ROOT / "experiments" / "benchmarks" / "multi_attack_bench.py"),
            "--engines",
            *[str(e) for e in s0["smoke_engines"]],
            "--pps",
            str(int(s0["smoke_pps"])),
            "--seconds",
            str(s0["smoke_sustain_s"]),
            "--recovery-s",
            str(s0["smoke_recovery_s"]),
            "--repeats",
            str(int(s0["smoke_repeats"])),
            "--seed-base",
            str(int(s0["seed_base"])),
            "--ip-mode",
            str(p2["ip_mode"]),
            "--disjoint-ips",
            str(int(p2["disjoint_ips"])),
            "--warmup-s",
            str(gates["warmup_min_s"]),
            "--max-warmup-s",
            str(gates["warmup_max_s"]),
            "--nfq-queues",
            str(int(p2["nfq_queues"])),
            "--runs-dir",
            str(smoke_dir),
            "--isolated-confirmed",
        ]
        if gates.get("require_ml_ready", True):
            smoke_cmd.append("--require-ml-ready")
        cmds.append(smoke_cmd)
        return cmds

    if stage == "p1_ml":
        cmds = [
            [py, str(ROOT / p1["parity_script"]), *[str(a) for a in p1.get("parity_args") or []]],
            [py, str(ROOT / p1["gate0_script"])],
        ]
        if p1.get("ablation_script"):
            cmds.append([py, str(ROOT / p1["ablation_script"]), "--config", str(config_path)])
        return cmds

    if stage in ("p2_n1", "p2_n4"):
        key = "N1_clean_baseline" if stage == "p2_n1" else "N4_tier2b_live_ablation"
        c = p2["campaigns"][key]
        cmd = [
            py,
            str(ROOT / c["runner"]),
            "--out-dir",
            str(out_root / c["out_subdir"]),
            "--scenarios",
            ",".join(c["scenarios"]),
            "--engines",
            ",".join(c["engines"]),
            "--repeats",
            str(int(c["repeats"])),
            "--base-seed",
            str(int(c["seed_base"])),
            "--min-warmup-s",
            str(c["min_warmup_s"]),
            "--max-warmup-s",
            str(c["max_warmup_s"]),
            "--sustain-s",
            str(c["sustain_s"]),
            "--s3-sustain-s",
            str(c["s3_sustain_s"]),
            "--recovery-s",
            str(c["recovery_s"]),
        ]
        if "s1_bot_pps" in c:
            cmd += ["--s1-bot-pps", str(int(c["s1_bot_pps"]))]
        if "s2_bot_pps" in c:
            cmd += ["--s2-bot-pps", str(int(c["s2_bot_pps"]))]
        if resume:
            cmd.append("--resume")
        if dry_run:
            cmd.append("--dry-run")
        return [cmd]

    if stage == "p2_n2":
        c = p2["campaigns"]["N2_matched_load_multi_attack"]
        engines = _campaign_engines(c)
        cmd = [
            py,
            str(ROOT / c["runner"]),
            "--engines",
            *engines,
            "--pps",
            str(int(c["pps"])),
            "--seconds",
            str(c["sustain_s"]),
            "--recovery-s",
            str(c.get("recovery_s", gates["recovery_s"])),
            "--repeats",
            str(int(c["repeats"])),
            "--seed-base",
            str(int(c["seed_base"])),
            "--morph-min-s",
            str(c["morph_min_s"]),
            "--morph-max-s",
            str(c["morph_max_s"]),
            "--ip-rot-min-s",
            str(c["ip_rot_min_s"]),
            "--ip-rot-max-s",
            str(c["ip_rot_max_s"]),
            "--ip-mode",
            str(p2["ip_mode"]),
            "--disjoint-ips",
            str(int(p2["disjoint_ips"])),
            "--warmup-s",
            str(c["warmup_s"]),
            "--max-warmup-s",
            str(c["max_warmup_s"]),
            "--nfq-queues",
            str(int(p2["nfq_queues"])),
            "--runs-dir",
            str(out_root / c["out_subdir"]),
            "--isolated-confirmed",
        ]
        if gates.get("require_ml_ready", True):
            cmd.append("--require-ml-ready")
        if stats.get("shuffle_engines_per_repeat", True):
            cmd.append("--shuffle-engines")
        if p2.get("nfq_fail_open"):
            cmd.append("--nfq-fail-open")
        if resume:
            cmd.append("--resume")
        return [cmd]

    if stage == "p2_n3":
        c = p2["campaigns"]["N3_breaking_point_sweep"]
        cmd = [
            py,
            str(ROOT / c["runner"]),
            "--engines",
            *list(c["engines"]),
            "--pps-list",
            *[str(int(x)) for x in c["pps_list"]],
            "--profile",
            str(c["profile"]),
            "--ip-mode",
            str(p2["ip_mode"]),
            "--warmup-s",
            str(c["warmup_s"]),
            "--max-warmup-s",
            str(c["max_warmup_s"]),
            "--repeats",
            str(int(c["repeats"])),
            "--seed-base",
            str(int(c["seed_base"])),
            "--seconds",
            str(c["sustain_s"]),
            "--recovery-s",
            str(c.get("recovery_s", gates["recovery_s"])),
            "--nfq-queues",
            str(int(p2["nfq_queues"])),
            "--runs-dir",
            str(out_root / c["out_subdir"]),
            "--isolated-confirmed",
        ]
        if gates.get("require_ml_ready", True):
            cmd.append("--require-ml-ready")
        if stats.get("shuffle_engines_per_repeat", True):
            cmd.append("--shuffle-engines")
        if p2.get("nfq_fail_open"):
            cmd.append("--nfq-fail-open")
        if resume:
            cmd.append("--resume")
        return [cmd]

    if stage == "p2_n3_confirm":
        c = p2["campaigns"]["N3_breaking_point_sweep"]
        msr_pps = _resolve_msr_pps(cfg)
        cmd = [
            py,
            str(ROOT / "experiments" / "benchmarks" / "multi_attack_bench.py"),
            "--engines",
            *[str(e) for e in c["msr_confirm_engines"]],
            "--pps",
            str(msr_pps),
            "--seconds",
            str(c["msr_confirm_sustain_s"]),
            "--recovery-s",
            str(c.get("recovery_s", gates["recovery_s"])),
            "--repeats",
            str(int(c["msr_confirm_repeats"])),
            "--seed-base",
            str(int(c.get("msr_confirm_seed_base", 9351))),
            "--ip-mode",
            str(p2["ip_mode"]),
            "--disjoint-ips",
            str(int(p2["disjoint_ips"])),
            "--warmup-s",
            str(c["warmup_s"]),
            "--max-warmup-s",
            str(c["max_warmup_s"]),
            "--nfq-queues",
            str(int(p2["nfq_queues"])),
            "--runs-dir",
            str(out_root / f"{c['out_subdir']}_msr_confirm"),
            "--isolated-confirmed",
        ]
        if gates.get("require_ml_ready", True):
            cmd.append("--require-ml-ready")
        if stats.get("shuffle_engines_per_repeat", True):
            cmd.append("--shuffle-engines")
        if resume:
            cmd.append("--resume")
        return [cmd]

    if stage == "p3_2vm":
        if p3.get("status") != "ready":
            raise RuntimeError(
                f"Stage p3_2vm is gated ({p3.get('status')}): {p3.get('note', 'port runner to LAPIS 0.x first')}"
            )
        cmds = []
        base_s = str(int(round(float(p3.get("baseline_s", 25.0)))))
        pairing = str(p3.get("pairing", "interleaved"))
        for camp_key, c in (p3.get("campaigns") or {}).items():
            cmd = [
                py,
                str(ROOT / p3["runner"]),
                "--engines",
                *[str(e) for e in c["engines"]],
                "--runs",
                str(int(c["repeats"])),
                "--seed-base",
                str(int(c["seed_base"])),
                "--baseline-s",
                base_s,
                "--seconds",
                str(int(round(float(c["sustain_s"])))),
                "--recovery-s",
                str(int(round(float(c["recovery_s"])))),
                "--pps",
                str(int(c.get("pps", 0))),
                "--pairing",
                pairing,
                "--out-dir",
                str(out_root / p3["out_subdir"] / camp_key),
                "--isolated-confirmed",
            ]
            if resume:
                cmd.append("--resume")
            cmds.append(cmd)
        return cmds

    raise ValueError(f"Unknown stage: {stage}")


def format_plan(cfg: dict[str, Any]) -> str:
    gates = cfg["standards_and_gates"]
    stats = cfg["statistics"]
    p2 = cfg["pillar2_network_3vm"]["campaigns"]
    lines = [
        f"Protocol: {cfg.get('schema_version')} (ABI {cfg.get('abi')})",
        f"Output root: {cfg.get('output_root')}",
        f"RFC 9411 Sustain >= {gates['rfc9411_sustain_min_s']}s | Recovery = {gates['recovery_s']}s "
        f"| Sampling = {gates['sampling_interval_s']}s | RX gap <= {gates['rfc9411_rx_gap_max_pct']}%",
        f"Stats: {stats['paired_test']} (alpha={stats['alpha']}) + {stats['multiple_comparison_correction']} "
        f"+ {stats['effect_size']} + {stats['ci_method']}",
        "",
        "Pillar 2 (3-VM Network-Based IPS) Campaigns:",
    ]
    for name, c in p2.items():
        eng = _campaign_engines(c)
        reps = int(c["repeats"])
        p_min = _wilcoxon_two_sided_min_p(reps)
        sustain = c["sustain_s"]
        lines.append(
            f"  - {name}: engines={len(eng)}, repeats={reps} (Wilcoxon min p={p_min:.5f}), "
            f"sustain={sustain}s, subdir={c['out_subdir']}"
        )
    lines.append(
        f"\nPillar 3 (2-VM Host-Based IPS): status={cfg['pillar3_host_2vm'].get('status')}"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="LAPIS 0.x Evaluation Protocol Validator & Launcher (archived v1)")
    ap.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    ap.add_argument("--validate", action="store_true", help="Validate scientific/RFC invariants")
    ap.add_argument("--plan", action="store_true", help="Print human-readable campaign plan")
    ap.add_argument(
        "--stage",
        choices=("stage0", "p1_ml", "p2_n1", "p2_n2", "p2_n3", "p2_n3_confirm", "p2_n4", "p3_2vm"),
        help="Target stage to print or execute",
    )
    ap.add_argument("--print-commands", action="store_true", help="Print resolved shell commands")
    ap.add_argument("--resume", action="store_true", help="Pass --resume to supported runners")
    ap.add_argument("--dry-run", action="store_true", help="Pass --dry-run where supported")
    ap.add_argument("--skip-stage0-check", action="store_true", help="Bypass Stage 0 stamp check during --execute")
    ap.add_argument("--execute", action="store_true", help="Execute commands for --stage")
    args = ap.parse_args(argv)

    cfg = load_protocol(args.config)
    errs = validate_protocol(cfg)
    if errs:
        for e in errs:
            print(f"[INVALID] {e}", file=sys.stderr)
        return 2

    if args.validate or (not args.plan and not args.stage):
        print(f"OK: {args.config} passed all protocol invariant checks.")

    if args.plan:
        print(format_plan(cfg))

    if args.execute and cfg.get("status") == "archived":
        ap.error("the v1 protocol is archived; use experiments.benchmarks.campaign.orchestrator")

    if args.stage:
        cmds = build_stage_commands(
            cfg, args.stage, config_path=args.config, resume=args.resume, dry_run=args.dry_run
        )
        if args.print_commands or not args.execute:
            for c in cmds:
                print(shlex.join(c))
        if args.execute:
            out_root = _resolve_repo_path(cfg["output_root"])
            s0 = cfg["stage0_preflight"]
            stamp_path = out_root / s0.get("stamp_file", "stage0_passed.json")
            is_live = args.stage.startswith("p2_") or args.stage == "p3_2vm"
            if is_live and s0.get("require_stage0_stamp_for_live", True) and not args.skip_stage0_check:
                if not stamp_path.is_file():
                    print(
                        f"[BLOCKED] Stage 0 pass stamp missing ({stamp_path}). Run `--stage stage0 --execute` first.",
                        file=sys.stderr,
                    )
                    return 3
            with _monitoring_guard(cfg, active=(args.stage == "stage0" or is_live)):
                for c in cmds:
                    rc = subprocess.run(c, cwd=str(ROOT)).returncode
                    if rc != 0:
                        return rc
            if args.stage == "stage0":
                ok, reasons = verify_stage0_smoke(cfg)
                if not ok:
                    for r in reasons:
                        print(f"[STAGE0 FAIL] {r}", file=sys.stderr)
                    return 4
                stamp_path.parent.mkdir(parents=True, exist_ok=True)
                stamp_path.write_text(
                    json.dumps({
                        "schema_version": cfg.get("schema_version"),
                        "passed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    }, indent=2),
                    encoding="utf-8",
                )
                print(f"[STAGE0 PASS] Wrote qualification stamp: {stamp_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Run LAPIS parameter & impairment sweeps (C1 PPS saturation, C2 window_ns sensitivity, C3 tc netem WAN jitter)."""
import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "common"))
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "node2"))
sys.path.insert(0, str(ROOT))

import env  # noqa: E402
import lapis_controller as lc  # noqa: E402
from labutil import save  # noqa: E402
from experiments.benchmarks import compare_baselines, summarize_enforce  # noqa: E402

IFACE_RE = re.compile(r"[A-Za-z0-9_.-]{1,15}")

NETEM_PROFILES = {
    "baseline": (0, 0),
    "regional": (20, 8),
    "cross_continent": (98, 24),
    "severe_wan": (176, 10),
}


def build_netem_commands(iface, delay_ms, jitter_ms):
    """Build exact `tc qdisc` apply and cleanup commands for WAN delay/jitter injection."""
    if not IFACE_RE.fullmatch(iface):
        raise ValueError("invalid interface name")
    if delay_ms <= 0 and jitter_ms <= 0:
        return [], []
    apply_cmd = ["sudo", "-n", "tc", "qdisc", "replace", "dev", iface, "root", "netem", "delay", f"{delay_ms}ms"]
    if jitter_ms > 0:
        apply_cmd += [f"{jitter_ms}ms", "distribution", "normal"]
    del_cmd = ["sudo", "-n", "tc", "qdisc", "del", "dev", iface, "root"]
    return apply_cmd, del_cmd


@contextmanager
def apply_netem(iface, delay_ms, jitter_ms, runner):
    """Apply `tc netem` on `iface` and guarantee qdisc removal in `finally:`."""
    apply_cmd, del_cmd = build_netem_commands(iface, delay_ms, jitter_ms)
    applied = False
    try:
        if apply_cmd:
            res = runner.run(apply_cmd, timeout=15)
            if res.returncode != 0:
                raise RuntimeError(f"tc netem failed on {iface}: {res.stderr.strip()}")
            applied = True
        yield
    finally:
        if applied and del_cmd:
            runner.run(del_cmd, timeout=15)


def _base_cfg(args):
    cfg = lc.validate_cfg({
        "node1": env.get_env("LAPIS_NODE1_SSH"),
        "node3": env.get_env("LAPIS_NODE3_SSH"),
        "node1_iface": env.get_env("LAPIS_NODE1_IFACE"),
        "outside": env.get_env("LAPIS_NODE2_OUTSIDE_IF"),
        "inside": env.get_env("LAPIS_NODE2_INSIDE_IF"),
        "dst_mac": env.get_env("LAPIS_NODE2_OUTSIDE_MAC"),
        "remote_dir": env.get_env("LAPIS_REMOTE_DIR"),
        "lapis_obj": env.get_env("LAPIS_OBJ"),
        "lapis_run": env.get_env("LAPIS_RUN_BIN"),
        "node3_state": env.get_env("LAPIS_NODE3_STATE", "/run/lapis-node3.json"),
    })
    cfg["require_native"] = args.require_native
    cfg["with_benign"] = args.with_benign
    cfg["benign_cfg"] = args.benign_cfg
    cfg["verify_dns"] = False
    cfg["model"] = args.model
    cfg["window_ms"] = None
    cfg["cooldown_s"] = getattr(args, "cooldown_s", 5.0)
    cfg["prune_pcaps"] = getattr(args, "prune_pcaps", False)
    cfg["resume"] = getattr(args, "resume", False)
    return cfg


def _record_step(rows, res, runs_dir, runner):
    rows.append(res)
    print(json.dumps({k: res.get(k) for k in ("run_id", "engine", "profile", "status", "compare")}), flush=True)
    if not isinstance(runner, lc.DryRunner) and Path(runs_dir).exists():
        summary = summarize_enforce.summarize_runs_tree(runs_dir)
        save(Path(runs_dir) / "sweep_summary.json", summary)
        (Path(runs_dir) / "sweep_summary.md").write_text(summarize_enforce.render_markdown_table(summary))


def _pick_jobs(plan_path, job_ids):
    plan = json.loads(Path(plan_path).read_text())
    if plan.get("abi") not in (10, 15):
        raise SystemExit("plan ABI must be 10 or 15")
    if isinstance(job_ids, str):
        flat = [job_ids] if job_ids else []
    else:
        flat = []
        for item in (job_ids or []):
            if isinstance(item, (list, tuple)):
                flat.extend(item)
            elif item:
                flat.append(item)
    return lc.select_jobs(plan, flat, not bool(flat))


def _pick_job(plan_path, job_id):
    return _pick_jobs(plan_path, job_id)[0]


def run_pps_sweep(cfg, base_job, pps_list, runs_dir, runner, plan_path, *, enforce=True, engines=None):
    rows = []
    for pps in pps_list:
        if engines:
            for eng in engines:
                j = dict(base_job, id=f"{base_job['id']}-pps{pps}", pps=int(pps), enforce=enforce)
                res = compare_baselines.run_engine_job(cfg, j, eng, runs_dir, runner, plan_path, enforce=enforce)
                _record_step(rows, res, runs_dir, runner)
        else:
            j = dict(base_job, id=f"{base_job['id']}-pps{pps}", pps=int(pps), enforce=enforce)
            res = lc.run_job(cfg, j, runs_dir, runner, plan_path)
            _record_step(rows, res, runs_dir, runner)
            lc.recover_between_passes(cfg, runner)
    return rows


def run_window_sweep(cfg, base_job, windows_ms, models, runs_dir, runner, plan_path, *, enforce=True):
    rows = []
    for w_ms in windows_ms:
        if not 100 <= int(w_ms) <= 60000:
            raise ValueError(f"window_ms {w_ms} out of allowed 100..60000 range")
        for mdl in models:
            j = dict(base_job, id=f"{base_job['id']}-{mdl}-w{w_ms}ms",
                     model=mdl, window_ms=int(w_ms), enforce=enforce)
            res = lc.run_job(cfg, j, runs_dir, runner, plan_path)
            _record_step(rows, res, runs_dir, runner)
            lc.recover_between_passes(cfg, runner)
    return rows


def run_netem_sweep(cfg, base_job, profile_names, iface_role, runs_dir, runner, plan_path, *, enforce=True):
    iface = cfg["outside"] if iface_role == "outside" else cfg["inside"]
    rows = []
    for pname in profile_names:
        if pname not in NETEM_PROFILES:
            raise ValueError(f"unknown netem profile: {pname}")
        delay_ms, jitter_ms = NETEM_PROFILES[pname]
        j = dict(base_job, id=f"{base_job['id']}-netem-{pname}", enforce=enforce)
        with apply_netem(iface, delay_ms, jitter_ms, runner):
            res = lc.run_job(cfg, j, runs_dir, runner, plan_path)
            _record_step(rows, res, runs_dir, runner)
            lc.recover_between_passes(cfg, runner)
    return rows


def build_parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--env", default=None)
    p.add_argument("--plan", type=Path, required=True)
    p.add_argument("--job-id", action="append", nargs="+", required=True,
                   help="template job id(s) from plan JSON (repeatable or space-separated)")
    p.add_argument("--runs-dir", type=Path, required=True)
    p.add_argument("--model", choices=("r", "dt", "rf", "mlp", "prop-dt", "prop-rf", "prop-mlp"), default="rf")
    p.add_argument("--observe", action="store_true")
    p.add_argument("--with-benign", action="store_true")
    p.add_argument("--benign-cfg", default=None)
    p.add_argument("--require-native", action="store_true")
    p.add_argument("--cooldown-s", type=float, default=5.0,
                   help="recovery pause in seconds between passes and runs during sweeps (default: 5.0)")
    p.add_argument("--prune-pcaps", action="store_true",
                   help="delete raw .pcap captures after verify/compare complete (keeps JSON evidence)")
    p.add_argument("--resume", action="store_true",
                   help="skip runs already completed with PASS/PARTIAL and clean up partial failed dirs")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--isolated-confirmed", action="store_true")

    sub = p.add_subparsers(dest="sweep", required=True)
    p_pps = sub.add_parser("pps", help="C1: PPS saturation & CPU scaling sweep")
    p_pps.add_argument("--pps-list", nargs="+", type=int, default=[1000, 5000, 16000, 32000, 64000])
    p_pps.add_argument("--engines", nargs="+", choices=compare_baselines.ALL_ENGINES, default=None,
                       help="optional list of engines to compare at each PPS point")

    p_win = sub.add_parser("window", help="C2: window_ns sensitivity sweep (ms)")
    p_win.add_argument("--windows-ms", nargs="+", type=int, default=[500, 1000, 2000])
    p_win.add_argument("--models", nargs="+", choices=("r", "dt", "rf", "mlp", "prop-dt", "prop-rf", "prop-mlp"), default=["r", "rf"])

    p_net = sub.add_parser("netem", help="C3: tc netem WAN delay/jitter impairment sweep")
    p_net.add_argument("--profiles", nargs="+", choices=tuple(NETEM_PROFILES.keys()),
                       default=list(NETEM_PROFILES.keys()))
    p_net.add_argument("--iface-role", choices=("outside", "inside"), default="outside")
    return p


def main(argv=None, runner=None):
    args = build_parser().parse_args(argv)
    if args.env:
        env.load_env(args.env, override=True)
    if not args.dry_run and not args.isolated_confirmed:
        raise SystemExit("Refusing to transmit without --isolated-confirmed (or pass --dry-run)")

    cfg = _base_cfg(args)
    base_jobs = _pick_jobs(args.plan, args.job_id)
    runner = runner or (lc.DryRunner() if args.dry_run else lc.Runner())
    if not args.dry_run and args.sweep == "netem":
        if runner.run(["sudo", "-n", "true"], timeout=5).returncode != 0:
            raise SystemExit("Passwordless sudo expired or unavailable for `tc netem`. Run `sudo -v` first.")
    enforce = not args.observe

    if args.sweep == "pps" and not args.dry_run and args.engines and any(e in ("nftables", "suricata", "snort", "snort3") for e in args.engines):
        if runner.run(["sudo", "-n", "true"], timeout=5).returncode != 0:
            raise SystemExit("Passwordless sudo expired or unavailable for baseline engines. Run `sudo -v` first.")

    rows = []
    for base_job in base_jobs:
        if args.sweep == "pps":
            rows.extend(run_pps_sweep(cfg, base_job, args.pps_list, args.runs_dir, runner, args.plan,
                                      enforce=enforce, engines=args.engines))
        elif args.sweep == "window":
            rows.extend(run_window_sweep(cfg, base_job, args.windows_ms, args.models, args.runs_dir, runner, args.plan, enforce=enforce))
        else:
            rows.extend(run_netem_sweep(cfg, base_job, args.profiles, args.iface_role, args.runs_dir, runner, args.plan, enforce=enforce))

    if not args.dry_run and args.runs_dir.exists():
        summary = summarize_enforce.summarize_runs_tree(args.runs_dir)
        save(args.runs_dir / "sweep_summary.json", summary)
        (args.runs_dir / "sweep_summary.md").write_text(summarize_enforce.render_markdown_table(summary))
    return 0 if all(r.get("status") in ("PASS", "PARTIAL", "DRY_RUN") for r in rows) else 1


if __name__ == "__main__":
    sys.exit(main())


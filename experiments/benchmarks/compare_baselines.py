#!/usr/bin/env python3
"""Run identical 3-node testbed jobs across LAPIS-R/DT/RF/MLP and inline baselines (nftables, Suricata, Snort 3)."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "common"))
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "node2"))
sys.path.insert(0, str(ROOT))

import env  # noqa: E402
import lapis_controller as lc  # noqa: E402
from labutil import save  # noqa: E402
from experiments.benchmarks import baselines, summarize_enforce  # noqa: E402

ALL_ENGINES = (
    "none", "observe",
    "lapis-r", "lapis-dt", "lapis-rf", "lapis-mlp",
    "lapis-prop-dt", "lapis-prop-rf", "lapis-prop-mlp",
    "nftables", "suricata", "snort", "snort3",
)


def run_baseline_job(cfg, job, engine, runs_dir, runner, ips_mode="nfq", queue_num=0):
    """Run one 2-pass job (`calibrate` + external `baseline`) reusing lapis_controller primitives."""
    run_id = f"{job['id']}-{engine}"
    run_dir = Path(runs_dir) / run_id
    kind = lc.arm_kind(job)
    plan_remote = f"/tmp/lapis-job-{run_id}.json"
    is_dry = isinstance(runner, lc.DryRunner)
    if cfg.get("resume") and not is_dry:
        existing = lc.load_resumable_result(runs_dir, run_id)
        if existing is not None:
            return existing
    if not is_dry:
        run_dir.mkdir(parents=True, exist_ok=False)
        save(run_dir / "job.json", job)
    runner.put(cfg["node1"], run_dir / "job.json", plan_remote)

    result = dict(
        id=job["id"], run_id=run_id, engine=engine, target_phase="baseline",
        arm=job["arm"], profile=job["profile"], kind=kind, enforce=(engine != "none"),
        started=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )
    clock = runner.run([sys.executable, str(lc.HERE / "node2_recorder.py"), "clock", "--node1", cfg["node1"]])
    offset = json.loads(clock.stdout) if clock.returncode == 0 and clock.stdout.strip() else None
    result["clock"] = offset

    lc.recover_between_passes(cfg, runner, cooldown_s=0.0)
    cal = lc.run_pass(cfg, job, "calibrate", run_dir, runner, plan_remote)
    lc.recover_between_passes(cfg, runner)
    with baselines.activate_baseline(
        engine, run_dir / "baseline-cfg", cfg["outside"], cfg["inside"], runner,
        protected_ip=env.get_env("LAPIS_PROTECTED_IP", "192.168.20.3"),
        ips_mode=ips_mode, queue_num=queue_num, dry_run=is_dry,
    ):
        tgt = lc.run_pass(cfg, job, "baseline", run_dir, runner, plan_remote)
    if not is_dry:
        tgt["impact"] = lc.summarize_impact(run_dir, "baseline")
    lc.recover_between_passes(cfg, runner)

    result["passes"] = dict(calibrate=cal, baseline=tgt)
    cal_ok = cal.get("recorder_exit") in (0, None) and cal.get("recorder_ready") is not False
    tgt_ok = tgt.get("recorder_exit") in (0, None) and tgt.get("recorder_ready") is not False
    result["calibrate_complete"], result["target_complete"] = bool(cal_ok), bool(tgt_ok)
    result["node3_sampled"] = all(p.get(k) is True for p in (cal, tgt) for k in ("node3_before", "node3_after"))

    if is_dry:
        result["status"] = "DRY_RUN"
        return result

    if kind == "control":
        result["arrival_proof"] = "not_applicable"
        result["compare"] = "not_applicable"
        if cfg.get("with_benign"):
            sent = all(p.get("node1_exit") == 0 and p.get("client_fetched") for p in (cal, tgt))
            result["stimulus_complete"] = bool(sent and lc.timing_ok(cal.get("client")) and lc.timing_ok(tgt.get("client")))
        else:
            result["stimulus_complete"] = True
    else:
        sent = all(p.get("node1_exit") == 0 and p.get("client_fetched") for p in (cal, tgt))
        result["stimulus_complete"] = bool(sent and lc.timing_ok(cal.get("client")) and lc.timing_ok(tgt.get("client")))
        if offset and cal.get("client") and kind != "dns":
            v = runner.run([
                sys.executable, str(lc.HERE / "node2_recorder.py"), "verify",
                "--run-dir", str(run_dir / "calibrate"), "--client-json", cal["client"],
                "--offset-ns", str(offset["offset_ns"]), "--bound-ns", str(offset["bound_ns"]),
            ])
            result["arrival_proof"] = "PASS" if v.returncode == 0 else "FAIL"
        else:
            result["arrival_proof"] = "not_applicable"

        if cal_ok and tgt_ok and cal.get("client"):
            cmp_ = runner.run([
                sys.executable, str(lc.HERE / "node2_recorder.py"), "compare",
                "--calibrate-dir", str(run_dir / "calibrate"),
                "--lapis-dir", str(run_dir / "baseline"),
                "--client-json", cal["client"],
                "--out", str(run_dir / "compare.json"),
            ])
            result["compare"] = "PASS" if cmp_.returncode == 0 else "FAIL"
        else:
            result["compare"] = "FAIL"

    ok_basic = result["calibrate_complete"] and result["target_complete"] and result["stimulus_complete"] and result["node3_sampled"]
    if not ok_basic:
        result["status"] = "FAIL"
    elif result["arrival_proof"] == "PASS" and result["compare"] == "PASS":
        result["status"] = "PASS"
    elif result["arrival_proof"] == "not_applicable" and result["compare"] in ("PASS", "not_applicable"):
        result["status"] = "PARTIAL"
    else:
        result["status"] = "FAIL"

    save(run_dir / "result.json", result)
    if cfg.get("prune_pcaps"):
        lc.prune_run_pcaps(run_dir)
    return result


def run_engine_job(cfg, job, engine, runs_dir, runner, plan_path, *, enforce=True, ips_mode="nfq", queue_num=0):
    """Dispatch a single benchmark job onto either LAPIS (with model selector) or an external baseline."""
    if engine == "observe" or engine.startswith("lapis-"):
        is_obs = (engine == "observe")
        model = "r" if is_obs else engine.split("-", 1)[1]
        eff_enforce = False if is_obs else enforce
        sub_job = dict(job, id=f"{job['id']}-{engine}", enforce=eff_enforce, model=model)
        if cfg.get("resume") and not isinstance(runner, lc.DryRunner):
            existing = lc.load_resumable_result(runs_dir, f"{sub_job['id']}-r1")
            if existing is not None:
                return existing
        res = lc.run_job(cfg, sub_job, runs_dir, runner, plan_path)
        if not isinstance(runner, lc.DryRunner) and res.get("status") == "FAIL" and not res.get("stimulus_complete"):
            import shutil
            shutil.rmtree(Path(runs_dir) / res["run_id"], ignore_errors=True)
            res = lc.run_job(cfg, sub_job, runs_dir, runner, plan_path)
        res["engine"] = engine
        res["target_phase"] = "lapis"
        if not isinstance(runner, lc.DryRunner):
            save(Path(runs_dir) / res["run_id"] / "result.json", res)
        lc.recover_between_passes(cfg, runner)
        return res
    return run_baseline_job(cfg, job, engine, runs_dir, runner, ips_mode=ips_mode, queue_num=queue_num)


def build_parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--env", default=None, help="optional path to config.env")
    p.add_argument("--check-tools", action="store_true", help="check installed baseline binaries and exit")
    p.add_argument("--plan", type=Path, help="ABI 8 plan JSON (e.g. generated by lapis_campaign.py plan)")
    p.add_argument("--job-id", action="append", default=[])
    p.add_argument("--engines", nargs="+", choices=ALL_ENGINES, default=["lapis-r", "lapis-rf", "nftables"])
    p.add_argument("--runs-dir", type=Path)
    p.add_argument("--ips-mode", choices=("nfq", "afpacket"), default="nfq",
                   help="Inline mode for Suricata/Snort (`nfq` for Node2 L3 router, `afpacket` for L2 bridge)")
    p.add_argument("--queue-num", type=int, default=0)
    p.add_argument("--observe", action="store_true", help="Run LAPIS engines in observe mode (default is --enforce)")
    p.add_argument("--with-benign", action="store_true", default=False)
    p.add_argument("--benign-cfg", default=None)
    p.add_argument("--require-native", action="store_true")
    p.add_argument("--cooldown-s", type=float, default=3.0,
                   help="recovery pause in seconds between passes and runs (default: 3.0)")
    p.add_argument("--prune-pcaps", action="store_true",
                   help="delete raw .pcap captures after verify/compare complete (keeps JSON evidence)")
    p.add_argument("--resume", action="store_true",
                   help="skip runs already completed with PASS/PARTIAL and clean up partial failed dirs")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--isolated-confirmed", action="store_true")
    return p


def main(argv=None, runner=None):
    args = build_parser().parse_args(argv)
    if args.env:
        env.load_env(args.env, override=True)
    if args.check_tools:
        print(json.dumps(baselines.detect_tools(), indent=2))
        return 0
    if not args.plan or not args.runs_dir:
        raise SystemExit("--plan and --runs-dir are required unless --check-tools is given")
    if not args.dry_run and not args.isolated_confirmed:
        raise SystemExit("Refusing to run benchmark without --isolated-confirmed (or pass --dry-run)")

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
    cfg["model"] = None
    cfg["window_ms"] = None
    cfg["cooldown_s"] = args.cooldown_s
    cfg["prune_pcaps"] = args.prune_pcaps
    cfg["resume"] = args.resume

    plan = json.loads(args.plan.read_text())
    if plan.get("abi") not in (10, 15):
        raise SystemExit("plan ABI must be 10 or 15")
    jobs = lc.select_jobs(plan, args.job_id, not bool(args.job_id))
    runner = runner or (lc.DryRunner() if args.dry_run else lc.Runner())
    if not args.dry_run and any(e in ("nftables", "suricata", "snort", "snort3") for e in args.engines):
        if runner.run(["sudo", "-n", "true"], timeout=5).returncode != 0:
            raise SystemExit(
                "Passwordless sudo expired or unavailable for baseline engines (nftables/suricata/snort/snort3). "
                "Run `sudo -v` first (or test only `lapis-*` engines which use passwordless NOPASSWD)."
            )

    results = []
    for job in jobs:
        for eng in args.engines:
            res = run_engine_job(
                cfg, job, eng, args.runs_dir, runner, args.plan,
                enforce=not args.observe, ips_mode=args.ips_mode, queue_num=args.queue_num,
            )
            results.append(res)
            print(json.dumps({k: res.get(k) for k in ("run_id", "engine", "profile", "status", "compare")}), flush=True)
            if not args.dry_run and args.runs_dir.exists():
                summary = summarize_enforce.summarize_runs_tree(args.runs_dir)
                save(args.runs_dir / "comparison_summary.json", summary)
                (args.runs_dir / "comparison_summary.md").write_text(summarize_enforce.render_markdown_table(summary))
    return 0 if all(r.get("status") in ("PASS", "PARTIAL", "DRY_RUN") for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())


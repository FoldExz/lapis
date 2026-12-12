#!/usr/bin/env python3
"""White-Box Verification Runner for LAPIS internal invariants.

Runs sequential verification stages across:
  1. Build matrix (`BUILD_TYPE=debug`, `asan`, `release`, enforcing 0 warnings;
     `release` is built last so `build/` holds clean release artifacts for
     downstream kernel/netns stages)
  2. Host C & Python unit suites (`codegen-check`, `test-host`, `protocol-host`,
     `stress-host`, `test-testbed`, `verify-contracts`)
  3. Memory safety & fuzzer (`fuzz-ctl`, 4,096 ASan/UBSan iterations)
  4. In-kernel ML parity (`ml/pipelines/macro/verify_parity.py`)
  5. Kernel verifier & live netns XDP tests (when euid == 0 and not --skip-root)

Supports `--dry-run` to validate repository targets and inspect the stage plan
without invoking compilers or root commands. Outputs a compact PASS/FAIL/SKIP
summary table to stdout, optionally writes a structured JSON report
(`--json-report`), and exits with code 0 only if 0 FAIL.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[2]
WARNING_RE = re.compile(r"(?:^|\s)[^:\s]+:\d+:\d+:\s+warning:", re.IGNORECASE)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="LAPIS White-Box Verification Runner (build matrix, host/unit suites, ASan/UBSan fuzzer, ML parity, kernel/netns).",
    )
    parser.add_argument(
        "--build-type",
        choices=("all", "release", "debug", "asan"),
        default=None,
        help="Makefile BUILD_TYPE matrix to verify (default: all -> debug, asan, release).",
    )
    parser.add_argument(
        "--profile",
        choices=("both", "dev", "production"),
        default=None,
        help="Deprecated alias for --build-type (both->all, dev->debug+release, production->release).",
    )
    parser.add_argument(
        "--skip-root",
        action="store_true",
        help="Skip stages requiring root/CAP_BPF even when running as root.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate stage plan and required repo files without executing commands.",
    )
    parser.add_argument(
        "--gate0-dir",
        type=Path,
        default=None,
        help="Optional directory containing legacy Gate 0 reference scripts for verify_parity.py.",
    )
    parser.add_argument(
        "--json-report",
        type=Path,
        default=None,
        help="Optional path to write the structured JSON verification report.",
    )
    return parser.parse_args(argv)


def resolve_build_types(build_type: str | None, profile: str | None) -> list[str]:
    """Resolve ordered Makefile BUILD_TYPE list (always ending with release when present)."""
    if build_type is not None:
        if build_type == "all":
            return ["debug", "asan", "release"]
        return [build_type]
    if profile is not None:
        if profile == "production":
            return ["release"]
        if profile == "dev":
            return ["debug", "release"]
        return ["debug", "asan", "release"]
    return ["debug", "asan", "release"]


def _summarize_output(output: str, max_len: int = 120) -> str:
    lines = [ln.strip() for ln in output.splitlines() if ln.strip()]
    if not lines:
        return "ok"
    tail = lines[-1]
    if len(tail) > max_len:
        return tail[: max_len - 3] + "..."
    return tail


def _tail_lines(output: str, limit: int = 20) -> list[str]:
    lines = output.splitlines()
    if len(lines) <= limit:
        return lines
    return lines[-limit:]


def _count_compiler_warnings(output: str) -> int:
    return sum(1 for ln in output.splitlines() if WARNING_RE.search(ln))


def run_stage(
    name: str,
    category: str,
    cmd: list[str] | str,
    *,
    shell: bool = False,
    check_warnings: bool = False,
    timeout: int = 600,
) -> dict[str, Any]:
    cmd_str = cmd if isinstance(cmd, str) else " ".join(shlex.quote(c) for c in cmd)
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            cwd=REPO_ROOT,
            shell=shell,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            timeout=timeout,
        )
        duration = round(time.monotonic() - t0, 3)
        output = proc.stdout or ""
        warnings = _count_compiler_warnings(output) if check_warnings else 0
        passed = proc.returncode == 0 and warnings == 0
        status = "PASS" if passed else "FAIL"
        summary = _summarize_output(output)
        if check_warnings and warnings > 0 and proc.returncode == 0:
            summary = f"compiler emitted {warnings} warning(s): {summary}"
        return {
            "name": name,
            "category": category,
            "command": cmd_str,
            "status": status,
            "duration_sec": duration,
            "exit_code": proc.returncode,
            "warnings": warnings if check_warnings else None,
            "summary": summary,
            "output_tail": _tail_lines(output),
        }
    except subprocess.TimeoutExpired as exc:
        duration = round(time.monotonic() - t0, 3)
        raw_out = exc.stdout or ""
        if isinstance(raw_out, bytes):
            raw_out = raw_out.decode("utf-8", errors="replace")
        return {
            "name": name,
            "category": category,
            "command": cmd_str,
            "status": "FAIL",
            "duration_sec": duration,
            "exit_code": 124,
            "warnings": None,
            "summary": f"timed out after {timeout}s",
            "output_tail": _tail_lines(raw_out),
        }
    except OSError as exc:
        duration = round(time.monotonic() - t0, 3)
        return {
            "name": name,
            "category": category,
            "command": cmd_str,
            "status": "FAIL",
            "duration_sec": duration,
            "exit_code": 127,
            "warnings": None,
            "summary": f"exec error: {exc}",
            "output_tail": [],
        }


def skip_stage(name: str, category: str, cmd: list[str] | str, reason: str) -> dict[str, Any]:
    cmd_str = cmd if isinstance(cmd, str) else " ".join(shlex.quote(c) for c in cmd)
    return {
        "name": name,
        "category": category,
        "command": cmd_str,
        "status": "SKIP",
        "duration_sec": 0.0,
        "exit_code": None,
        "warnings": None,
        "summary": reason,
        "output_tail": [],
    }


def build_stage_specs(
    build_types: list[str],
    skip_root: bool,
    is_root: bool,
    gate0_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Construct the ordered list of stage specifications."""
    specs: list[dict[str, Any]] = []

    for bt in build_types:
        specs.append({
            "name": f"build_{bt}",
            "category": "build_matrix",
            "cmd": f"make clean && make BUILD_TYPE={bt} all",
            "shell": True,
            "check_warnings": True,
            "timeout": 600,
            "requires_root": False,
            "required_files": ["Makefile"],
        })

    host_specs: list[tuple[str, str, list[str], list[str]]] = [
        ("codegen_check", "host_unit_suites", ["make", "codegen-check"], ["scripts/codegen/gen_ln_tab.py"]),
        ("test_host", "host_unit_suites", ["make", "test-host"], ["Makefile"]),
        ("protocol_host", "host_unit_suites", ["make", "protocol-host"], ["tests/host_c/protocol_state_host.c"]),
        ("stress_host", "host_unit_suites", ["make", "stress-host"], ["tests/host_c/window_stress.c"]),
        ("test_testbed", "host_unit_suites", ["make", "test-testbed"], ["tests/unit/testbed_and_eval"]),
        ("verify_contracts", "host_unit_suites", ["make", "verify-contracts"], ["scripts/ops/verify_contracts.py"]),
        ("fuzz_ctl", "memory_safety", ["make", "fuzz-ctl"], ["tests/host_c/fuzz_ctl_host.c"]),
    ]
    for name, category, cmd, req_files in host_specs:
        specs.append({
            "name": name,
            "category": category,
            "cmd": cmd,
            "shell": False,
            "check_warnings": False,
            "timeout": 600,
            "requires_root": False,
            "skip_reason": None,
            "required_files": req_files,
        })

    ml_cmd = [sys.executable, "ml/pipelines/macro/verify_parity.py"]
    if gate0_dir is not None:
        ml_cmd.extend(["--gate0-dir", str(gate0_dir)])
    specs.append({
        "name": "ml_parity",
        "category": "ml_parity",
        "cmd": ml_cmd,
        "shell": False,
        "check_warnings": False,
        "timeout": 600,
        "requires_root": False,
        "skip_reason": None,
        "required_files": ["ml/pipelines/macro/verify_parity.py"],
    })

    root_specs: list[tuple[str, list[str], list[str]]] = [
        (
            "bpf_load_only",
            ["build/loader", "--load-only", "build/lapis.bpf.o"],
            ["src/daemon/loader.c", "src/bpf/lapis.bpf.c"],
        ),
        (
            "bpf_load_only_test",
            ["build/loader", "--load-only", "build/lapis.test.bpf.o"],
            ["src/daemon/loader.c", "src/bpf/lapis.bpf.c"],
        ),
        (
            "kern_test",
            ["build/kern_test", "build/lapis.test.bpf.o"],
            ["tests/kernel_bpf/kern_test.c"],
        ),
        (
            "live_acl",
            [
                "unshare",
                "--mount",
                "--net",
                "--propagation",
                "private",
                sys.executable,
                "-B",
                "tests/live_netns/acl_live.py",
            ],
            ["tests/live_netns/acl_live.py"],
        ),
        (
            "live_post_auth_cgnat",
            [
                "unshare",
                "--mount",
                "--net",
                "--propagation",
                "private",
                sys.executable,
                "-B",
                "tests/live_netns/post_auth_cgnat_live.py",
            ],
            ["tests/live_netns/post_auth_cgnat_live.py"],
        ),
    ]
    for name, cmd, req_files in root_specs:
        specs.append({
            "name": name,
            "category": "kernel_verifier_live_netns",
            "cmd": cmd,
            "shell": False,
            "check_warnings": False,
            "timeout": 300,
            "requires_root": True,
            "skip_reason": (
                "skipped (--skip-root)"
                if skip_root
                else ("skipped (requires root/CAP_BPF; euid != 0)" if not is_root else None)
            ),
            "required_files": req_files,
        })

    return specs


def execute_stage_plan(
    build_types: list[str],
    skip_root: bool,
    is_root: bool,
    *,
    gate0_dir: Path | None = None,
    dry_run: bool = False,
) -> list[dict[str, Any]]:
    specs = build_stage_specs(build_types, skip_root, is_root, gate0_dir=gate0_dir)
    stages: list[dict[str, Any]] = []

    total = len(specs)
    for idx, spec in enumerate(specs, start=1):
        name = spec["name"]
        category = spec["category"]
        cmd = spec["cmd"]
        if dry_run:
            missing = [f for f in spec["required_files"] if not (REPO_ROOT / f).exists()]
            if missing:
                cmd_str = cmd if isinstance(cmd, str) else " ".join(shlex.quote(c) for c in cmd)
                stages.append({
                    "name": name,
                    "category": category,
                    "command": cmd_str,
                    "status": "FAIL",
                    "duration_sec": 0.0,
                    "exit_code": 2,
                    "warnings": None,
                    "summary": f"missing required repo path(s): {', '.join(missing)}",
                    "output_tail": [],
                })
            else:
                reason = spec.get("skip_reason") or "dry-run validated"
                stages.append(skip_stage(name, category, cmd, reason))
            continue

        if spec.get("skip_reason"):
            res = skip_stage(name, category, cmd, spec["skip_reason"])
            print(f"[{idx}/{total}] SKIP {name} — {res['summary']}", flush=True)
            stages.append(res)
        else:
            print(f"[{idx}/{total}] RUN  {name} ...", flush=True)
            res = run_stage(
                name,
                category,
                cmd,
                shell=spec["shell"],
                check_warnings=spec["check_warnings"],
                timeout=spec["timeout"],
            )
            print(
                f"[{idx}/{total}] {res['status']:<4} {name} ({res['duration_sec']:.1f}s) — {res['summary']}",
                flush=True,
            )
            stages.append(res)

    return stages


def print_summary_table(stages: list[dict[str, Any]]) -> tuple[int, int, int, float]:
    passed = sum(1 for s in stages if s["status"] == "PASS")
    failed = sum(1 for s in stages if s["status"] == "FAIL")
    skipped = sum(1 for s in stages if s["status"] == "SKIP")
    total_dur = round(sum(float(s["duration_sec"]) for s in stages), 3)

    name_w = max(len("STAGE"), *(len(s["name"]) for s in stages))
    header = f"{'STAGE':<{name_w}}  {'STATUS':<6}  {'EXIT':>4}  {'TIME(s)':>8}  SUMMARY"
    sep = "-" * len(header)
    print(header)
    print(sep)
    for s in stages:
        rc = "-" if s["exit_code"] is None else str(s["exit_code"])
        print(
            f"{s['name']:<{name_w}}  {s['status']:<6}  {rc:>4}  {s['duration_sec']:>8.3f}  {s['summary']}"
        )
    print(sep)
    print(
        f"TOTAL={len(stages)}  PASS={passed}  FAIL={failed}  SKIP={skipped}  DURATION={total_dur:.3f}s"
    )
    return passed, failed, skipped, total_dur


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    euid = os.geteuid()
    is_root = euid == 0
    build_types = resolve_build_types(args.build_type, args.profile)

    stages = execute_stage_plan(
        build_types,
        args.skip_root,
        is_root,
        gate0_dir=args.gate0_dir,
        dry_run=args.dry_run,
    )
    passed, failed, skipped, total_dur = print_summary_table(stages)

    report = {
        "runner": "tests/live_netns/box_white.py",
        "mode": "dry-run" if args.dry_run else "live",
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "build_types": build_types,
        "skip_root": bool(args.skip_root),
        "euid": euid,
        "repo_root": str(REPO_ROOT),
        "summary": {
            "total": len(stages),
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "total_duration_sec": total_dur,
            "overall_status": "PASS" if failed == 0 else "FAIL",
        },
        "stages": stages,
    }

    if args.json_report is not None:
        args.json_report.parent.mkdir(parents=True, exist_ok=True)
        args.json_report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
#!/usr/bin/env python3
"""
freeze_campaign.py — Integrate pre-measured artifacts and freeze campaign-600-plan-v2.json.

Steps:
  1. Update service_config SHA256 (cert renewed → new hash)
  2. Update generator SHA256 (multi_attack_gen.py patched)
  3. Register arrival_profile from frozen-artifacts/arrival_profile.json
  4. Register collection_qualification from xdpdump-qualification/collection_qualification.json
  5. Register lapis-v3-shadow bank + pilot_parity from arp-testbed/
  6. Set plan state → "frozen"
  7. Remove items from pending[] that are now resolved
  8. Write updated plan and run v3_campaign_evidence.py --check-freeze

Usage:
    python3 eval_suite/freeze_campaign.py [--plan PATH] [--dry-run]
"""

import argparse
import hashlib
import json
import pathlib
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

PLAN_DEFAULT = REPO / "docs/lapis-v3-evaluation/closure-20261130/campaign-600-plan-v2.json"


def sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def spec(path: pathlib.Path, relative_to: pathlib.Path) -> dict:
    return {"path": str(path.relative_to(relative_to)), "sha256": sha256(path)}


def resolve_artifact(plan_dir: pathlib.Path, entry: dict | None) -> pathlib.Path | None:
    if not entry:
        return None
    p = plan_dir / entry["path"]
    return p if p.exists() else None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=pathlib.Path, default=PLAN_DEFAULT)
    parser.add_argument("--dry-run", action="store_true",
                        help="Check what would be updated without writing")
    parser.add_argument("--arrival-profile", type=pathlib.Path,
                        help="Path to arrival_profile.json (per-seed per-class rates)")
    parser.add_argument("--qualification", type=pathlib.Path,
                        help="Path to collection_qualification.json")
    parser.add_argument("--bank", type=pathlib.Path,
                        help="Path to lapis-v3-shadow bank.json (testbed, ABI 12)")
    parser.add_argument("--pilot-parity", type=pathlib.Path,
                        help="Path to pilot_parity.json (provenance: testbed)")
    args = parser.parse_args()

    plan_path = args.plan.resolve()
    plan_dir = plan_path.parent
    frozen_dir = plan_dir / "frozen-artifacts"

    plan = json.loads(plan_path.read_text())
    changes = []

    # -------------------------------------------------------------------------
    # 1. Update service_config SHA (cert renewed)
    # -------------------------------------------------------------------------
    svc_path = frozen_dir / "service-config-v2.json"
    if svc_path.exists():
        actual_sha = sha256(svc_path)
        frozen_sha = plan["frozen"]["service_config"]["sha256"]
        if actual_sha != frozen_sha:
            changes.append(f"service_config SHA: {frozen_sha[:12]}… → {actual_sha[:12]}…")
            plan["frozen"]["service_config"]["sha256"] = actual_sha

    # -------------------------------------------------------------------------
    # 2. Update generator SHA (multi_attack_gen.py patched)
    # -------------------------------------------------------------------------
    gen_path = REPO / "testbed/node1/multi_attack_gen.py"
    if gen_path.exists():
        actual_sha = sha256(gen_path)
        frozen_sha = plan["frozen"]["generator"]["sha256"]
        if actual_sha != frozen_sha:
            changes.append(f"generator SHA: {frozen_sha[:12]}… → {actual_sha[:12]}…")
            plan["frozen"]["generator"]["sha256"] = actual_sha

    # -------------------------------------------------------------------------
    # 3. Register arrival_profile
    # -------------------------------------------------------------------------
    arrival_path = args.arrival_profile
    if arrival_path is None:
        # Look in default location
        candidate = frozen_dir / "arrival_profile.json"
        if candidate.exists():
            arrival_path = candidate

    if arrival_path and arrival_path.exists():
        # Validate structure
        profile = json.loads(arrival_path.read_text())
        seeds = {str(s) for s in plan["seeds"]}
        classes = set(plan["services"])
        if set(profile.keys()) == seeds:
            for target in profile.values():
                if set(target.keys()) != classes:
                    print(f"WARNING: arrival_profile classes {set(target.keys())} != plan services {classes}")
                    break
            # Copy to frozen-artifacts if not already there
            dest = frozen_dir / "arrival_profile.json"
            if arrival_path.resolve() != dest.resolve():
                dest.write_bytes(arrival_path.read_bytes())
                changes.append(f"arrival_profile copied to {dest.relative_to(plan_dir)}")
            plan["frozen"]["arrival_profile"] = spec(dest, plan_dir)
            changes.append(f"arrival_profile registered: {spec(dest, plan_dir)['sha256'][:12]}…")
        else:
            print(f"WARNING: arrival_profile seeds {set(profile.keys())} != plan seeds {seeds}")
    else:
        print("WARNING: arrival_profile not found — run measure_arrival_profile.sh first")

    # -------------------------------------------------------------------------
    # 4. Register collection_qualification
    # -------------------------------------------------------------------------
    qual_path = args.qualification
    if qual_path is None:
        candidate = plan_dir / "frozen-artifacts/xdpdump-qualification/collection_qualification.json"
        if candidate.exists():
            qual_path = candidate

    if qual_path and qual_path.exists():
        proof = json.loads(qual_path.read_text())
        arms_in_plan = set(plan["arms"].keys())
        arms_in_proof = set(proof.get("arms", {}).keys())
        if arms_in_proof == arms_in_plan and proof.get("method") == "native-xdp-fentry":
            plan["frozen"]["collection_qualification"] = spec(qual_path, plan_dir)
            changes.append(f"collection_qualification registered: {sha256(qual_path)[:12]}…")
        else:
            missing = arms_in_plan - arms_in_proof
            print(f"WARNING: collection_qualification missing arms: {sorted(missing)}")
    else:
        print("WARNING: collection_qualification not found — run collect_qualification.sh first")

    # -------------------------------------------------------------------------
    # 5. Register lapis-v3-shadow bank + pilot_parity
    # -------------------------------------------------------------------------
    bank_path = args.bank
    parity_path = args.pilot_parity

    if bank_path is None:
        candidate = plan_dir / "arp-testbed/bank.json"
        if candidate.exists():
            bank_path = candidate

    if parity_path is None:
        candidate = plan_dir / "arp-testbed/pilot_parity.json"
        if candidate.exists():
            parity_path = candidate

    if bank_path and bank_path.exists() and parity_path and parity_path.exists():
        # Validate using v3_campaign_evidence
        try:
            from eval_suite.v3_campaign_evidence import load_v3_shadow, load_pilot_identity
            load_v3_shadow(bank_path)
            load_pilot_identity(bank_path, parity_path)
            # Copy to frozen-artifacts/arms/
            dest_bank = frozen_dir / "arms" / "lapis-v3-shadow-bank.json"
            dest_parity = frozen_dir / "arms" / "lapis-v3-shadow-parity.json"
            dest_bank.write_bytes(bank_path.read_bytes())
            dest_parity.write_bytes(parity_path.read_bytes())
            # Update arm in plan
            shadow_arm = plan["arms"]["lapis-v3-shadow"]
            shadow_arm["artifacts"]["bank"] = spec(dest_bank, plan_dir)
            shadow_arm["artifacts"]["pilot_parity"] = spec(dest_parity, plan_dir)
            if "bank" not in shadow_arm["effective"]:
                shadow_arm["effective"].append("bank")
            # Remove from pending
            shadow_arm["pending"] = [p for p in shadow_arm.get("pending", [])
                                     if "bank" not in p and "parity" not in p]
            changes.append(f"lapis-v3-shadow bank registered: {sha256(dest_bank)[:12]}…")
            changes.append(f"lapis-v3-shadow pilot_parity registered: {sha256(dest_parity)[:12]}…")
        except Exception as exc:
            print(f"WARNING: bank/parity validation failed: {exc}")
    else:
        print("WARNING: lapis-v3-shadow bank or pilot_parity not found — run collect_arp_bank.sh first")

    # -------------------------------------------------------------------------
    # 6. Set state → frozen (only if all frozen keys are present)
    # -------------------------------------------------------------------------
    required_frozen_keys = {
        "source", "collector", "generator", "service_config",
        "arrival_profile", "collection_qualification", "capture_pass_object",
    }
    present = {k for k in required_frozen_keys if plan["frozen"].get(k)}
    if present == required_frozen_keys:
        old_state = plan.get("state")
        plan["state"] = "frozen"
        if old_state != "frozen":
            changes.append("state: draft → frozen")
    else:
        missing_keys = required_frozen_keys - present
        print(f"Cannot freeze: missing frozen keys: {sorted(missing_keys)}")

    # -------------------------------------------------------------------------
    # 7. Update pending list
    # -------------------------------------------------------------------------
    resolved = []
    if plan["frozen"].get("arrival_profile"):
        resolved.append("per-seed per-class arrival_profile")
    if plan["frozen"].get("collection_qualification"):
        resolved.append("collection_qualification")
    if plan["arms"]["lapis-v3-shadow"]["artifacts"].get("bank"):
        resolved.append("testbed ARP bank")
        resolved.append("independent scored holdout pilot parity")
    plan["pending"] = [p for p in plan.get("pending", [])
                       if not any(r.lower() in p.lower() for r in resolved)]

    # -------------------------------------------------------------------------
    # 8. Write plan or dry-run report
    # -------------------------------------------------------------------------
    print(f"\nChanges ({len(changes)}):")
    for c in changes:
        print(f"  + {c}")

    if not changes:
        print("  (no changes needed)")

    if args.dry_run:
        print("\nDry run — no files written.")
        return

    plan_path.write_text(json.dumps(plan, indent=2) + "\n")
    print(f"\nPlan written: {plan_path}")

    # -------------------------------------------------------------------------
    # 9. Run --check-freeze
    # -------------------------------------------------------------------------
    print("\nRunning --check-freeze…")
    result = subprocess.run(
        [sys.executable, str(REPO / "eval_suite/v3_campaign_evidence.py"),
         "--check-freeze", str(plan_path)],
        capture_output=True, text=True, cwd=REPO,
    )
    print(result.stdout)
    if result.returncode != 0:
        print("STDERR:", result.stderr[:800])
        sys.exit(result.returncode)


if __name__ == "__main__":
    main()

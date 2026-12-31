# SPDX-License-Identifier: BSD-2-Clause
"""Run the WebUI Chromium gate with one worker and per-viewport artifacts."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

SUITES = ("cli_webui_sync", "commit_preparation", "confirmation", "exhaustion", "probe_freshness", "webui_accessibility")
VIEWPORTS = (1280, 320)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--chromium", type=Path, help="Existing Chromium executable")
    parser.add_argument("--suite", choices=SUITES, action="append")
    parser.add_argument("--viewport", choices=VIEWPORTS, type=int, action="append")
    args = parser.parse_args()
    environment = dict(os.environ)
    if args.chromium:
        environment["LAPIS_CHROMIUM"] = str(args.chromium.resolve(strict=True))
    root = args.artifacts.resolve()
    results = []
    for suite in args.suite or SUITES:
        script = Path(__file__).with_name(f"{suite}_browser.py")
        for width in args.viewport or VIEWPORTS:
            target = root / suite / str(width)
            target.mkdir(parents=True, exist_ok=True)
            report = target / "report.json"
            report.unlink(missing_ok=True)
            with (target / "run.log").open("w") as log:
                try:
                    code = subprocess.run([
                        sys.executable, str(script), "--viewport", str(width), "--artifacts", str(target),
                    ], env=environment, stdout=log, stderr=subprocess.STDOUT, check=False, timeout=150).returncode
                except subprocess.TimeoutExpired:
                    log.write("\nChromium suite exceeded 150 seconds.\n")
                    code = 124
            passed = code == 0 and report.is_file() and json.loads(report.read_text()).get("status") == "PASS"
            result = {"suite": suite, "viewport": width, "exit_code": code, "status": "PASS" if passed else "FAIL"}
            print(json.dumps(result), flush=True)
            results.append(result)
    return int(any(result["status"] == "FAIL" for result in results))


if __name__ == "__main__":
    raise SystemExit(main())

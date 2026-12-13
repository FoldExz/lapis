"""Browser regression for current versus historical service health.

Requires Playwright and its Chromium installation. Uses only local mock services.
"""

import argparse
import json
import os
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "unit"))
from playwright.sync_api import expect, sync_playwright
from webui.helpers import MOCK_RESPONSES, WebUITestMixin as TestLapisWebUI


def main(artifacts, viewports=(1280, 320)):
    artifacts.mkdir(parents=True, exist_ok=True)
    TestLapisWebUI.setUpClass()
    errors = []
    try:
        fixture = TestLapisWebUI
        report = Path(fixture._tmp.name) / "probe.json"
        report.write_text('{"benign":{"per_proto":{"tcp":{"requested":20,"success":20}}}}')
        fixture.handler_cls.PROBE_REPORT = str(report)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path=os.environ.get("LAPIS_CHROMIUM"))
            chromium_version = browser.version
            try:
                for width in viewports:
                    page = browser.new_page(viewport={"width": width, "height": 900},
                                            extra_http_headers={"X-Lapis-Token": fixture.token})
                    page.add_init_script("localStorage.setItem('lapis-language', 'en');")
                    page.on("pageerror", lambda error: errors.append(str(error)))
                    for idx, (age, label) in enumerate(((1, "Fresh"), (3600, "Stale"), (-3600, "Age unknown"), (1, "Fresh"))):
                        stamp = time.time() - age
                        os.utime(report, (stamp, stamp))
                        fixture.handler_cls.sampler_cache.clear()
                        if idx == 0:
                            page.goto(f"http://127.0.0.1:{fixture.port}/")
                        else:
                            page.reload()
                        probe = page.locator(".cc-probe")
                        expect(probe).to_contain_text(label, timeout=10000)
                        expect(probe).to_contain_text("100%")
                        if label != "Fresh":
                            page.screenshot(path=str(artifacts / f"{label.lower().replace(' ', '-')}-{width}.png"), full_page=True)
                        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    original_status = MOCK_RESPONSES["STATUS\n"]
                    try:
                        MOCK_RESPONSES["STATUS\n"] = "ERR daemon response timed out\n"
                        fixture.handler_cls.sampler_cache.clear()
                        page.reload()
                        expect(page.get_by_role("heading", name="Daemon unavailable")).to_be_visible(timeout=10000)
                        expect(page.get_by_role("region", name="Key metrics")).to_contain_text("—")
                        expect(page.get_by_role("region", name="Service probe report")).to_have_count(0)
                        page.screenshot(path=str(artifacts / f"control-unavailable-{width}.png"), full_page=True)
                    finally:
                        MOCK_RESPONSES["STATUS\n"] = original_status
                    fixture.handler_cls.sampler_cache.clear()
                    page.reload()
                    expect(page.locator(".cc-probe")).to_contain_text("Fresh", timeout=10000)
                    original_storage = MOCK_RESPONSES["GET storage json\n"]
                    buffered = json.loads(original_storage[3:])
                    buffered["state"] = "warning"
                    buffered["event"].update(state="warning", queued_records=100, queue_capacity=256,
                                             worker_lag_ms=2500, sample_age_ms=3000)
                    buffered["audit"].update(state="warning", queued_records=2, queue_capacity=128,
                                             worker_lag_ms=2500, sample_age_ms=3000)
                    try:
                        MOCK_RESPONSES["GET storage json\n"] = "OK " + json.dumps(buffered)
                        fixture.handler_cls.sampler_cache.clear()
                        page.reload()
                        expect(page.locator('[aria-label="Log storage warning"]')).to_be_visible(timeout=10000)
                        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                        page.screenshot(path=str(artifacts / f"buffered-logging-{width}.png"), full_page=True)
                    finally:
                        MOCK_RESPONSES["GET storage json\n"] = original_storage
                    fixture.handler_cls.sampler_cache.clear()
                    page.reload()
                    expect(page.locator('[aria-label="Log storage warning"]')).to_have_count(0)
                    page.close()
            finally:
                browser.close()
        assert not errors, errors
        result = {"status": "PASS", "viewports": list(viewports), "chromium_version": chromium_version,
                  "states": ["fresh", "stale", "future_timestamp_unknown", "recovery", "control_unavailable", "control_recovery", "buffered_logging", "logging_recovery"],
                  "javascript_errors": errors, "source": "local mocked daemon and real probe file"}
        (artifacts / "report.json").write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result))
    finally:
        TestLapisWebUI.tearDownClass()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--viewport", type=int, choices=(1280, 320))
    args = parser.parse_args()
    main(args.artifacts, (args.viewport,) if args.viewport else (1280, 320))

"""Browser regression for current versus historical service health.

Requires Playwright and its Chromium installation. Uses only local mock services.
"""

import argparse
import json
import os
from pathlib import Path
import time

from playwright.sync_api import expect, sync_playwright
from test_webui import MOCK_RESPONSES, TestLapisWebUI


def main(artifacts):
    artifacts.mkdir(parents=True, exist_ok=True)
    TestLapisWebUI.setUpClass()
    errors = []
    try:
        fixture = TestLapisWebUI
        report = Path(fixture._tmp.name) / "probe.json"
        report.write_text('{"benign":{"per_proto":{"tcp":{"requested":20,"success":20}}}}')
        fixture.handler_cls.PROBE_REPORT = str(report)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                for width in (1280, 320):
                    page = browser.new_page(viewport={"width": width, "height": 900},
                                            extra_http_headers={"X-Lapis-Token": fixture.token})
                    page.on("pageerror", lambda error: errors.append(str(error)))
                    for age, label in ((1, "100.0%"), (3600, "Stale"), (-3600, "Unknown"), (1, "100.0%")):
                        stamp = time.time() - age
                        os.utime(report, (stamp, stamp))
                        page.goto(f"http://127.0.0.1:{fixture.port}/")
                        expect(page.locator("#traffic-service")).to_have_text(label)
                        if label != "100.0%":
                            assert "c-pos" not in page.locator("#traffic-service").get_attribute("class")
                            expect(page.locator("#dash-probe-status")).to_contain_text("Last result 100.0%")
                            assert page.locator("#dash-probe-body .c-pos").count() == 0
                            page.screenshot(path=str(artifacts / f"{label.lower()}-{width}.png"), full_page=True)
                        else:
                            assert "c-pos" in page.locator("#traffic-service").get_attribute("class")
                        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    original_status = MOCK_RESPONSES["STATUS\n"]
                    try:
                        MOCK_RESPONSES["STATUS\n"] = "ERR daemon response timed out\n"
                        page.goto(f"http://127.0.0.1:{fixture.port}/")
                        expect(page.locator("#dash-notice")).to_contain_text("Live status unavailable")
                        expect(page.locator("#dash-notice")).not_to_contain_text("Daemon offline")
                        expect(page.locator("#traffic-rx")).to_have_text("—")
                        page.screenshot(path=str(artifacts / f"control-unavailable-{width}.png"), full_page=True)
                    finally:
                        MOCK_RESPONSES["STATUS\n"] = original_status
                    page.goto(f"http://127.0.0.1:{fixture.port}/")
                    expect(page.locator("#traffic-service")).to_have_text("100.0%")
                    original_storage = MOCK_RESPONSES["GET storage json\n"]
                    buffered = json.loads(original_storage[3:])
                    buffered["state"] = "warning"
                    buffered["event"].update(state="warning", queued_records=100, queue_capacity=256,
                                             worker_lag_ms=2500, sample_age_ms=3000)
                    buffered["audit"].update(state="warning", queued_records=2, queue_capacity=128,
                                             worker_lag_ms=2500, sample_age_ms=3000)
                    try:
                        MOCK_RESPONSES["GET storage json\n"] = "OK " + json.dumps(buffered)
                        page.goto(f"http://127.0.0.1:{fixture.port}/")
                        expect(page.locator("#dash-storage")).to_contain_text("100/256 records buffered")
                        expect(page.locator("#dash-storage")).to_contain_text("Log writer delayed")
                        expect(page.locator("#dash-storage-status")).to_have_text("Needs attention")
                        page.locator("#h-storage").scroll_into_view_if_needed()
                        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                        page.screenshot(path=str(artifacts / f"buffered-logging-{width}.png"), full_page=True)
                    finally:
                        MOCK_RESPONSES["GET storage json\n"] = original_storage
                    page.goto(f"http://127.0.0.1:{fixture.port}/")
                    expect(page.locator("#dash-storage")).not_to_contain_text("100/256 records buffered")
                    page.close()
            finally:
                browser.close()
        assert not errors, errors
        result = {"status": "PASS", "viewports": [1280, 320],
                  "states": ["fresh", "stale", "future_timestamp_unknown", "recovery", "control_unavailable", "control_recovery", "buffered_logging", "logging_recovery"],
                  "javascript_errors": errors, "source": "local mocked daemon and real probe file"}
        (artifacts / "report.json").write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result))
    finally:
        TestLapisWebUI.tearDownClass()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    main(parser.parse_args().artifacts)

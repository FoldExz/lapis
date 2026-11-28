"""Check queued COMMIT UX and cancellation against a private mocked daemon."""

import argparse
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright
from test_webui import MOCK_RESPONSES, TestLapisWebUI


def main(artifacts):
    artifacts.mkdir(parents=True, exist_ok=True)
    saved = dict(MOCK_RESPONSES)

    def status(phase="idle", *, trial=False):
        preparing = phase in ("writing", "cancelling")
        MOCK_RESPONSES["GET running\n"] = (
            "OK running_revision=15 running_parent_revision=13 running_tree_id=13a "
            "candidate_base_revision=15 mode=observe window_ms=1000 flags=56 "
            f"pending_confirm={int(trial)} confirm_remaining_s={30 if trial else 0} "
            f"running_gen={100 if trial else 99} confirm_probe=verified confirm_recovery=none "
            f"commit_preparing={int(preparing)} commit_preparation={phase} "
            "commit_generation=901 commit_preparation_age_ms=2000\n"
        )

    TestLapisWebUI.setUpClass()
    errors = []
    try:
        fixture = TestLapisWebUI
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                for width in (1280, 320):
                    status()
                    MOCK_RESPONSES["GET config\n"] = saved["GET config\n"].replace("window_ms=1000", "window_ms=1200")
                    page = browser.new_page(viewport={"width": width, "height": 900},
                                            extra_http_headers={"X-Lapis-Token": fixture.token})
                    page.on("pageerror", lambda error: errors.append(str(error)))

                    def commit(route):
                        status("writing")
                        MOCK_RESPONSES["GET config\n"] = MOCK_RESPONSES["GET config\n"].replace("generation=900", "generation=901")
                        route.fulfill(status=200, content_type="application/json",
                                      body=json.dumps({"ok": True, "data": "preparing-commit"}))

                    def cancel(route):
                        assert route.request.post_data_json["generation"] == "901"
                        status("cancelling")
                        route.fulfill(status=200, content_type="application/json",
                                      body=json.dumps({"ok": True, "data": "commit cancellation requested"}))

                    page.route("**/api/commit", commit)
                    page.route("**/api/cancel-commit", cancel)
                    page.goto(f"http://127.0.0.1:{fixture.port}/#commit")
                    page.get_by_role("button", name="Apply temporarily", exact=True).click()
                    expect(page.locator("#preparation-status")).to_contain_text("confirmation timer has not started")
                    expect(page.locator("#top-commit")).to_have_text("Preparing")
                    expect(page.locator("[data-action=confirm]")).to_have_count(0)
                    expect(page.locator("#commit-pending-wrap")).not_to_contain_text("Policy saved")
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    page.screenshot(path=str(artifacts / f"preparing-{width}.png"), full_page=True)

                    page.get_by_role("button", name="Cancel preparation", exact=True).click()
                    expect(page.locator("#preparation-status")).to_contain_text("Cancellation requested")
                    expect(page.get_by_role("button", name="Cancel preparation", exact=True)).to_be_disabled()
                    status("cancelled")
                    expect(page.locator("#commit-pending-wrap")).to_contain_text("Commit preparation cancelled", timeout=12000)
                    expect(page.locator("[data-action=confirm]")).to_have_count(0)

                    status("failed")
                    expect(page.locator("#commit-pending-wrap")).to_contain_text("Commit preparation failed", timeout=12000)
                    page.screenshot(path=str(artifacts / f"failed-{width}.png"), full_page=True)

                    status("timeout")
                    expect(page.locator("#commit-pending-wrap")).to_contain_text("Commit preparation timed out", timeout=12000)

                    status("writing")
                    expect(page.locator("#preparation-status")).to_contain_text("confirmation timer has not started", timeout=12000)
                    status(trial=True)
                    expect(page.locator("#trial-status")).to_be_visible(timeout=12000)
                    expect(page.locator("[data-action=confirm]")).to_be_enabled()
                    expect(page.locator("#top-commit")).to_contain_text("Trial")
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    page.screenshot(path=str(artifacts / f"trial-active-{width}.png"), full_page=True)
                    page.close()
            finally:
                browser.close()
        assert not errors, errors
        result = {"status": "PASS", "viewports": [1280, 320],
                  "states": ["preparing", "cancelling", "cancelled", "failed", "timeout", "trial_after_preparation"],
                  "javascript_errors": errors, "source": "private mock daemon; intercepted COMMIT/cancel POSTs"}
        (artifacts / "report.json").write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result))
    finally:
        MOCK_RESPONSES.clear()
        MOCK_RESPONSES.update(saved)
        TestLapisWebUI.tearDownClass()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    main(parser.parse_args().artifacts)

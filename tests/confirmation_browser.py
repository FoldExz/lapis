"""Check confirmation, delayed persistence and retry on a local mock daemon."""

import argparse
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright
from test_webui import MOCK_RESPONSES, TestLapisWebUI


def main(artifacts):
    artifacts.mkdir(parents=True, exist_ok=True)
    original = MOCK_RESPONSES["GET running\n"]

    def running(*, pending=True, remaining=30, recovery="none", persistence="idle"):
        MOCK_RESPONSES["GET running\n"] = (
            "OK running_revision=15 running_parent_revision=13 running_tree_id=13a "
            "candidate_base_revision=15 mode=observe window_ms=1000 flags=56 "
            f"pending_confirm={int(pending)} confirm_remaining_s={remaining} "
            f"running_gen=99 confirm_probe=verified confirm_recovery={recovery} "
            f"persistence={persistence} persistence_age_ms=2000\n"
        )

    TestLapisWebUI.setUpClass()
    errors = []
    try:
        fixture = TestLapisWebUI
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                for width in (1280, 320):
                    running()
                    page = browser.new_page(viewport={"width": width, "height": 900},
                                            extra_http_headers={"X-Lapis-Token": fixture.token})
                    page.on("pageerror", lambda error: errors.append(str(error)))

                    def confirm(route):
                        running(remaining=0, recovery="saving", persistence="writing")
                        route.fulfill(status=200, content_type="application/json",
                                      body=json.dumps({"ok": True, "data": "confirmed persistence=pending"}))

                    # Intercept POST explicitly. All GETs use the test's private Unix socket.
                    page.route("**/api/confirm", confirm)
                    page.goto(f"http://127.0.0.1:{fixture.port}/#commit")
                    button = page.locator('[data-action="confirm"]')
                    expect(button).to_be_enabled()
                    button.click()
                    expect(page.locator("body")).to_contain_text("Policy confirmed. Saving configuration")
                    expect(page.locator("#trial-status")).to_contain_text("Waiting for the daemon to save it")
                    expect(page.locator("#commit-pending-wrap .card-title")).to_have_text("Saving configuration")
                    expect(page.locator("#top-commit")).to_have_text("Saving")
                    expect(page.locator("#diff-table-wrap")).not_to_contain_text("timed policy trial")
                    expect(button).to_be_disabled()
                    expect(page.locator("#commit-pending-wrap")).not_to_contain_text("Policy saved.")
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    page.screenshot(path=str(artifacts / f"saving-{width}.png"), full_page=True)

                    running(remaining=0, recovery="saving", persistence="retrying")
                    expect(page.locator("#trial-status")).to_contain_text("Saving failed. The daemon will retry.", timeout=12000)
                    expect(page.locator("#top-commit")).to_have_text("Save retrying")
                    expect(button).to_be_disabled()
                    expect(page.locator("#commit-pending-wrap")).not_to_contain_text("Policy saved.")
                    page.screenshot(path=str(artifacts / f"retrying-{width}.png"), full_page=True)

                    running(pending=False, remaining=0)
                    expect(page.locator("#commit-pending-wrap")).to_contain_text("Policy saved. Running revision 15.", timeout=12000)
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    page.screenshot(path=str(artifacts / f"saved-{width}.png"), full_page=True)
                    page.close()
            finally:
                browser.close()
        assert not errors, errors
        result = {"status": "PASS", "viewports": [1280, 320],
                  "states": ["awaiting_confirmation", "saving", "retrying", "saved"],
                  "javascript_errors": errors, "source": "local mocked daemon; intercepted confirmation POST"}
        (artifacts / "report.json").write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result))
    finally:
        MOCK_RESPONSES["GET running\n"] = original
        TestLapisWebUI.tearDownClass()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    main(parser.parse_args().artifacts)

"""Check confirmation, delayed persistence and retry on a local mock daemon."""

import argparse
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "unit"))
from playwright.sync_api import expect, sync_playwright
from webui.helpers import MOCK_RESPONSES, WebUITestMixin as TestLapisWebUI


def main(artifacts, viewports=(1280, 320)):
    artifacts.mkdir(parents=True, exist_ok=True)
    saved = dict(MOCK_RESPONSES)
    MOCK_RESPONSES["GET identity\n"] = "OK instance_id=11111111111111111111111111111111\n"

    def running(*, pending=True, remaining=30, recovery="none", persistence="idle"):
        MOCK_RESPONSES["GET running\n"] = (
            "OK running_revision=15 running_parent_revision=13 running_tree_id=13a "
            "candidate_base_revision=15 mode=observe window_ms=1000 flags=56 "
            f"pending_confirm={int(pending)} confirm_remaining_s={remaining} "
            f"running_gen=99 confirm_probe=verified confirm_recovery={recovery} "
            f"persistence={persistence} persistence_age_ms=2000 candidate_generation=900\n"
        )
        TestLapisWebUI.handler_cls.sampler_cache.clear()

    TestLapisWebUI.setUpClass()
    errors = []
    try:
        fixture = TestLapisWebUI
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path=os.environ.get("LAPIS_CHROMIUM"))
            chromium_version = browser.version
            try:
                for width in viewports:
                    running()
                    page = browser.new_page(viewport={"width": width, "height": 900},
                                            extra_http_headers={"X-Lapis-Token": fixture.token})
                    page.add_init_script("localStorage.setItem('lapis-language', 'en');")
                    page.on("pageerror", lambda error: errors.append(str(error)))

                    def operations(route):
                        req = route.request.post_data_json or {}
                        if req.get("action") == "confirm":
                            running(remaining=0, recovery="saving", persistence="writing")
                            route.fulfill(status=200, content_type="application/json",
                                          body=json.dumps({"ok": True, "data": "confirmed persistence=pending",
                                                           "persistence": "pending",
                                                           "operation": {"id": req.get("id", "0" * 32), "action": "confirm", "state": "accepted"}}))
                        else:
                            route.continue_()

                    # Intercept POST explicitly. All GETs use the test's private Unix socket.
                    page.route("**/api/v1/operations", operations)
                    page.goto(f"http://127.0.0.1:{fixture.port}/#commit")
                    button = page.get_by_role("button", name="Confirm Now", exact=True)
                    expect(button).to_be_enabled(timeout=10000)
                    button.click()
                    page.locator("dialog.modal").get_by_role("button", name="Confirm", exact=True).click()
                    badge = page.locator(".page-header [role='status']")
                    expect(badge).to_have_text("Saving configuration", timeout=10000)
                    expect(page.locator("body")).to_contain_text("Trial confirmed. Saving configuration is pending.")
                    expect(button).to_be_disabled()
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    page.screenshot(path=str(artifacts / f"saving-{width}.png"), full_page=True)

                    running(remaining=0, recovery="saving", persistence="retrying")
                    expect(badge).to_have_text("Retrying configuration persistence", timeout=12000)
                    expect(button).to_be_disabled()
                    page.screenshot(path=str(artifacts / f"retrying-{width}.png"), full_page=True)

                    running(pending=False, remaining=0)
                    expect(badge).to_have_text("In sync", timeout=12000)
                    expect(page.get_by_role("region", name="Effective vs Candidate")).to_contain_text("Rev 15")
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    page.screenshot(path=str(artifacts / f"saved-{width}.png"), full_page=True)
                    page.close()
            finally:
                browser.close()
        assert not errors, errors
        result = {"status": "PASS", "viewports": list(viewports), "chromium_version": chromium_version,
                  "states": ["awaiting_confirmation", "saving", "retrying", "saved"],
                  "javascript_errors": errors, "source": "local mocked daemon; intercepted confirmation POST"}
        (artifacts / "report.json").write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result))
    finally:
        MOCK_RESPONSES.clear()
        MOCK_RESPONSES.update(saved)
        TestLapisWebUI.tearDownClass()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--viewport", type=int, choices=(1280, 320))
    args = parser.parse_args()
    main(args.artifacts, (args.viewport,) if args.viewport else (1280, 320))

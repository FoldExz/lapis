"""Check queued COMMIT UX and cancellation against a private mocked daemon."""

import argparse
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "unit"))
from playwright.sync_api import expect, sync_playwright
from webui.helpers import MOCK_RESPONSES, WebUITestMixin as TestLapisWebUI
from lapis_ui.operations import OperationsStore


def main(artifacts, viewports=(1280, 320)):
    artifacts.mkdir(parents=True, exist_ok=True)
    saved = dict(MOCK_RESPONSES)
    MOCK_RESPONSES["GET identity\n"] = "OK instance_id=11111111111111111111111111111111\n"
    MOCK_RESPONSES["VALIDATE IF 900\n"] = "OK valid generation=900\n"

    def status(phase="idle", *, trial=False):
        preparing = phase in ("writing", "cancelling")
        MOCK_RESPONSES["GET running\n"] = (
            "OK running_revision=15 running_parent_revision=13 running_tree_id=13a "
            "candidate_base_revision=15 mode=observe window_ms=1000 flags=56 "
            f"pending_confirm={int(trial)} confirm_remaining_s={30 if trial else 0} "
            f"running_gen={100 if trial else 99} confirm_probe=verified confirm_recovery=none "
            f"commit_preparing={int(preparing)} commit_preparation={phase} "
            f"candidate_generation={901 if preparing or trial else 900} "
            "commit_generation=901 commit_preparation_age_ms=2000\n"
        )
        TestLapisWebUI.handler_cls.sampler_cache.clear()

    TestLapisWebUI.setUpClass()
    TestLapisWebUI.handler_cls.OPERATIONS = OperationsStore(Path(TestLapisWebUI._tmp.name) / "preparation.sqlite")
    errors = []
    try:
        fixture = TestLapisWebUI
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path=os.environ.get("LAPIS_CHROMIUM"))
            chromium_version = browser.version
            try:
                for width in viewports:
                    status()
                    MOCK_RESPONSES["GET config\n"] = saved["GET config\n"].replace("window_ms=1000", "window_ms=1200")
                    page = browser.new_page(viewport={"width": width, "height": 900},
                                            extra_http_headers={"X-Lapis-Token": fixture.token})
                    page.add_init_script("localStorage.setItem('lapis-language', 'en');")
                    page.on("pageerror", lambda error: errors.append(str(error)))

                    def operations(route):
                        req = route.request.post_data_json or {}
                        action = req.get("action")
                        if action == "commit":
                            status("writing")
                            MOCK_RESPONSES["GET config\n"] = MOCK_RESPONSES["GET config\n"].replace("generation=900", "generation=901")
                            route.fulfill(status=200, content_type="application/json",
                                          body=json.dumps({"ok": True, "data": "preparing-commit",
                                                           "operation": {"id": req.get("id", "0" * 32), "action": "commit", "state": "accepted"}}))
                        elif action == "cancel-commit":
                            assert req.get("arguments", {}).get("generation") == "901"
                            status("cancelling")
                            route.fulfill(status=200, content_type="application/json",
                                          body=json.dumps({"ok": True, "data": "commit cancellation requested",
                                                           "operation": {"id": req.get("id", "0" * 32), "action": "cancel-commit", "state": "accepted"}}))
                        else:
                            route.continue_()

                    page.route("**/api/v1/operations", operations)
                    page.goto(f"http://127.0.0.1:{fixture.port}/#commit")
                    commit = page.get_by_role("button", name="Commit / Commit-Confirm", exact=True)
                    expect(commit).to_be_enabled()
                    commit.press("Enter")
                    page.get_by_role("button", name="Validate candidate", exact=True).click()
                    expect(page.get_by_role("button", name="Start trial", exact=True)).to_be_enabled(timeout=10000)
                    page.get_by_role("button", name="Start trial", exact=True).click()
                    page.get_by_role("dialog", name="Start policy trial?").get_by_role(
                        "button", name="Start trial", exact=True,
                    ).click()
                    badge = page.locator(".page-header [role='status']")
                    expect(badge).to_have_text("Preparing trial", timeout=10000)
                    expect(page.get_by_role("button", name="Confirm Now", exact=True)).to_have_count(0)
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    page.screenshot(path=str(artifacts / f"preparing-{width}.png"), full_page=True)

                    page.get_by_role("button", name="Cancel preparation", exact=True).click()
                    page.get_by_role("dialog", name="Cancel trial preparation?").get_by_role(
                        "button", name="Cancel preparation", exact=True,
                    ).click()
                    expect(badge).to_have_text("Cancelling preparation", timeout=10000)
                    expect(page.get_by_role("button", name="Cancel preparation", exact=True)).to_be_disabled()
                    status("cancelled")
                    expect(badge).to_have_text("Preparation cancelled", timeout=12000)
                    expect(page.get_by_role("button", name="Confirm Now", exact=True)).to_have_count(0)

                    status("failed")
                    expect(badge).to_have_text("Preparation failed", timeout=12000)
                    page.screenshot(path=str(artifacts / f"failed-{width}.png"), full_page=True)

                    status("timeout")
                    expect(badge).to_have_text("Preparation timed out", timeout=12000)

                    status("writing")
                    expect(badge).to_have_text("Preparing trial", timeout=12000)
                    status(trial=True)
                    expect(badge).to_have_text("Trial active", timeout=12000)
                    expect(page.get_by_role("button", name="Confirm Now", exact=True)).to_be_enabled()
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    page.screenshot(path=str(artifacts / f"trial-active-{width}.png"), full_page=True)
                    page.close()
            finally:
                browser.close()
        assert not errors, errors
        result = {"status": "PASS", "viewports": list(viewports), "chromium_version": chromium_version,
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
    parser.add_argument("--viewport", type=int, choices=(1280, 320))
    args = parser.parse_args()
    main(args.artifacts, (args.viewport,) if args.viewport else (1280, 320))

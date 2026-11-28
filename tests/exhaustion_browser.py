"""Check quota failure diagnostics and honest save state at two viewport sizes."""
import argparse
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright
from test_webui import MOCK_RESPONSES, TestLapisWebUI


def main(artifacts):
    artifacts.mkdir(parents=True, exist_ok=True)
    original = dict(MOCK_RESPONSES)
    errors = []

    def status(pending=False):
        MOCK_RESPONSES["GET running\n"] = (
            "OK running_revision=15 running_parent_revision=13 running_tree_id=13a "
            "candidate_base_revision=15 mode=observe window_ms=1000 flags=56 "
            f"pending_confirm={int(pending)} confirm_remaining_s=0 running_gen=99 "
            f"confirm_probe=verified confirm_recovery={'saving' if pending else 'none'} "
            f"persistence={'retrying' if pending else 'idle'} persistence_age_ms=2000 "
            f"commit_preparing=0 commit_preparation={'idle' if pending else 'failed'} commit_generation=901\n"
        )

    def storage(failed=True):
        data = json.loads(original["GET storage json\n"][3:])
        data["config"].update(state="error" if failed else "ok", persistence_errno=122 if failed else 0,
                              persistence_error="quota_exceeded" if failed else "none")
        MOCK_RESPONSES["GET storage json\n"] = "OK " + json.dumps(data)

    TestLapisWebUI.setUpClass()
    try:
        fixture = TestLapisWebUI
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                for width in (1280, 320):
                    status()
                    storage()
                    page = browser.new_page(viewport={"width": width, "height": 900},
                                            extra_http_headers={"X-Lapis-Token": fixture.token})
                    page.on("pageerror", lambda error: errors.append(str(error)))
                    base = f"http://127.0.0.1:{fixture.port}/"
                    page.goto(base)
                    expect(page.locator("#dash-storage")).to_contain_text("storage quota exceeded")
                    expect(page.locator("#dash-storage-status")).to_have_text("Storage or logging error")
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    page.screenshot(path=str(artifacts / f"quota-overview-{width}.png"), full_page=True)

                    page.goto(base + "#commit")
                    expect(page.locator("#commit-pending-wrap")).to_contain_text("running policy is unchanged")
                    expect(page.locator("#commit-pending-wrap")).to_contain_text("storage quota exceeded")
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")

                    status(pending=True)
                    page.reload()
                    expect(page.locator("#trial-status")).to_contain_text("storage quota exceeded")
                    expect(page.locator("#top-commit")).to_have_text("Save retrying")
                    expect(page.locator("#commit-pending-wrap")).not_to_contain_text("Policy saved.")
                    expect(page.locator('[data-action="confirm"]')).to_be_disabled()
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    page.screenshot(path=str(artifacts / f"quota-retrying-{width}.png"), full_page=True)

                    storage(failed=False)
                    MOCK_RESPONSES["GET running\n"] = original["GET running\n"]
                    page.goto(base)
                    expect(page.locator("#dash-storage-status")).to_have_text("Healthy")
                    expect(page.locator("#dash-storage")).not_to_contain_text("write failed")
                    page.close()
            finally:
                browser.close()
        assert not errors, errors
        report = {"status": "PASS", "viewports": [1280, 320], "javascript_errors": errors,
                  "states": ["quota_despite_free_capacity", "commit_failed", "confirmation_retrying", "recovered"],
                  "source": "local mock daemon and actual WebUI/Chromium"}
        (artifacts / "report.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report))
    finally:
        MOCK_RESPONSES.clear()
        MOCK_RESPONSES.update(original)
        TestLapisWebUI.tearDownClass()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    main(parser.parse_args().artifacts)

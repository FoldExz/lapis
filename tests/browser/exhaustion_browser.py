"""Check quota failure diagnostics and honest save state at two viewport sizes."""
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
    original = dict(MOCK_RESPONSES)
    MOCK_RESPONSES["GET identity\n"] = "OK instance_id=11111111111111111111111111111111\n"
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
        data["state"] = "error" if failed else "ok"
        data["event"]["state"] = "error" if failed else "ok"
        data["config"].update(state="error" if failed else "ok", persistence_errno=122 if failed else 0,
                              persistence_error="quota_exceeded" if failed else "none")
        MOCK_RESPONSES["GET storage json\n"] = "OK " + json.dumps(data)
        TestLapisWebUI.handler_cls.sampler_cache.clear()

    TestLapisWebUI.setUpClass()
    try:
        fixture = TestLapisWebUI
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path=os.environ.get("LAPIS_CHROMIUM"))
            chromium_version = browser.version
            try:
                for width in viewports:
                    status()
                    storage()
                    page = browser.new_page(viewport={"width": width, "height": 900},
                                            extra_http_headers={"X-Lapis-Token": fixture.token})
                    page.add_init_script("localStorage.setItem('lapis-language', 'en');")
                    page.on("pageerror", lambda error: errors.append(str(error)))
                    base = f"http://127.0.0.1:{fixture.port}/"
                    page.goto(base)
                    expect(page.locator('[aria-label="Log storage error"]')).to_be_visible(timeout=10000)
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    page.screenshot(path=str(artifacts / f"quota-overview-{width}.png"), full_page=True)

                    page.goto(base + "#commit")
                    badge = page.locator(".page-header [role='status']")
                    expect(badge).to_have_text("Preparation failed", timeout=10000)
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")

                    status(pending=True)
                    page.reload()
                    expect(badge).to_have_text("Retrying configuration persistence", timeout=10000)
                    expect(page.get_by_role("button", name="Confirm Now", exact=True)).to_be_disabled()
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    page.screenshot(path=str(artifacts / f"quota-retrying-{width}.png"), full_page=True)

                    storage(failed=False)
                    MOCK_RESPONSES["GET running\n"] = original["GET running\n"]
                    fixture.handler_cls.sampler_cache.clear()
                    page.goto(base)
                    page.reload()
                    expect(page.locator('[aria-label="Log storage error"]')).to_have_count(0)
                    page.close()
            finally:
                browser.close()
        assert not errors, errors
        report = {"status": "PASS", "viewports": list(viewports), "chromium_version": chromium_version, "javascript_errors": errors,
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
    parser.add_argument("--viewport", type=int, choices=(1280, 320))
    args = parser.parse_args()
    main(args.artifacts, (args.viewport,) if args.viewport else (1280, 320))

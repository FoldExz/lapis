# SPDX-License-Identifier: BSD-2-Clause
"""Check axe-core WCAG 2.1 AA and browser-enforced content boundaries."""

import argparse
from contextlib import ExitStack, closing
import http.client
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "unit"))
from playwright.sync_api import expect, sync_playwright
from webui.helpers import MOCK_RESPONSES, ROOT, WebUITestMixin
from lapis_ui.server import LapisHTTPServer


def verify_sse_saturation(page, base, port, token):
    headers = {"X-Lapis-Token": token, "Accept": "text/event-stream"}
    with ExitStack() as clients:
        for _ in range(8):
            client = clients.enter_context(closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)))
            client.request("GET", "/api/v1/events", headers=headers)
            stream = clients.enter_context(client.getresponse())
            assert stream.status == 200 and stream.readline().startswith(b"id: ")
        with page.expect_response(lambda response: response.url == base + "api/v1/events" and response.status == 503):
            page.goto(base + "#command-center")
        expect(page.get_by_role("region", name="Key metrics")).to_be_visible()
        with page.expect_response(lambda response: response.url == base + "api/v1/live" and response.ok):
            page.get_by_role("button", name="Refresh", exact=True).click()


def run(artifacts, width):
    class Fixture(WebUITestMixin):
        SERVER_TYPE = LapisHTTPServer

    artifacts.mkdir(parents=True, exist_ok=True)
    axe = (ROOT / "src/webui/frontend/node_modules/axe-core/axe.min.js").read_text()
    marker = '<b data-untrusted-marker>fixture text</b>'
    policy = {"acls": [{"acl_id": 1, "rules": [{"seq": 1, "name": marker, "action": "drop"}]}]}
    response = "OK " + json.dumps(policy) + "\n"
    commands = ["GET acl-policy json\n", "GET candidate-acl-policy json\n"]
    original = {cmd: MOCK_RESPONSES.get(cmd) for cmd in commands}
    MOCK_RESPONSES.update(dict.fromkeys(commands, response))
    Fixture.setUpClass()
    try:
        base = f"http://127.0.0.1:{Fixture.port}/"
        viewport = {"width": width, "height": 900}
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path=os.environ.get("LAPIS_CHROMIUM"))
            try:
                login = browser.new_page(viewport=viewport)
                login_response = login.goto(base)
                expect(login.get_by_role("heading", name="Sign in")).to_be_visible()
                csp = login_response.headers["content-security-policy"]
                assert "script-src 'nonce-" in csp and "'unsafe-inline'" not in csp
                assert "frame-ancestors 'none'" in csp
                assert login.evaluate("""() => new Promise(resolve => {
                    document.addEventListener('securitypolicyviolation', event => {
                        resolve(event.blockedURI === 'inline' &&
                            event.effectiveDirective.startsWith('script-src') &&
                            !document.body.hasAttribute('data-fixture-inline'));
                    }, {once: true});
                    const script = document.createElement('script');
                    script.textContent = "document.body.setAttribute('data-fixture-inline', '1')";
                    document.body.append(script);
                    setTimeout(() => resolve(false), 1500);
                })"""), "Chromium did not enforce the CSP inline-script policy"
                assert csp != login.reload().headers["content-security-policy"]
                login.route("**/api/v1/auth/login", lambda route: route.continue_(
                    post_data={**route.request.post_data_json, marker: "fixture"},
                ))
                login.get_by_label("Access token", exact=True).fill("fixture")
                login.get_by_role("button", name="Sign in", exact=True).click()
                expect(login.locator("#login-feedback")).to_contain_text(marker)
                expect(login.locator("[data-untrusted-marker]")).to_have_count(0)
                login.unroute("**/api/v1/auth/login")
                login.reload()

                page = browser.new_page(viewport=viewport, extra_http_headers={"X-Lapis-Token": Fixture.token})
                page.add_init_script("localStorage.setItem('lapis-language', 'en');")
                verify_sse_saturation(page, base, Fixture.port, Fixture.token)
                views = {}
                for label, route, target in (
                    ("login", None, "#login-form"),
                    ("overview", "#command-center", ".kpi-strip"),
                    ("policy", "#policy", ".page-header h1"),
                    ("acl", "#acl", ".page-header h1"),
                    ("commits", "#commit", "#commit-tabpanel"),
                    ("history", "#history", ".page-header h1"),
                ):
                    current = login if route is None else page
                    if route:
                        current.goto(base + route)
                    expect(current.locator(target).first).to_be_visible()
                    if label == "acl":
                        expect(current.get_by_text(marker, exact=True).first).to_be_visible()
                        expect(current.locator("[data-untrusted-marker]")).to_have_count(0)
                    current.evaluate(axe)
                    result = current.evaluate("""async () => {
                        const report = await axe.run({runOnly: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']});
                        return { version: report.testEngine.version, passes: report.passes.length,
                            violations: report.violations.map(({id, impact, nodes}) =>
                                ({id, impact, targets: nodes.map(node => node.target)})) };
                    }""")
                    views[label] = result
                unexpected = [
                    {"view": label, **violation}
                    for label, result in views.items() for violation in result["violations"]
                    if violation["impact"] == "critical"
                ]
                report = {
                    "status": "FAIL" if unexpected else "PASS", "viewport": width,
                    "chromium_version": browser.version, "views": views,
                    "csp_inline_blocked": True, "untrusted_acl_text_rendered_literally": True,
                    "untrusted_login_error_rendered_literally": True,
                    "overview_refresh_at_sse_capacity": True,
                }
                (artifacts / "report.json").write_text(json.dumps(report, indent=2) + "\n")
                print(json.dumps(report))
                assert not unexpected, unexpected
            finally:
                browser.close()
    finally:
        Fixture.tearDownClass()
        for cmd, value in original.items():
            if value is None:
                MOCK_RESPONSES.pop(cmd, None)
            else:
                MOCK_RESPONSES[cmd] = value


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--viewport", type=int, choices=(1280, 320), required=True)
    args = parser.parse_args()
    run(args.artifacts, args.viewport)

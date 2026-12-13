# SPDX-License-Identifier: BSD-2-Clause
"""Run OpenAPI conformance against the real handler in a loopback-only fixture."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
from urllib.request import Request, urlopen
from unittest.mock import patch

from tests.unit.webui.helpers import MOCK_RESPONSES, WebUITestMixin
from lapis_ui.auth import ApiRateLimiter, hash_bearer_token
from lapis_ui.operations import OperationsStore, now_ms


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report-dir", type=Path, required=True)
    parser.add_argument("--max-examples", type=int, default=10)
    args = parser.parse_args()
    report_dir = args.report_dir.resolve()

    class Fixture(WebUITestMixin):
        pass

    Fixture.setUpClass()
    try:
        root = Path(Fixture._tmp.name)
        store = OperationsStore(root / "contract.sqlite")
        audit = root / "audit.jsonl"
        telemetry = root / "events.jsonl"
        audit.write_text(json.dumps({"t": 1, "wall_ms": now_ms(), "action": "validate", "result": "accepted"}) + "\n")
        store.ingest(str(telemetry), str(audit))
        handler = Fixture.handler_cls
        handler.TELEMETRY_LOG = str(telemetry)
        handler.PROBE_REPORT = str(root / "probe.json")
        handler.OPERATIONS = store
        handler.SSE_MAX_FRAMES = 1
        handler.ENABLE_LIFECYCLE_API = False
        # Rate-limit behavior has its own HTTP regressions. Keep requests reaching
        # the endpoint during contract generation with a separate fixture bucket.
        handler.MUTATION_RATE_LIMITER = ApiRateLimiter(max_requests=10000, window_seconds=60)
        token = "local-schema-fixture-admin"
        handler.BEARER_TOKENS = {
            hash_bearer_token(token): {"user": "schema", "role": "admin", "scopes": ["admin"]},
        }
        base_url = f"http://127.0.0.1:{Fixture.port}"
        auth = f"Bearer {token}"
        schema = root / "served-openapi.json"
        request = Request(base_url + "/api/v1/openapi.json", headers={"Authorization": auth})
        with urlopen(request, timeout=5) as response:
            assert response.headers.get_content_type() == "application/json"
            schema.write_bytes(response.read())
        # Using the served document as a file lets Schemathesis exercise its HTTP
        # discovery route too. When loaded by URL, that route is skipped.
        print(f"OpenAPI fetched from {request.full_url}", flush=True)
        # Startup configuration is host-local in production. Keep the fixture away
        # from installed service credentials and systemd units.
        sample_acl = 'OK {"acls": [], "attachments": []}\n'
        with patch.dict(MOCK_RESPONSES, {
                    "GET acl-policy json\n": sample_acl,
                    "GET candidate-acl-policy json\n": sample_acl,
                    "GET acl-policy effective json\n": sample_acl,
                }), patch("lapis_ui.queries.daemon_status", return_value={"ok": True, "state": "inactive"}), \
                patch("lapis_ui.queries.read_startup_config", return_value={
                    "ok": True, "topology": "standby", "writable": False, "exists": True,
                }):
            return subprocess.run([
                str(Path(sys.executable).with_name("schemathesis")), "run", str(schema), "--url", base_url,
                "--workers", "1", "--seed", "219", "--max-examples", str(args.max_examples),
                "--phases", "examples,coverage,fuzzing", "--request-timeout", "5",
                "--checks", "status_code_conformance,content_type_conformance,"
                "response_headers_conformance,response_schema_conformance",
                "--header", f"Authorization: {auth}",
                "--report", "junit", "--report-dir", str(report_dir),
            ], cwd=root, check=False).returncode
    finally:
        Fixture.tearDownClass()


if __name__ == "__main__":
    raise SystemExit(main())

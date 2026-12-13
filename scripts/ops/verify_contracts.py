#!/usr/bin/env python3
"""Cross-layer contract verification gate (`make verify-contracts`, Fase 2.5).

Verifies parity across:
  1. CLI_REGISTRY (`lapisctl --help-json`)
  2. Daemon wire handlers (`src/daemon/ctl/*.c` + live `cli_contract_host` when built)
  3. OpenAPI 3.1 specification (`/api/v1/openapi.json` from `lapis_ui.queries`)
  4. RFC 8785 JCS `--canonical` determinism + `config_sha256` + `schema_version`
"""

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
OUT = REPO / os.environ.get("LAPIS_TEST_OUT", "build")
CLI_BIN = OUT / "lapisctl"
DAEMON_BIN = OUT / "cli_contract_host"


def check_jcs_order(obj, path="$"):
    if isinstance(obj, dict):
        keys = list(obj.keys())
        if keys != sorted(keys):
            raise AssertionError(f"JCS key ordering violated at {path}: {keys!r}")
        for k, v in obj.items():
            check_jcs_order(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            check_jcs_order(item, f"{path}[{idx}]")


def verify_cli_registry():
    if not CLI_BIN.exists():
        raise AssertionError(f"Missing CLI binary: {CLI_BIN} (run `make {OUT.name}/lapisctl`)")
    res = subprocess.run([str(CLI_BIN), "--help-json"], capture_output=True, text=True, check=True)
    doc = json.loads(res.stdout)
    commands = doc.get("commands", [])
    if len(commands) != 80:
        raise AssertionError(f"ABI 15 CLI_REGISTRY must export 80 commands, got {len(commands)}")

    seen = set()
    valid_tiers = {"RO", "OPS", "ADMIN"}
    valid_lc = {"read-only", "staged", "live-runtime"}
    for cmd in commands:
        key = (cmd["group"], cmd["verb"])
        if key in seen:
            raise AssertionError(f"Duplicate CLI_REGISTRY entry: {key}")
        seen.add(key)
        if cmd["auth_tier"] not in valid_tiers:
            raise AssertionError(f"Invalid auth_tier for {key}: {cmd['auth_tier']}")
        if cmd["lifecycle"] not in valid_lc:
            raise AssertionError(f"Invalid lifecycle for {key}: {cmd['lifecycle']}")

    required = {
        ("inspect", "status"),
        ("inspect", "kernel"),
        ("inspect", "config"),
        ("inspect", "diff"),
        ("net", "attach"),
        ("acl", "import-json"),
        ("tx", "commit"),
        ("tx", "confirm"),
    }
    missing = required - seen
    if missing:
        raise AssertionError(f"Missing required CLI_REGISTRY commands: {sorted(missing)}")
    return commands


def verify_daemon_parity():
    ctl_sources = "\n".join(
        p.read_text(errors="replace")
        for p in sorted((REPO / "src/daemon/ctl").glob("*.c"))
    )
    required_wire_markers = [
        "GET kernel json",
        "GET running",
        "GET storage json",
        "GET diff json",
        "GET acl-policy json",
        "GET acl-stats",
        "GET acl-analyze",
        "GET acl-logs",
        "SET acl policy-json memfd",
        "strict-offload",
        "STATUS",
        "ATTACH ",
        "DETACH",
        "COMMIT",
        "CONFIRM",
        "ROLLBACK",
        "STAGE ",
        "DELETE-REVISION ",
    ]
    for marker in required_wire_markers:
        if marker not in ctl_sources:
            raise AssertionError(f"Daemon ctl sources missing wire handler marker: {marker!r}")

    # Run full live E2E cli_contract_host suite if built
    if DAEMON_BIN.exists():
        env = dict(os.environ)
        try:
            env["LAPIS_TEST_OUT"] = str(OUT.relative_to(REPO))
        except ValueError:
            env["LAPIS_TEST_OUT"] = str(OUT)
        subprocess.run(
            [sys.executable, "-m", "unittest", "-v", "tests/unit/test_cli_contract.py"],
            cwd=str(REPO),
            env=env,
            check=True,
        )
        return "live-e2e"
    if os.environ.get("LAPIS_REQUIRE_LIVE_CONTRACTS") == "1":
        raise AssertionError(f"Missing live daemon contract binary: {DAEMON_BIN} (LAPIS_REQUIRE_LIVE_CONTRACTS=1)")
    return "static-verified"


def verify_openapi():
    sys.path.insert(0, str(REPO / "src/webui/backend"))
    from lapis_ui.queries import _build_openapi_spec  # noqa: PLC0415

    spec = _build_openapi_spec()
    if spec.get("openapi") != "3.1.0":
        raise AssertionError(f"Expected OpenAPI 3.1.0, got {spec.get('openapi')!r}")
    paths = spec.get("paths", {})
    required_paths = [
        "/api/v1/health",
        "/api/v1/status",
        "/api/v1/kernel",
        "/api/v1/config",
        "/api/v1/config/candidate",
        "/api/v1/operations",
        "/api/v1/acl/policy",
        "/api/v1/acl/stats",
        "/api/v1/acl/logs",
        "/api/v1/acl/analyze",
        "/api/v1/openapi.json",
        "/metrics",
    ]
    for p in required_paths:
        if p not in paths:
            raise AssertionError(f"OpenAPI spec missing required path: {p}")
    for p in paths:
        if p.startswith("/api/v2/"):
            raise AssertionError(f"Legacy /api/v2/ path leaked into OpenAPI spec: {p}")
    return len(paths)


def verify_canonical_jcs():
    r1 = subprocess.run([str(CLI_BIN), "--canonical", "--help-json"], capture_output=True, text=True, check=True)
    r2 = subprocess.run([str(CLI_BIN), "--canonical", "--help-json"], capture_output=True, text=True, check=True)
    if r1.stdout != r2.stdout:
        raise AssertionError("--canonical output is not deterministic across runs")
    raw = r1.stdout.strip()
    doc = json.loads(raw)
    if doc.get("schema_version") != "lapis.v5.1":
        raise AssertionError(f"Unexpected schema_version: {doc.get('schema_version')!r}")
    sha = doc.get("config_sha256", "")
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise AssertionError(f"Invalid config_sha256 format: {sha!r}")
    check_jcs_order(doc)

    # Extract exact serialized payload slice and verify SHA-256 independently in Python
    prefix = f'{{"config_sha256":"{sha}","payload":'
    suffix = ',"schema_version":"lapis.v5.1"}'
    if not (raw.startswith(prefix) and raw.endswith(suffix)):
        raise AssertionError("Canonical envelope format does not match RFC 8785 JCS layout")
    payload_bytes = raw[len(prefix):-len(suffix)].encode("utf-8")
    expected_sha = hashlib.sha256(payload_bytes).hexdigest()
    if sha != expected_sha:
        raise AssertionError(f"C SHA-256 mismatch: got {sha}, expected {expected_sha}")
    return sha


def main():
    commands = verify_cli_registry()
    daemon_mode = verify_daemon_parity()
    n_paths = verify_openapi()
    sha = verify_canonical_jcs()
    print(
        f"verify-contracts OK: {len(commands)} CLI commands, "
        f"daemon={daemon_mode}, openapi_paths={n_paths}, jcs_sha256={sha[:16]}..."
    )


if __name__ == "__main__":
    main()

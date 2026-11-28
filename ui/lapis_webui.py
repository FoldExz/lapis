#!/usr/bin/env python3
"""LAPIS Web UI — Zero-dependency, instrument-grade NGFW control console.

Single-process Python 3 stdlib application (~23 MB RSS, 0% idle CPU, zero pip/npm/CDN
dependencies) built with the same runtime model as MikroTik WebFig and OpenWrt LuCI.

Usage:
    sudo python3 ui/lapis_webui.py [--bind ADDR:PORT] [--socket PATH] [--auth-file PATH]
"""

import time  # re-exported for tests/test_webui.py

from lapis_ui.daemon_client import (  # noqa: F401
    BIND_DEFAULT,
    CLASSES,
    CONTROL_LINE_BYTES,
    COOKIE_NAME,
    LAPIS_SOCK_DEFAULT,
    MAX_BODY_BYTES,
    SESSION_SECONDS,
    VERSION,
    LapisSocket,
    initialize_admin,
    password_hash,
)
from lapis_ui.server import (  # noqa: F401
    LapisHandler,
    _parse_bind,
    _parse_grafana_url,
    main,
)
from lapis_ui.templates import (  # noqa: F401
    ASSET_VERSION,
    STATIC_ASSETS,
    _APP_HTML,
    _APP_SHELL_HTML,
    _LOGIN_HTML,
)

if __name__ == "__main__":
    main()

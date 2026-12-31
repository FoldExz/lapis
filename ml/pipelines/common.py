"""Shared build-directory helper for ML macro/micro parity pipelines (AUD-08)."""

from __future__ import annotations

import os
import pathlib
from typing import Optional

ROOT = pathlib.Path(__file__).resolve().parents[2]


def resolve_build_dir(
    build_dir_arg: Optional[pathlib.Path] = None,
    *,
    default: Optional[str] = "build",
) -> Optional[pathlib.Path]:
    """Resolve build directory: explicit --build-dir, then LAPIS_TEST_OUT, else default."""
    if build_dir_arg is not None:
        p = build_dir_arg
    elif os.environ.get("LAPIS_TEST_OUT"):
        p = pathlib.Path(os.environ["LAPIS_TEST_OUT"])
    elif default is not None:
        p = pathlib.Path(default)
    else:
        return None
    return p if p.is_absolute() else (ROOT / p)

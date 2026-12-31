#!/usr/bin/env python3
"""No-op (`none`) baseline comparator."""
from __future__ import annotations

from .base import ComparatorBase, ComparatorContext


class NoneComparator(ComparatorBase):
    """Unprotected pass-through baseline with no config or runtime state."""

    name = "none"
    public = True
    capabilities = {"inline": True, "host": True, "ipv4": True, "ipv6": True}

    def write_configs(self, ctx: ComparatorContext) -> dict:
        return {}

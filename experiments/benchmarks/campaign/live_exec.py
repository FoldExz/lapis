"""Backward-compatible facade for experiments.benchmarks.campaign.executors.

Original monolithic live_exec.py (5,766 lines) decomposed into executors/
(runtime.py, base.py, s1/..s11/). Copies all namespace entries including
underscore-prefixed helpers so existing imports and mock.patch.object targets
continue to work without changes.
"""

from __future__ import annotations

from . import executors as _executors

_SKIP = frozenset({
    "__name__", "__doc__", "__package__", "__loader__", "__spec__",
    "__file__", "__cached__", "__path__", "__builtins__", "__all__",
})
for _k, _v in vars(_executors).items():
    if _k not in _SKIP:
        globals()[_k] = _v

del _k, _v, _SKIP

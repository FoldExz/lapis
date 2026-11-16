#!/usr/bin/env python3
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "common"))
import env as _env  # noqa: F401
"""Compatibility alias re-exporting `attack_profiles` so both module names share one source of truth."""
from attack_profiles import *  # noqa: F401,F403
import attack_profiles as _impl

if __name__ == "__main__":
    if _sys.argv[1:2] == ["preview"]:
        for _arm in (*_impl.ARMS, *_impl.EXTENDED_LAPIS_ARMS):
            _items = (_impl.syn_schedule(_arm, {"phase_seconds": 30, "sources": 8, "pps": 3200, "seed": 1001})
                      if _arm in (*_impl.SYN_ARMS, *_impl.EXTENDED_SYN_ARMS) else _impl.schedule(_arm, 1001))
            print(_arm, "packets/second:", [
                sum(_it["packets"] for _it in _items if _it["second"] == _s)
                for _s in range(_impl.PHASE)
            ])
    else:
        print("Usage: python3 multi_lab.py preview  (for live orchestration, use lapis_controller.py)")

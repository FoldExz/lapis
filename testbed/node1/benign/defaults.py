"""Defaults for the existing seven-protocol benign workload."""
from pathlib import Path as _Path
import sys as _sys

_COMMON = str(_Path(__file__).resolve().parents[2] / "common")
if _COMMON not in _sys.path:
    _sys.path.insert(0, _COMMON)
import env as _env  # noqa: E402

KINDS = ('http', 'https', 'ssh', 'dns', 'udp', 'icmp', 'arp')
SOURCES = list(_env.get_env_list('LAPIS_BENIGN_SOURCES', tuple(f'192.168.10.{i}' for i in range(100, 108))))
RATES = dict(zip(KINDS, (5, 2, .25, 10, 20, 1, .5)))

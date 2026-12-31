"""S4 fragmentation & GRO executors."""

from .base_frag import BaseFragExecutor, _exec_s4
from .s4_1_valid_frag import S41ValidFragExecutor
from .s4_2_malformed_frag import S42MalformedFragExecutor
from .s4_3_frag_flood import S43FragFloodExecutor
from .s4_4_gro_frags import (
    S44GroFragsExecutor,
    _count_tcpdump_oversize,
    _measure_s4_gro_pass,
    _parse_ethtool_gro_coalesced,
)

EXECUTORS = {
    "S4.1": S41ValidFragExecutor(),
    "S4.2": S42MalformedFragExecutor(),
    "S4.3": S43FragFloodExecutor(),
    "S4.4": S44GroFragsExecutor(),
}

__all__ = [
    "EXECUTORS",
    "BaseFragExecutor",
    "S41ValidFragExecutor",
    "S42MalformedFragExecutor",
    "S43FragFloodExecutor",
    "S44GroFragsExecutor",
    "_count_tcpdump_oversize",
    "_exec_s4",
    "_measure_s4_gro_pass",
    "_parse_ethtool_gro_coalesced",
]

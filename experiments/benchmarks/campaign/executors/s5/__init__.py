"""S5 IPv6 executors."""

from .base_ipv6 import BaseIpv6Executor, _exec_s5
from .s5_1_ipv6_volumetric import S51Ipv6VolumetricExecutor
from .s5_2_ipv6_torture import S52Ipv6TortureExecutor

EXECUTORS = {
    "S5.1": S51Ipv6VolumetricExecutor(),
    "S5.2": S52Ipv6TortureExecutor(),
}

__all__ = [
    "EXECUTORS",
    "BaseIpv6Executor",
    "S51Ipv6VolumetricExecutor",
    "S52Ipv6TortureExecutor",
    "_exec_s5",
]

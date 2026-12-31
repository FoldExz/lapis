"""S9 host-shield executors."""

from .s9_2_host_shield import S92HostShieldExecutor, _exec_s9_2, _parse_sock_ops_established

EXECUTORS = {
    "S9.2": S92HostShieldExecutor(),
}

__all__ = [
    "EXECUTORS",
    "S92HostShieldExecutor",
    "_exec_s9_2",
    "_parse_sock_ops_established",
]

"""S2 single-vector flood executors."""

from .base_flood import BaseFloodExecutor, _exec_s2
from .s2_1_arp import S21ArpExecutor
from .s2_2_icmp import S22IcmpExecutor
from .s2_3_syn import S23SynExecutor
from .s2_4_udp import S24UdpExecutor, S24bUdpPoisonExecutor
from .s2_5_dns_amp import S25DnsAmpExecutor
from .s2_6_ntp_amp import S26NtpAmpExecutor

EXECUTORS = {
    "S2.1": S21ArpExecutor(),
    "S2.2": S22IcmpExecutor(),
    "S2.3": S23SynExecutor(),
    "S2.4": S24UdpExecutor(),
    "S2.4b": S24bUdpPoisonExecutor(),
    "S2.5": S25DnsAmpExecutor(),
    "S2.6": S26NtpAmpExecutor(),
}

__all__ = [
    "EXECUTORS",
    "BaseFloodExecutor",
    "S21ArpExecutor",
    "S22IcmpExecutor",
    "S23SynExecutor",
    "S24UdpExecutor",
    "S24bUdpPoisonExecutor",
    "S25DnsAmpExecutor",
    "S26NtpAmpExecutor",
    "_exec_s2",
]

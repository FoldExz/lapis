"""S5.2 IPv6 extension-header torture executor."""

from .base_ipv6 import BaseIpv6Executor


class S52Ipv6TortureExecutor(BaseIpv6Executor):
    scenario_id = "S5.2"
    l2_local_scenario = True
    l2_local_arp_fraction = 0.25
    l2_use_why_arp = False

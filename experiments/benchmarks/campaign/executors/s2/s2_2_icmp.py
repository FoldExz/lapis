"""S2.2 ICMP flood executor."""

from .base_flood import BaseFloodExecutor


class S22IcmpExecutor(BaseFloodExecutor):
    scenario_id = "S2.2"
    check_parasitic_arp = True

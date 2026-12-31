"""S2.5 DNS amplification flood executor."""

from .base_flood import BaseFloodExecutor


class S25DnsAmpExecutor(BaseFloodExecutor):
    scenario_id = "S2.5"
    check_parasitic_arp = True

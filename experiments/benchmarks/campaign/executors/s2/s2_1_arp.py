"""S2.1 ARP flood executor."""

from .base_flood import BaseFloodExecutor


class S21ArpExecutor(BaseFloodExecutor):
    scenario_id = "S2.1"
    skip_static_neighbors = True
    l2_local_scenario = True
    l2_local_arp_fraction = 1.0

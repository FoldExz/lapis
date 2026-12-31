"""S2.3 TCP SYN flood executor."""

from .base_flood import BaseFloodExecutor


class S23SynExecutor(BaseFloodExecutor):
    scenario_id = "S2.3"
    check_parasitic_arp = True

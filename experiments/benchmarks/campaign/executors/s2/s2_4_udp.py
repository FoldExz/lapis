"""S2.4 UDP flood and S2.4b blind-UDP responder-poison executors."""

from .base_flood import BaseFloodExecutor


class S24UdpExecutor(BaseFloodExecutor):
    scenario_id = "S2.4"
    check_parasitic_arp = True


class S24bUdpPoisonExecutor(BaseFloodExecutor):
    scenario_id = "S2.4b"
    check_parasitic_arp = True

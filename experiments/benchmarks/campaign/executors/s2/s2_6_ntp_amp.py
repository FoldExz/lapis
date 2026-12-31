"""S2.6 NTP amplification flood executor."""

from .base_flood import BaseFloodExecutor


class S26NtpAmpExecutor(BaseFloodExecutor):
    scenario_id = "S2.6"
    check_parasitic_arp = True

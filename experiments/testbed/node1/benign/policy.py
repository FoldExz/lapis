"""Predeclared bounded probe concurrency for a shared, resource-limited VM host."""
import math

# A short pause may leave several successfully transmitted probes awaiting replies.
# This capacity is not a latency waiver or a claim that the server stayed healthy.
MAX_CONCURRENT_DATAGRAMS = 24
EXPECTED_PAUSE_SECONDS = 0.8  # Instrument headroom, not an evidence PASS threshold.


def inflight_limit(kind, rate):
    if kind not in ('http', 'https', 'ssh', 'dns', 'udp', 'icmp', 'arp'):
        raise ValueError('Unknown probe protocol')
    if type(rate) not in (int, float) or not math.isfinite(rate) or rate <= 0:
        raise ValueError('Invalid probe rate')
    if kind in ('udp', 'dns', 'icmp', 'arp'):
        return min(MAX_CONCURRENT_DATAGRAMS,
                   max(4, math.ceil(rate * EXPECTED_PAUSE_SECONDS) + 4))
    if kind in ('http', 'https'):
        return min(MAX_CONCURRENT_DATAGRAMS, max(4, math.ceil(rate * 1.5) + 4))
    return 2

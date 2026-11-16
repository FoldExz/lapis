"""Defaults for the existing seven-protocol benign workload."""

KINDS = ('http', 'https', 'ssh', 'dns', 'udp', 'icmp', 'arp')
SOURCES = [f'192.168.10.{i}' for i in range(100, 108)]
RATES = dict(zip(KINDS, (5, 2, .25, 10, 20, 1, .5)))

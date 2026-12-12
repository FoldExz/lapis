"""Defaults for the existing seven-protocol benign workload."""
from pathlib import Path as _Path
from ipaddress import IPv4Address
import random
import sys as _sys

_COMMON = str(_Path(__file__).resolve().parents[2] / "common")
if _COMMON not in _sys.path:
    _sys.path.insert(0, _COMMON)
import env as _env  # noqa: E402

KINDS = ('http', 'https', 'ssh', 'dns', 'udp', 'icmp', 'arp')
SOURCES = list(_env.get_env_list('LAPIS_BENIGN_SOURCES', tuple(f'192.168.10.{i}' for i in range(100, 108))))
RATES = dict(zip(KINDS, (5, 2, .25, 10, 20, 1, .5)))


def select_sources(pool, count, seed, *, diverse=False):
    sources = list(dict.fromkeys(str(IPv4Address(ip)) for ip in pool))
    if not 1 <= count <= len(sources):
        raise ValueError(f"Requested {count} benign clients, but only {len(sources)} are configured")
    if not diverse:
        return sources[:count]
    subnets = {}
    for address in sources:
        subnets.setdefault(int(IPv4Address(address)) >> 8, []).append(address)
    if len(subnets) < 2:
        raise ValueError("Benign diversity requires provisioned client IPs in at least two /24s")
    rng = random.Random(seed)
    queues = list(subnets.values())
    rng.shuffle(queues)
    for group in queues:
        rng.shuffle(group)
    selected = []
    for index in range(max(map(len, queues))):
        selected.extend(group[index] for group in queues if index < len(group))
        if len(selected) >= count:
            return selected[:count]

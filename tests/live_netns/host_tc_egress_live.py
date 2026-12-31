"""Check Host TCX, pinned recovery, DHCP-like scope updates and clsact ownership.

Run after make all in a private mount and network namespace.
"""

import json
from pathlib import Path
import signal
import socket
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests" / "harness"))
from live_harness import (
    ALIAS, BUILD, HOST, IP, TC, run, require, run_isolated, scoped_addresses,
    scoped_ipv4, udp_reply, wait_for,
)


def safe_scoped_addresses(instance, family, af):
    try:
        return scoped_addresses(instance, family, af)
    except subprocess.CalledProcessError:
        return set()


def safe_scoped_ipv4(instance):
    return safe_scoped_addresses(instance, 1, socket.AF_INET)


def scenarios(instance, peer):
    lease = instance.root / "tc_lease.json"
    instance.start("--enforce", "--tc-lease", lease, host="laphost")
    instance.ready()
    wait_for(lambda: safe_scoped_ipv4(instance), lambda addresses: HOST in addresses,
             "initial snapshot missed the protected interface address")
    require(udp_reply(peer, HOST), "Host UDP request lost its associated reply")
    require((instance.pins / "links/egress").exists(), "confirmed TCX link is not pinned")
    print("PASS Host TCX recorded egress evidence and admitted the associated return traffic", flush=True)

    aliases = {f"2001:db8::{i:x}" for i in range(1, 35)}
    for address in sorted(aliases):
        run(IP, "-6", "addr", "add", f"{address}/64", "dev", "laphost", "nodad")
    wait_for(lambda: safe_scoped_addresses(instance, 2, socket.AF_INET6),
             lambda addresses: aliases <= addresses, "all IPv6 aliases in one Host snapshot")
    require(HOST in safe_scoped_ipv4(instance) and udp_reply(peer, HOST), "IPv6 aliases disrupted IPv4 policy")
    print("PASS Host snapshots retained IPv4 policy with more than 32 IPv6 aliases", flush=True)

    instance.expect("SET window-ms 700", "OK candidate changed")
    instance.commit(60)
    run(IP, "addr", "add", f"{ALIAS}/24", "dev", "laphost")
    wait_for(lambda: safe_scoped_ipv4(instance), lambda addresses: ALIAS in addresses, "new address during TX_PENDING")
    require(udp_reply(peer, ALIAS), "newly scoped local address lost its associated reply")
    run(IP, "addr", "del", f"{ALIAS}/24", "dev", "laphost")
    wait_for(lambda: safe_scoped_ipv4(instance), lambda addresses: addresses == {HOST}, "removed address during TX_PENDING")
    instance.rollback()
    print("PASS Host address update took effect during an unrelated pending commit", flush=True)

    instance.stop(signal.SIGKILL)
    require((instance.pins / "links/xdp").exists(), "confirmed XDP link pin did not survive SIGKILL")
    require(udp_reply(peer, HOST), "confirmed Host path broke while daemon was down")
    instance.start("--tc-lease", lease, host="laphost")
    require(udp_reply(peer, HOST), "restart did not recover confirmed XDP and TCX links")
    instance.expect("DETACH", "OK detached")
    instance.stop()
    print("PASS confirmed Host links survived and were recovered after SIGKILL", flush=True)

    run(TC, "qdisc", "add", "dev", "laphost", "clsact")
    run(TC, "filter", "add", "dev", "laphost", "egress", "pref", "60000", "matchall", "action", "pass")
    instance.start("--tc-clsact", "--tc-lease", lease, host="laphost")
    require(lease.exists() and udp_reply(peer, HOST), "legacy clsact attach lost lease or traffic")
    instance.stop(signal.SIGKILL)
    require(lease.exists(), "legacy filter lease disappeared before cleanup")
    require((instance.pins / "links/xdp").exists(), "legacy XDP pin did not survive SIGKILL")
    instance.start("--tc-clsact", "--tc-lease", lease, host="laphost")
    require(lease.exists() and udp_reply(peer, HOST), "startup did not recover the pinned XDP and leased classifier")
    instance.stop(signal.SIGKILL)
    run(BUILD / "lapis_run", "--cleanup-tc", str(lease))
    filters = json.loads(run(TC, "-j", "filter", "show", "dev", "laphost", "egress"))
    require(not lease.exists() and any(f.get("pref") == 60000 for f in filters), "cleanup touched a foreign filter")
    require(not any(f.get("kind") == "bpf" for f in filters), "owned classifier was left attached")
    print("PASS clsact crash cleanup removed only the leased LAPIS classifier", flush=True)


def main():
    run_isolated(scenarios)


if __name__ == "__main__":
    main()

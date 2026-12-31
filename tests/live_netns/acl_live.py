"""Live netns end-to-end verification for Sub-Gate 1A (IPv4 ACL).

Verifies:
 1. Anti-lockout rejection via lapisctl (blocks targeting gateway/protected IP refused).
 2. Pre-DDoS Ingress ACL DROP + per-rule 2-slot acl_stats via GET acl-stats.
 3. Rapid consecutive commits 0 -> 1 -> 0 proving inactive-slot scrub prevents slot-reuse pollution.
 4. Confirmed-commit auto-rollback (RFC 6241 §8.4) restoring previous slot policy cleanly.
 5. TOPOLOGY_INLINE 2-NIC egress attachment + Egress ACL commit & clean DETACH.
"""

from pathlib import Path
import re
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests" / "harness"))
from live_harness import (
    HOST, IP, Instance, configure_router, probe_udp, require, run,
    run_isolated, udp_reply, wait_for,
)


def parse_acl_pkts(reply):
    total = 0
    for m in re.finditer(r"pkts=(\d+)", reply):
        total += int(m.group(1))
    return total


def confirm_and_wait(inst):
    inst.confirm()
    wait_for(
        lambda: inst.call("STATUS"),
        lambda s: "pending_confirm=0" in s,
        "confirmation persistence completion",
        timeout=10,
    )
    wait_for(
        lambda: inst.call("GET running"),
        lambda s: "persistence_pending=0" in s or "persistence_pending" not in s,
        "config persistence completion",
        timeout=10,
    )


def scenarios(instance, peer):
    lease = instance.root / "tc_lease.json"
    instance.start("--enforce", "--tc-lease", lease, host="laphost")
    instance.ready()

    # Baseline: UDP echo works before ACL DROP rule.
    require(udp_reply(peer, HOST), "baseline UDP echo failed before ACL test")
    print("PASS baseline Host UDP traffic allowed", flush=True)

    # 1. Anti-lockout guard: blocking configured management TCP/22 must be rejected.
    instance.expect(f"SET management 10.0.0.5 {HOST} 22 100 20", "OK candidate changed")
    instance.expect(
        "SET acl rule add seq=10 dir=ingress stage=pre if=outside act=drop proto=tcp dport=22",
        "ERR anti-lockout",
    )
    instance.expect("SET management off", "OK candidate changed")
    print("PASS anti-lockout rejected ACL rule blocking configured management channel", flush=True)

    # 2. Pre-DDoS Ingress ACL DROP on UDP (all ports) + GET acl-stats hit verification.
    instance.expect(
        "SET acl rule add seq=10 dir=ingress stage=pre if=outside act=drop proto=udp",
        "OK candidate changed",
    )
    instance.commit(30)
    confirm_and_wait(instance)
    require(not udp_reply(peer, HOST), "Pre-DDoS ACL DROP did not block Host UDP traffic")
    st1 = instance.call("GET acl-stats")
    require(st1.startswith("OK ") and parse_acl_pkts(st1) >= 1, f"expected acl_stats hits >= 1, got: {st1}")
    print(f"PASS Pre-DDoS ACL DROP enforced and recorded acl_stats ({st1.splitlines()[0]})", flush=True)

    # 3. Rapid consecutive commits 0 -> 1 -> 0: verify inactive-slot scrub zeroes reused slot stats!
    instance.expect("SET acl clear", "OK candidate changed")
    instance.commit(30)
    confirm_and_wait(instance)
    require(udp_reply(peer, HOST), "clearing ACL on alternate slot did not restore UDP traffic")
    st_clear = instance.call("GET acl-stats")
    require("rules=0" in st_clear, f"expected rules=0 after clear, got: {st_clear}")

    instance.expect(
        "SET acl rule add seq=10 dir=ingress stage=pre if=outside act=drop proto=udp",
        "OK candidate changed",
    )
    instance.commit(30)
    confirm_and_wait(instance)
    st_reused = instance.call("GET acl-stats")
    require(
        parse_acl_pkts(st_reused) == 0,
        f"slot-reuse pollution detected! Reused slot stats not scrubbed to 0: {st_reused}",
    )
    print("PASS rapid 0 -> 1 -> 0 commits cleanly scrubbed reused slot (0 stale stats)", flush=True)

    # 4. Confirmed-commit auto-rollback (RFC 6241 §8.4):
    # Stage ACL clear with 2s timeout, do NOT confirm -> traffic passes during trial, then reverts to DROP!
    instance.expect("SET acl clear", "OK candidate changed")
    instance.commit(2)
    require(udp_reply(peer, HOST), "pending trial clearing ACL should pass UDP traffic")
    time.sleep(2.8)
    wait_for(
        lambda: instance.call("STATUS"),
        lambda s: "pending_confirm=0" in s,
        "confirmed commit auto-rollback expiry",
        timeout=10,
    )
    require(not udp_reply(peer, HOST), "auto-rollback did not restore previous slot ACL DROP")
    print("PASS RFC 6241 §8.4 auto-rollback restored previous slot ACL DROP cleanly", flush=True)

    # 5. Cleanup Host instance and verify TOPOLOGY_INLINE 2-NIC egress attach + Egress ACL commit!
    instance.expect("DETACH", "OK detached")
    instance.stop()
    run(IP, "link", "set", "laphost", "down")

    # Build a fresh inline 2-NIC veth pair inside the same isolated netns.
    addresses = configure_router()
    inline_root = instance.root / "inline"
    inline_root.mkdir(parents=True, exist_ok=True)
    inline_bpffs = instance.pins.parent / "inline_bpffs"
    inline_bpffs.mkdir(parents=True, exist_ok=True)
    inline_inst = Instance(inline_root, inline_bpffs)
    inline_lease = inline_root / "tc_lease.json"
    try:
        inline_inst.start("--enforce", "--tc-lease", inline_lease)
        inline_inst.attach()
        st = inline_inst.call("STATUS")
        require(
            "attached=yes" in st and "topology=inline" in st and "block_policy=1" in st,
            f"unexpected inline STATUS: {st}",
        )
        # Baseline inline routed UDP:9000 passes
        require(probe_udp(addresses, dport=9000), "baseline inline routed UDP:9000 failed")
        # Add Egress ACL DROP on inside interface for UDP:9000 -> forwarded outside->inside exits via inside!
        inline_inst.expect(
            "SET acl rule add seq=10 dir=egress stage=post if=inside act=drop proto=udp dport=9000",
            "OK candidate changed",
        )
        inline_inst.commit(30)
        confirm_and_wait(inline_inst)
        require(
            not probe_udp(addresses, dport=9000),
            "TOPOLOGY_INLINE Egress ACL on inside_if did not drop forwarded UDP:9000!",
        )
        require(
            probe_udp(addresses, dport=9001),
            "TOPOLOGY_INLINE Egress ACL unexpectedly dropped non-matching UDP:9001!",
        )
        eg_stats = inline_inst.call("GET acl-stats")
        require(parse_acl_pkts(eg_stats) >= 1, f"expected inline egress acl_stats >= 1, got: {eg_stats}")
        print(f"PASS TOPOLOGY_INLINE 2-NIC Egress ACL enforced on inside_if ({eg_stats.splitlines()[0]})", flush=True)

        # 6. Sub-Gate 1B IPv6 ACL commit (exercises live daemon stage_lpm_v6_slot create-and-swap FD)
        inline_inst.expect(
            "SET acl rule add seq=20 dir=ingress stage=pre if=outside act=drop src=2001:db8::/32 proto=icmpv6",
            "OK candidate changed",
        )
        inline_inst.commit(30)
        confirm_and_wait(inline_inst)
        st_v6 = inline_inst.call("GET acl-stats")
        require(
            st_v6.startswith("OK ") and "rules=2" in st_v6,
            f"expected 2 committed rules (IPv4 egress + IPv6 ingress), got: {st_v6}",
        )
        print(f"PASS Sub-Gate 1B live IPv6 LPM v6 slot commit succeeded ({st_v6.splitlines()[0]})", flush=True)
        inline_inst.expect("DETACH", "OK detached")
    finally:
        inline_inst.stop()


if __name__ == "__main__":
    run_isolated(scenarios, prefix="lapis-acl-live-")

"""Exercise LAPIS 0.x timeout, SIGKILL recovery, and PMTUD on two routed veth pairs.

Run after make all:
    sudo unshare --mount --net --propagation private python3 tests/live_netns/lifecycle_recovery_live.py
"""

import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests" / "harness"))
from live_harness import (
    BUILD, IP, OUTSIDE, PROTECTED, REPO, TX_CONFIRMED, TX_EXPIRED, TX_PENDING,
    Instance, configure_router, drop_count, icmp_packet, ipv4_frame, probe_routed,
    probe_udp, require, run, wait_for,
)


def assert_incumbent(addresses):
    require(probe_udp(addresses), "incumbent service did not forward through both veth pairs")
    require(probe_udp(addresses, 41000, reverse=True), "reverse path did not forward")


def test_first_attach(instance, addresses):
    pause_library = instance.root / "pause_first_attach.so"
    run("/usr/bin/cc", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", f"-I{REPO / 'include'}",
        REPO / "tests/live_netns/fault_injectors/pause_first_attach.c", "-ldl", "-o", pause_library)
    instance.start("--enforce", "--window-ms", "700", preload=pause_library)
    with subprocess.Popen([BUILD / "lapisctl", "--socket", instance.sock, "--timeout", "15000",
                           "ATTACH", "lapout", "lapin", "generic"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as attach:
        wait_for(lambda: os.waitid(os.P_PID, instance.proc.pid, os.WSTOPPED | os.WNOHANG),
                 bool, "first attach reached confirmation")
        pending = instance.tx()
        require(pending["state"] == TX_PENDING and pending["first_attach"] == 1,
                f"expected an armed first attach: {pending}")
        require(not probe_udp(addresses, 9999), "trial did not enforce policy before CONFIRM")
        instance.stop(signal.SIGKILL)
        require(instance.proc.returncode == -signal.SIGKILL, "daemon did not exit via SIGKILL")
        attach.wait(timeout=5)
    # Pinned Inline links keep filtering until the first-attach trial expires.
    remaining = max(0, pending["deadline_boot_ns"] - time.clock_gettime_ns(time.CLOCK_BOOTTIME)) / 1e9
    require(remaining > 2 and not probe_udp(addresses, 9999),
            "pinned first-attach policy disappeared before its trial deadline")
    wait_for(lambda: probe_udp(addresses, 9999), bool, "kernel restored the unconfirmed passive fallback",
             timeout=remaining + 3)

    expired = instance.tx()
    require(expired["state"] == TX_EXPIRED and expired["first_attach"] == 1 and
            expired["fallback_gen_id"] == pending["fallback_gen_id"],
            f"first-attach fallback was lost after SIGKILL: {expired}")
    instance.start(standby=True)
    require("mode=enforce" in instance.call("GET running"), "restart lost the desired enforce mode")
    instance.attach()
    print("PASS first attach remained passive after SIGKILL and recovered the desired policy", flush=True)


def test_echo_pmtud(instance, addresses):
    icmp = icmp_packet(8, 0, struct.pack("!HH", 123, 1) + os.urandom(1352))
    echo = ipv4_frame(addresses["lapin"], addresses["lapinpeer"], PROTECTED, OUTSIDE,
                      socket.IPPROTO_ICMP, icmp, df=True)
    require(probe_routed(echo, "lapinpeer", "lapoutpeer", 34, icmp), "Echo Request did not leave through Inline")
    for sequence in (2, 1):
        quote = echo[14:40] + struct.pack("!H", sequence)
        report = icmp_packet(3, 4, struct.pack("!HH", 0, 1200) + quote)
        frame = ipv4_frame(addresses["lapout"], addresses["lapoutpeer"], "192.168.10.77",
                           PROTECTED, socket.IPPROTO_ICMP, report)
        before = drop_count(instance)
        forwarded = probe_routed(frame, "lapoutpeer", "lapinpeer", 34, report)
        require(forwarded == (sequence == 1), f"unexpected PMTUD verdict for Echo sequence {sequence}")
        if sequence == 2:
            require(drop_count(instance) > before, "wrong Echo sequence did not increment XDP_DROP")
    print("PASS Inline forwarded valid Echo PMTUD and rejected a mismatched quoted sequence", flush=True)


def run_scenarios(instance, addresses):
    test_first_attach(instance, addresses)
    incumbent = instance.tx()
    require(incumbent["state"] == TX_CONFIRMED, f"expected a confirmed incumbent: {incumbent}")
    incumbent_gen = incumbent["active_gen_id"]
    assert_incumbent(addresses)
    before = drop_count(instance)
    require(not probe_udp(addresses, 9999), "unregistered port unexpectedly forwarded")
    require(drop_count(instance) > before, "unregistered port did not increment XDP_DROP")
    print("PASS Inline forwarded legitimate traffic in both directions and rejected an unregistered port", flush=True)
    test_echo_pmtud(instance, addresses)

    remove_service = f"SET service delete {PROTECTED} 9000 udp"
    instance.expect(remove_service, "OK candidate changed")
    instance.commit(5)
    pending = instance.tx()
    require(pending["state"] == TX_PENDING and pending["fallback_gen_id"] == incumbent_gen,
            f"expected a live trial with the incumbent as fallback: {pending}")
    before = drop_count(instance)
    require(not probe_udp(addresses), "trial did not enforce service removal")
    require(drop_count(instance) > before, "trial denial did not increment XDP_DROP")
    require(probe_udp(addresses, 9001), "trial disrupted the unchanged service")

    instance.proc.send_signal(signal.SIGSTOP)
    os.waitid(os.P_PID, instance.proc.pid, os.WSTOPPED)
    try:
        now = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        time.sleep(max(0, pending["deadline_boot_ns"] - now) / 1e9 + 0.05)
        assert_incumbent(addresses)
        expired = instance.tx()
        require(expired["state"] == TX_EXPIRED and expired["tx_id"] == pending["tx_id"],
                f"kernel did not expire the trial while daemon was stopped: {expired}")
    finally:
        instance.proc.send_signal(signal.SIGCONT)
    wait_for(lambda: instance.call("GET running"),
             lambda reply: "pending_confirm=0" in reply, "daemon reconciled the expired transaction")
    instance.expect("CONFIRM", "ERR no pending confirmed commit")
    print("PASS live policy reverted at timeout while the daemon was stopped", flush=True)

    instance.ready()
    instance.expect(remove_service, "OK candidate changed")
    instance.commit(60)
    pending = instance.tx()
    require(pending["state"] == TX_PENDING, f"expected TX_PENDING before SIGKILL: {pending}")
    instance.stop(signal.SIGKILL)
    require(instance.proc.returncode == -signal.SIGKILL, "daemon did not exit via SIGKILL")
    stopped = instance.tx()
    require(stopped["state"] == TX_PENDING and stopped["tx_id"] == pending["tx_id"],
            f"pending transaction was not pinned across SIGKILL: {stopped}")
    instance.start(standby=True)
    recovered = instance.tx()
    require(recovered["state"] == TX_EXPIRED and recovered["tx_id"] == pending["tx_id"] and
            recovered["fallback_gen_id"] == incumbent_gen, f"wrong state after crash recovery: {recovered}")
    instance.expect("CONFIRM", "ERR no pending confirmed commit")
    instance.attach()
    assert_incumbent(addresses)
    print("PASS SIGKILL during TX_PENDING recovered the pinned fallback and restored Inline traffic", flush=True)

    instance.ready()
    run(IP, "link", "del", "lapin")
    status = instance.expect("STATUS", "OK running=yes")
    require("health=degraded" in status and "in=none" in status, f"stale XDP status: {status}")
    instance.expect("COMMIT 60", "ERR XDP attachment pair incomplete")
    print("PASS link removal reports degraded health and refuses to arm a commit", flush=True)


def main():
    require(os.geteuid() == 0, "root is required for the isolated network and bpffs")
    for kind in ("mnt", "net"):
        require(os.readlink(f"/proc/self/ns/{kind}") != os.readlink(f"/proc/1/ns/{kind}"),
                "run this test with unshare --mount --net --propagation private")
    with tempfile.TemporaryDirectory(prefix="lapis-lifecycle-live-") as tmp:
        root = Path(tmp)
        bpffs = root / "bpf"
        bpffs.mkdir()
        run("/usr/bin/mount", "-t", "bpf", "bpf", bpffs)
        instance = Instance(root, bpffs)
        try:
            run_scenarios(instance, configure_router())
        finally:
            try:
                instance.stop()
            finally:
                run("/usr/bin/umount", bpffs)


if __name__ == "__main__":
    main()

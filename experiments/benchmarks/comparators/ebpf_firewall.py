#!/usr/bin/env python3
"""ebpf-firewall IPv4 XDP baseline comparator."""
from __future__ import annotations

from pathlib import Path
import shutil
import signal
import time

from .base import (
    REPO_ROOT,
    ComparatorContext,
    XdpDaemonComparator,
    _read_stderr_tail,
)


class EbpfFirewallComparator(XdpDaemonComparator):
    """Userspace-managed IPv4-only XDP firewall comparator (`ebpf-firewall`)."""

    name = "ebpf-firewall"
    public = True
    capabilities = {"inline": True, "host": True, "ipv4": True, "ipv6": False}
    terminate_signal = signal.SIGINT

    def write_configs(self, ctx: ComparatorContext) -> dict:
        cfg_path = ctx.work_dir / "firewall.config"
        ebpf_mode = "drv" if ctx.require_native else "native"
        black_dur = 30 if ctx.enforce else 0
        syn_t, udp_t, icmp_t = (50, 100, 20) if ctx.enforce else (2000000000, 2000000000, 2000000000)
        syn_b, udp_b, icmp_b = (100, 200, 40) if ctx.enforce else (2000000000, 2000000000, 2000000000)
        # COMP-AUD-09: Raise ack_fixed_threshold (tcp_established_map is unpopulated in ebpf_firewall)
        # and challenge_timeout (6s > Linux 1s+2s SYN RTO) so benign TCP is not false-blocked.
        ack_t, ack_b, ack_ft = (2000, 200, 5000) if ctx.enforce else (2000000000, 2000000000, 2000000000)
        rst_t, rst_b, rst_ft = (200, 20, 100) if ctx.enforce else (2000000000, 2000000000, 2000000000)
        gre_t, gre_b, gre_ft = (200000, 20, 2000) if ctx.enforce else (2000000000, 2000000000, 2000000000)
        cfg_content = f"""dev = {ctx.outside_if}
attach_mode = {ebpf_mode}
black_ip_duration = {black_dur}
syn_threshold = {syn_t}
syn_burst_pkt = {syn_b}
syn_burst_count_per_sec = 10
syn_fixed_threshold = {syn_t}
syn_fixed_check_duration = 1
challenge_timeout = 6
ack_threshold = {ack_t}
ack_burst_pkt = {ack_b}
ack_burst_count_per_sec = 100
ack_fixed_threshold = {ack_ft}
ack_fixed_check_duration = 5
rst_threshold = {rst_t}
rst_burst_pkt = {rst_b}
rst_burst_count_per_sec = 10
rst_fixed_threshold = {rst_ft}
rst_fixed_check_duration = 5
icmp_threshold = {icmp_t}
icmp_burst_pkt = {icmp_b}
icmp_burst_count_per_sec = 10
icmp_fixed_threshold = {icmp_t}
icmp_fixed_check_duration = 1
udp_threshold = {udp_t}
udp_burst_pkt = {udp_b}
udp_burst_count_per_sec = 10
udp_fixed_threshold = {udp_t}
udp_fixed_check_duration = 1
gre_threshold = {gre_t}
gre_burst_pkt = {gre_b}
gre_burst_count_per_sec = 10
gre_fixed_threshold = {gre_ft}
gre_fixed_check_duration = 15
"""
        cfg_path.write_text(cfg_content)
        return {"config": cfg_path}

    def start(self, ctx: ComparatorContext) -> None:
        tools = ctx.deps.detect_tools()
        if not ctx.dry_run and not tools["ebpf-firewall"]["installed"]:
            raise RuntimeError("ebpf-firewall is not built in third_party/ebpf_firewall")
        bin_path = tools["ebpf-firewall"]["path"] or "ebpf_firewall_userspace"
        bpf_obj = REPO_ROOT / "third_party" / "ebpf_firewall" / "build" / "ebpf_firewall_kernel.o"
        if not ctx.dry_run and not (ctx.work_dir / "ebpf_firewall_kernel.o").is_file():
            shutil.copy(bpf_obj, ctx.work_dir / "ebpf_firewall_kernel.o")
        if ctx.files.get("config") and Path(ctx.files["config"]).resolve() != (ctx.work_dir / "firewall.config").resolve():
            shutil.copy(ctx.files["config"], ctx.work_dir / "firewall.config")
        cmd = ["sudo", "-n", bin_path]
        stderr_path = ctx.work_dir / "ebpf_firewall_stderr.txt"
        proc = ctx.runner.popen(cmd, cwd=str(ctx.work_dir), stderr_path=stderr_path)
        ctx.proc = proc
        time.sleep(1.0)
        if not ctx.dry_run and proc.poll() is not None:
            tail = _read_stderr_tail(stderr_path)
            raise RuntimeError(f"ebpf-firewall exited prematurely: {tail}")
        ctx.xdp_loaded = True

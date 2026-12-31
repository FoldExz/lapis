#!/usr/bin/env python3
"""xdpfw baseline comparator and pinned per-CPU map stats reader."""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path
import struct
import time

from .base import (
    REPO_ROOT,
    ComparatorContext,
    XdpDaemonComparator,
    _read_stderr_tail,
    save,
)

XDPFW_BPF_OBJ_PATH = Path("/etc/xdpfw/xdp_prog.o")


def _read_xdpfw_map_stats(runner, *, outside_if=None):
    """Read xdpfw's pinned per-CPU map_stats via bpftool (BTF or raw), with ethtool xdp_drop fallback (B13)."""
    for map_path in ("/sys/fs/bpf/xdpfw/map_stats", "/sys/fs/bpf/xdpfw/stats_map"):
        res = runner.run(
            ["sudo", "-n", "bpftool", "-j", "map", "dump", "pinned", map_path],
            timeout=10,
        )
        if res.returncode != 0 or not (res.stdout or "").strip():
            continue
        try:
            entries = json.loads(res.stdout)
        except ValueError:
            continue
        if not isinstance(entries, list):
            continue
        allowed = dropped = passed = 0
        found = False
        for row in entries:
            if not isinstance(row, dict):
                continue
            fmt = row.get("formatted") if isinstance(row.get("formatted"), dict) else {}
            values = fmt.get("values", row.get("values"))
            if not isinstance(values, list):
                continue
            for cpu_entry in values:
                val = cpu_entry.get("value") if isinstance(cpu_entry, dict) else None
                if isinstance(val, dict):
                    allowed += int(val.get("allowed", 0))
                    dropped += int(val.get("dropped", 0))
                    passed += int(val.get("passed", 0))
                    found = True
                elif isinstance(val, list) and len(val) >= 24:
                    raw = bytes(int(b, 16) if isinstance(b, str) else int(b) for b in val[:24])
                    a, dr, pa = struct.unpack("<3Q", raw)
                    allowed += a
                    dropped += dr
                    passed += pa
                    found = True
        if found:
            return {"allowed": allowed, "dropped": dropped, "passed": passed, "source": map_path}
    # Do NOT fall back to un-delta'd lifetime `ethtool -S` xdp_drop here: live_exec.py computes the
    # proper run-scoped delta (n2_after - n2_before) when this helper returns None.
    return None


class XdpfwComparator(XdpDaemonComparator):
    """Userspace-managed native XDP firewall comparator (`xdpfw`)."""

    name = "xdpfw"
    public = True
    capabilities = {"inline": True, "host": True, "ipv4": True, "ipv6": True}

    def write_configs(self, ctx: ComparatorContext) -> dict:
        cfg_path = ctx.work_dir / "xdpfw.conf"
        vips = [("dst_ip", ipaddress.IPv4Address(ctx.protected_ip), 8)]
        vip6 = ctx.vip6
        if vip6:
            vips.append(("dst_ip6", vip6, 128))
        # COMP-AUD-05: Leverage compiled native xdpfw filters fairly: stateless malformed TCP
        # drops (block_time=0), per-flow DNS/NTP amp (flow_pps=40L), per-flow ICMP echo
        # (flow_pps=20L), plus per-IP SYN/UDP/ICMP flood limits above benign 6-service peak.
        xdpfw_action = 0 if ctx.enforce else 1
        filter_entries = []
        for match, vip, icmp_echo_type in vips:
            specs = (
                ("tcp", "tcp_syn = false, tcp_ack = false, tcp_rst = false, tcp_fin = false, tcp_psh = false, tcp_urg = false", 0),
                ("tcp", "tcp_syn = true, tcp_fin = true", 0),
                ("tcp", "tcp_syn = true, tcp_rst = true", 0),
                ("tcp", "tcp_fin = true, tcp_psh = true, tcp_urg = true", 0),
                ("tcp", "ip_pps = 300L, tcp_syn = true, tcp_ack = false", 0),
                ("tcp", "ip_pps = 300L, tcp_rst = true", 0),
                ("udp", "udp_sport = 53, flow_pps = 40L", 0),
                ("udp", "udp_dport = 53, flow_pps = 60L", 0),
                ("udp", "udp_sport = 123, flow_pps = 40L", 0),
                ("udp", "ip_pps = 300L", 0),
                ("icmp", f"icmp_type = {icmp_echo_type}, flow_pps = 20L", 0),
                ("icmp", "flow_pps = 300L", 0),
            )
            for proto, limit, btime in specs:
                filter_entries.append(
                    f"""    {{
        enabled = true,
        action = {xdpfw_action},
        {match} = "{vip}",
        {limit},
        block_time = {btime},
        {proto}_enabled = true
    }}"""
                )
        filters = ",\n".join(filter_entries)
        cfg_path.write_text(f"""interface = "{ctx.outside_if}";
update_time = 10;
no_stats = true;
verbose = 0;
filters = (
{filters}
);
""")
        return {"config": cfg_path}

    def start(self, ctx: ComparatorContext) -> None:
        tools = ctx.deps.detect_tools()
        if not ctx.dry_run and not tools["xdpfw"]["installed"]:
            raise RuntimeError("xdpfw is not built in third_party/xdp_firewall")
        bpf_obj_path = ctx.deps.xdpfw_bpf_obj_path if ctx.deps.xdpfw_bpf_obj_path is not None else XDPFW_BPF_OBJ_PATH
        if not ctx.dry_run and not bpf_obj_path.is_file():
            raise RuntimeError(
                f"xdpfw BPF object missing at {bpf_obj_path} "
                "(run `sudo make -C third_party/xdp_firewall install`)"
            )
        bin_path = tools["xdpfw"]["path"] or "xdpfw"
        cfg_abs = str(ctx.files.get("config", ctx.work_dir / "xdpfw.conf").resolve())
        libxdp_obj_dir = REPO_ROOT / "third_party" / "xdp_tools" / "lib" / "libxdp"
        xdpfw_env = ["env", f"LIBXDP_OBJECT_PATH={libxdp_obj_dir}"] if (libxdp_obj_dir / "xdp-dispatcher.o").is_file() else []
        cmd = ["sudo", "-n", *xdpfw_env, bin_path, "-c", cfg_abs, "-i", ctx.outside_if]
        stderr_path = ctx.work_dir / "xdpfw_stderr.txt"
        proc = ctx.runner.popen(cmd, cwd=str(ctx.work_dir), stderr_path=stderr_path)
        ctx.proc = proc
        time.sleep(1.0)
        if not ctx.dry_run and proc.poll() is not None:
            tail = _read_stderr_tail(stderr_path)
            raise RuntimeError(f"xdpfw exited prematurely: {tail}")
        ctx.xdp_loaded = True

    def before_stop(self, ctx: ComparatorContext) -> None:
        if ctx.xdp_loaded and not ctx.dry_run:
            xw_stats = _read_xdpfw_map_stats(ctx.runner, outside_if=ctx.outside_if)
            if xw_stats:
                save(ctx.work_dir / "xdpfw-stats.json", xw_stats)

#!/usr/bin/env python3
"""xdp-filter oracle source-blacklist baseline comparator."""
from __future__ import annotations

import ipaddress
from pathlib import Path
import re

from .base import (
    BENCH_VIP_V4,
    BENCH_VIP_V6,
    REPO_ROOT,
    ComparatorContext,
    XdpComparator,
    save,
)


def _parse_xdp_filter_status(text):
    """Parse Aggregate XDP_DROP packet count from `xdp-filter status` output."""
    out = {}
    for action in ("XDP_ABORTED", "XDP_DROP", "XDP_PASS"):
        m = re.search(rf"^\s*{action}\s+(\d+)\s+pkts\b", text or "", re.M)
        if m:
            out[action.lower()] = int(m.group(1))
    return out


class XdpFilterComparator(XdpComparator):
    """Oracle XDP source-blacklist comparator powered by `xdp-tools/xdp-filter`."""

    name = "xdp-filter"
    public = True
    capabilities = {"inline": True, "host": True, "ipv4": True, "ipv6": True}

    def write_configs(self, ctx: ComparatorContext) -> dict:
        info_path = ctx.work_dir / "xdp_filter.info"
        info_path.write_text(f"xdp-filter baseline on {ctx.outside_if}\n")
        return {"info": info_path}

    def start(self, ctx: ComparatorContext) -> None:
        if ctx.xdp_filter_mode != "oracle":
            raise ValueError(f"unsupported xdp_filter_mode: {ctx.xdp_filter_mode}")
        vips = {
            ipaddress.IPv4Address(ctx.protected_ip),
            ipaddress.IPv4Address(BENCH_VIP_V4),
            ipaddress.IPv6Address(BENCH_VIP_V6),
        }
        vip6 = ctx.vip6
        if vip6:
            vips.add(ipaddress.IPv6Address(vip6))
        sources = tuple(dict.fromkeys(ipaddress.ip_address(ip) for ip in ctx.attacker_source_ips))
        if any(ip in vips or getattr(ip, "ipv4_mapped", None) in vips or "%" in str(ip)
               for ip in sources):
            raise ValueError("xdp-filter requires exact, unscoped attacker IPs distinct from the protected VIPs")
        tools = ctx.deps.detect_tools()
        if not ctx.dry_run and not tools["xdp-filter"]["installed"]:
            raise RuntimeError("xdp-filter is not installed or built in third_party/xdp_tools")
        bin_path = tools["xdp-filter"]["path"] or "xdp-filter"
        obj_dir = None
        for cand in (
            REPO_ROOT / "third_party" / "xdp_tools" / "xdp-filter",
            Path("/usr/lib/x86_64-linux-gnu/bpf"),
        ):
            if (cand / "xdpfilt_alw_ip.o").is_file():
                obj_dir = str(cand)
                break
        env_prefix = ["env", f"LIBXDP_OBJECT_PATH={obj_dir}"] if obj_dir else []
        mode_args = ["-m", "native"] if ctx.require_native else []
        cmd_load = ["sudo", "-n", *env_prefix, bin_path, "load", ctx.outside_if, *mode_args,
                    "-p", "allow", "-f", "ipv4,ipv6"]
        res = ctx.runner.run(cmd_load, timeout=15)
        if not ctx.dry_run and res.returncode != 0:
            raise RuntimeError(f"xdp-filter load failed: {res.stderr.strip()}")
        ctx.xdp_loaded = True
        if sources:
            load_timeout = max(30, min(180, 15 + len(sources) // 40))
            res = ctx.runner.run(
                ["sudo", "-n", "bash", "-e", "-c",
                 'bin="$1"; shift; for ip in "$@"; do "$bin" ip -m src "$ip"; done',
                 "bash", bin_path, *(str(ip) for ip in sources)],
                timeout=load_timeout,
            )
            if not ctx.dry_run and res.returncode != 0:
                raise RuntimeError(f"xdp-filter source blacklist failed: {res.stderr.strip()}")

    def stop(self, ctx: ComparatorContext) -> None:
        if not ctx.xdp_loaded:
            return
        tools = ctx.deps.detect_tools()
        bin_path = (tools.get("xdp-filter") or {}).get("path") or "xdp-filter"
        if not ctx.dry_run:
            st_res = ctx.runner.run(["sudo", "-n", bin_path, "status"], timeout=10)
            if st_res.returncode == 0 and st_res.stdout:
                xf_stats = _parse_xdp_filter_status(st_res.stdout)
                if xf_stats:
                    save(ctx.work_dir / "xdp-filter-stats.json", xf_stats)
        self._unload_xdp(ctx, tools)

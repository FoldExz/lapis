#!/usr/bin/env python3
"""Snort 2 (legacy) and Snort 3 inline IPS baseline comparators and stdout parser."""
from __future__ import annotations

import ipaddress
from pathlib import Path

from .base import BENCH_VIP_V4, IFACE_RE, ComparatorContext, _protected_ipv6
from .nfq import NfqIpsComparator, _cidr_24_for_ip, _render_ids_rules


def render_snort2_conf(rules_path, log_dir, outside_if, inside_if=None, ips_mode="nfq", queue_num=0,
                       protected_ip="192.168.20.3"):
    """Render minimal self-contained Snort 2.9 configuration for inline NFQ or AF_PACKET DAQ."""
    if ips_mode == "nfq":
        if not 0 <= int(queue_num) <= 65535:
            raise ValueError("queue_num must be 0..65535")
    elif ips_mode == "afpacket":
        if not IFACE_RE.fullmatch(outside_if) or not inside_if or not IFACE_RE.fullmatch(inside_if):
            raise ValueError("invalid interface name")
    else:
        raise ValueError(f"unsupported ips_mode: {ips_mode}")

    home_net = _cidr_24_for_ip(protected_ip)
    return f"""# Minimal self-contained Snort 2.9 inline IPS configuration (LAPIS benchmark)
ipvar HOME_NET {home_net}
ipvar EXTERNAL_NET any
config policy_mode: inline
config checksum_mode: none
config disable_decode_alerts
config disable_tcpopt_experimental_alerts
config disable_tcpopt_obsolete_alerts
config disable_tcpopt_ttcp_alerts
config disable_tcpopt_alerts
config daq: {ips_mode}
config daq_mode: inline
config detection: search-method ac-bnfa
output alert_fast: alert_fast.txt
include {rules_path}
"""


def render_snort3_lua(rules_path, log_dir, outside_if, inside_if=None, ips_mode="nfq", queue_num=0,
                      protected_ip=BENCH_VIP_V4, queue_count=2, fail_open=False, *, protected_ip6=None,
                      tuned=False, enforce=True):
    """Render minimal self-contained Snort 3 Lua configuration for multi-queue inline NFQ or AF_PACKET DAQ (no per-packet alert disk I/O)."""
    if ips_mode == "nfq":
        q_start = int(queue_num)
        q_cnt = max(1, int(queue_count))
        inputs_lua = ", ".join(f"'{q}'" for q in range(q_start, q_start + q_cnt))
        q_maxlen = 8192 if tuned else 4096
        vars_list = [f"'queue_maxlen={q_maxlen}'"]
        if fail_open:
            vars_list.append("'fail_open'")
        vars_lua = ", ".join(vars_list)
        daq_block = f"""daq = {{
    modules = {{ {{ name = 'nfq', mode = 'inline', variables = {{ {vars_lua} }} }} }},
    inputs = {{ {inputs_lua} }}
}}"""
    elif ips_mode == "afpacket":
        if not IFACE_RE.fullmatch(outside_if) or not inside_if or not IFACE_RE.fullmatch(inside_if):
            raise ValueError("invalid interface name")
        daq_block = f"""daq = {{
    modules = {{ {{ name = 'afpacket', mode = 'inline' }} }},
    inputs = {{ '{outside_if}:{inside_if}' }}
}}"""
    else:
        raise ValueError(f"unsupported ips_mode: {ips_mode}")

    home_net = _cidr_24_for_ip(protected_ip)
    vip6 = _protected_ipv6(protected_ip, protected_ip6)
    if vip6:
        home_net = f"[{ipaddress.IPv4Address(protected_ip)},{vip6}]"
    stream_ip_lua = "stream_ip = { max_frags = 32768 }" if tuned else "stream_ip = { }"
    stream_udp_lua = "stream_udp = { session_timeout = 10 }" if tuned else "stream_udp = { }"
    ips_mode_lua = "inline" if enforce else "inline-test"
    return f"""HOME_NET = '{home_net}'
EXTERNAL_NET = 'any'
network = {{ checksum_eval = 'none', checksum_drop = 'none' }}
stream = {{ }}
{stream_ip_lua}
stream_icmp = {{ }}
stream_tcp = {{ policy = 'linux' }}
{stream_udp_lua}
{daq_block}
ips = {{
    mode = '{ips_mode_lua}',
    enable_builtin_rules = false,
    include = '{rules_path}'
}}
"""


def _parse_snort3_stdout_stats(stdout_path):
    """Extract DAQ counters and started worker threads from Snort 3 stdout."""
    p = Path(stdout_path)
    if not p.is_file():
        return {}
    out = {"threads_started": 0}
    in_daq = False
    try:
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if s.startswith("++ ["):
                out["threads_started"] += 1
            elif s == "daq":
                in_daq = True
                continue
            elif s.startswith("----") or (in_daq and s and ":" not in s):
                in_daq = False
            elif in_daq and ":" in s:
                k, _, v = s.partition(":")
                k = k.strip()
                v = v.strip().split()[0] if v.strip() else ""
                if k in ("received", "analyzed", "dropped", "allow", "block", "whitelist", "blacklist", "idle"):
                    try:
                        out[f"daq_{k}"] = int(v)
                    except ValueError:
                        pass
    except OSError:
        pass
    return out


class Snort2Comparator(NfqIpsComparator):
    """Legacy Snort 2.9 inline IPS comparator (excluded from public BASELINE_CAPABILITIES)."""

    name = "snort"
    base_engine = "snort"
    public = False
    capabilities = {"inline": True, "host": True, "ipv4": True, "ipv6": False}
    default_queues = 1

    def write_configs(self, ctx: ComparatorContext) -> dict:
        rules = ctx.work_dir / "lapis_bench.rules"
        rules.write_text(_render_ids_rules(ctx.protected_ip, None, engine="snort", enforce=ctx.enforce))
        conf_path = ctx.work_dir / "snort_lapis.conf"
        conf_path.write_text(render_snort2_conf(
            rules, ctx.work_dir, ctx.outside_if, ctx.inside_if, ctx.ips_mode, ctx.queue_num,
            protected_ip=ctx.protected_ip,
        ))
        alert_path = ctx.work_dir / "alert_fast.txt"
        alert_path.write_text("")
        alert_path.chmod(0o640)
        nfq_path = self._write_nfq_ruleset(ctx, queue_count=1, protected_ip6=None)
        return {"rules": rules, "conf": conf_path, "nfq_nft": nfq_path}

    def _build_command(self, ctx: ComparatorContext, tools: dict) -> list[str]:
        if not ctx.dry_run and not tools["snort"]["installed"]:
            raise RuntimeError("snort is not installed on this host (install with: sudo apt install -y snort)")
        if not ctx.dry_run and tools["snort"].get("major") == 3:
            raise RuntimeError("installed `snort` binary is Snort 3; use `--engines snort3` instead of `snort`")
        bin_path = tools["snort"]["path"] or "snort"
        cmd = ["sudo", "-n", bin_path, "-c", str(ctx.files.get("conf", ctx.work_dir / "snort_lapis.conf")),
               "-l", str(ctx.work_dir), "-Q", "--daq", ctx.ips_mode, "--daq-mode", "inline"]
        if ctx.ips_mode == "nfq":
            cmd += ["--daq-var", f"queue={int(ctx.queue_num)}", "--daq-var", "queue_len=4096"]
        else:
            cmd += ["-i", f"{ctx.outside_if}:{ctx.inside_if}"]
        return cmd


class Snort3Comparator(NfqIpsComparator):
    """Snort 3 inline IPS comparator."""

    name = "snort3"
    base_engine = "snort3"
    public = True
    capabilities = {"inline": True, "host": True, "ipv4": True, "ipv6": True}
    tuned = False
    default_queues = 2

    def write_configs(self, ctx: ComparatorContext) -> dict:
        vip6 = ctx.vip6
        rules = ctx.work_dir / "lapis_bench.rules"
        rules.write_text(_render_ids_rules(ctx.protected_ip, vip6, engine="snort3", tuned=self.tuned, enforce=ctx.enforce))
        lua_path = ctx.work_dir / "snort_lapis.lua"
        lua_path.write_text(render_snort3_lua(
            rules, ctx.work_dir, ctx.outside_if, ctx.inside_if, ctx.ips_mode, ctx.queue_num,
            protected_ip=ctx.protected_ip, queue_count=ctx.eff_qcount, fail_open=ctx.fail_open,
            protected_ip6=vip6, tuned=self.tuned, enforce=ctx.enforce,
        ))
        nfq_path = self._write_nfq_ruleset(ctx, queue_count=ctx.eff_qcount, protected_ip6=vip6)
        return {"rules": rules, "lua": lua_path, "nfq_nft": nfq_path}

    def _build_command(self, ctx: ComparatorContext, tools: dict) -> list[str]:
        if not ctx.dry_run and not tools["snort3"]["installed"]:
            hint = (" (found Snort 2.x; use `--engines snort` or run `deploy/provisioning/install_snort3.sh`)"
                    if tools["snort"]["installed"]
                    else " (run `deploy/provisioning/install_snort3.sh` to build Snort 3 + libdaq 3)")
            raise RuntimeError(f"snort3 is not installed on this host{hint}")
        bin_path = tools["snort3"]["path"] or "snort3"
        cmd = ["sudo", "-n", bin_path, "-c", str(ctx.files.get("lua", ctx.work_dir / "snort_lapis.lua")),
               "-l", str(ctx.work_dir), "-Q", "-A", "none", "-z", str(ctx.eff_qcount)]
        for cand in ("/usr/local/snort/lib/daq", "/usr/local/lib/daq"):
            if (Path(cand) / f"daq_{ctx.ips_mode}.so").is_file():
                cmd += ["--daq-dir", cand]
                break
        return cmd


class Snort3TunedComparator(Snort3Comparator):
    """Enterprise-tuned Snort 3 inline IPS comparator."""

    name = "snort3-tuned"
    tuned = True

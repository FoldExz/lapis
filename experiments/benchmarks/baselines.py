#!/usr/bin/env python3
"""Config/rule generators and lifecycle managers for inline & host comparative baselines (nftables, Suricata, Snort 2/3)."""
from contextlib import contextmanager
import inspect
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import signal
import struct
import subprocess
import sys
import time

_COMMON_DIR = str(Path(__file__).resolve().parents[2] / "experiments" / "testbed" / "common")
if _COMMON_DIR not in sys.path:
    sys.path.insert(0, _COMMON_DIR)
from labutil import read_proc_tree_stats, save  # noqa: E402

IFACE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}")
SNORT_VER_RE = re.compile(r"Version\s+(\d+)\.")
SEARCH_PATH = "/usr/local/snort/bin:/usr/sbin:/sbin:/usr/local/bin:/usr/bin:/bin"
BENCH_VIP_V4 = "198.18.20.10"
BENCH_VIP_V6 = "2001:2:0:20::10"

BASELINE_CAPABILITIES: dict[str, dict[str, bool]] = {
    engine: {"inline": True, "host": True, "ipv4": True, "ipv6": engine != "ebpf-firewall"}
    for engine in (
        "none", "nftables", "nftables-tuned", "xdpfw", "xdp-filter", "ebpf-firewall",
        "suricata", "suricata-tuned", "snort3", "snort3-tuned",
    )
}


def _detect_snort_major(bin_path):
    """Return Snort major version (2 or 3) from `snort -V`, or None if unavailable."""
    if not bin_path:
        return None
    try:
        res = subprocess.run([bin_path, "-V"], capture_output=True, text=True, timeout=5)
        txt = (res.stdout or "") + "\n" + (res.stderr or "")
        m = SNORT_VER_RE.search(txt)
        if m:
            return int(m.group(1))
        if "Snort++" in txt:
            return 3
    except (OSError, subprocess.SubprocessError):
        return None
    return None


def _which_bin(name):
    return shutil.which(name, path=SEARCH_PATH) or shutil.which(name)


def detect_tools():
    """Return available paths/versions for comparative baseline binaries and kernel utilities."""
    bins = ("nft", "tc", "suricata", "snort", "mpstat", "tshark")
    out = {}
    for name in bins:
        path = _which_bin(name)
        entry = {"installed": bool(path), "path": path}
        if name == "snort":
            entry["major"] = _detect_snort_major(path) if path else None
        out[name] = entry
    sn3_path = _which_bin("snort3")
    if sn3_path:
        out["snort3"] = {"installed": True, "path": sn3_path, "major": _detect_snort_major(sn3_path) or 3}
    elif out["snort"]["installed"] and out["snort"].get("major") == 3:
        out["snort3"] = {"installed": True, "path": out["snort"]["path"], "major": 3}
    else:
        out["snort3"] = {"installed": False, "path": None, "major": None}
    xdp_path = _which_bin("xdp-filter")
    if not xdp_path:
        local_xdp = Path(__file__).resolve().parents[2] / "third_party" / "xdp_tools" / "xdp-filter" / "xdp-filter"
        if local_xdp.is_file():
            xdp_path = str(local_xdp)
    out["xdp-filter"] = {"installed": bool(xdp_path), "path": xdp_path}

    ebpf_fw_path = _which_bin("ebpf_firewall_userspace")
    if not ebpf_fw_path:
        local_ebpf_fw = Path(__file__).resolve().parents[2] / "third_party" / "ebpf_firewall" / "build" / "ebpf_firewall_userspace"
        if local_ebpf_fw.is_file():
            ebpf_fw_path = str(local_ebpf_fw)
    out["ebpf-firewall"] = {"installed": bool(ebpf_fw_path), "path": ebpf_fw_path}

    xdpfw_path = _which_bin("xdpfw")
    if not xdpfw_path:
        local_xdpfw = Path(__file__).resolve().parents[2] / "third_party" / "xdp_firewall" / "build" / "loader" / "xdpfw"
        if local_xdpfw.is_file():
            xdpfw_path = str(local_xdpfw)
    out["xdpfw"] = {"installed": bool(xdpfw_path), "path": xdpfw_path}
    return out


def _cidr_24_for_ip(ip_str, default="192.168.20.0/24"):
    try:
        addr = ipaddress.IPv4Address(ip_str)
        return str(ipaddress.IPv4Network(f"{addr}/24", strict=False))
    except ValueError:
        return default


def _validate_hook(hook):
    if hook not in ("forward", "input"):
        raise ValueError(f"unsupported netfilter hook: {hook}")
    return hook


def _protected_ipv6(protected_ip, protected_ip6):
    if protected_ip6 is not None:
        return str(ipaddress.IPv6Address(protected_ip6))
    if protected_ip == BENCH_VIP_V4:
        return BENCH_VIP_V6
    return None


def _render_nftables_family(family):
    suffix = "_v6" if family == "ip6" else ""
    addr_type = "ipv6_addr" if suffix else "ipv4_addr"
    icmp = "icmpv6" if suffix else "icmp"
    fragment = "exthdr frag exists" if suffix else "ip frag-off & 0x3fff != 0"
    icmp_types = "echo-request, echo-reply, destination-unreachable, time-exceeded"
    if suffix:
        icmp_types += ", packet-too-big, parameter-problem, nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert, nd-redirect"
    sets = "\n".join(
        f"    set flood_{name}{suffix} {{ type {addr_type}; size 262144; flags dynamic,timeout; timeout 10s; }}"
        for name in ("frag", "syn", "rst", "tcp_fin", "udp", "icmp", "dns_amp", "dns_qry")
    )
    return sets, f"""
        {fragment} add @flood_frag{suffix} {{ {family} saddr limit rate over 40/second burst 60 packets }} counter drop comment "drop_frag{suffix}"
        {fragment} notrack accept
        tcp flags & (fin|syn|rst|psh|ack|urg) == 0 counter drop comment "drop_tcp_null{suffix}"
        tcp flags & (fin|syn) == (fin|syn) counter drop comment "drop_tcp_synfin{suffix}"
        tcp flags & (syn|rst) == (syn|rst) counter drop comment "drop_tcp_synrst{suffix}"
        tcp flags & (fin|urg|psh) == (fin|urg|psh) counter drop comment "drop_tcp_xmas{suffix}"

        tcp flags & (fin|syn|rst|ack) == syn add @flood_syn{suffix} {{ {family} saddr limit rate over 50/second burst 100 packets }} counter drop comment "drop_syn{suffix}"
        tcp flags & rst == rst add @flood_rst{suffix} {{ {family} saddr limit rate over 20/second burst 40 packets }} counter drop comment "drop_rst{suffix}"
        tcp flags == fin add @flood_tcp_fin{suffix} {{ {family} saddr limit rate over 200/second burst 400 packets }} counter drop comment "drop_tcp_fin{suffix}"

        udp sport 53 add @flood_dns_amp{suffix} {{ {family} saddr limit rate over 40/second burst 60 packets }} counter drop comment "drop_dns_amp{suffix}"
        udp dport 53 add @flood_dns_qry{suffix} {{ {family} saddr limit rate over 60/second burst 100 packets }} counter drop comment "drop_dns_qry{suffix}"
        udp sport != 53 udp dport != 53 add @flood_udp{suffix} {{ {family} saddr limit rate over 100/second burst 200 packets }} counter drop comment "drop_udp{suffix}"

        {icmp} type echo-request add @flood_icmp{suffix} {{ {family} saddr limit rate over 20/second burst 40 packets }} counter drop comment "drop_icmp{suffix}"
        {icmp} type != {{ {icmp_types} }} counter drop comment "drop_icmp_other{suffix}"

        notrack
"""


def render_nftables_ruleset(outside_if, inside_if=None, protected_ip=BENCH_VIP_V4, hook="forward",
                            *, protected_ip6=None):
    """Render VIP-scoped stateless filtering before conntrack."""
    _validate_hook(hook)
    if not IFACE_RE.fullmatch(outside_if):
        raise ValueError("invalid interface name")
    if hook == "forward" and (not inside_if or not IFACE_RE.fullmatch(inside_if)):
        raise ValueError("invalid interface name")
    vip6 = _protected_ipv6(protected_ip, protected_ip6)
    vip4 = str(ipaddress.IPv4Address(protected_ip))
    families = [("ip", vip4)]
    if vip6:
        families.append(("ip6", vip6))

    sets, chains, ingress, reply = [], [], [], []
    for family, vip in families:
        family_sets, filters = _render_nftables_family(family)
        sets.append(family_sets)
        reply.append(f'{family} saddr {vip} notrack')
        if vip6:
            chain = f"protect_{family}"
            ingress.append(f"        {family} daddr {vip} jump {chain}\n")
            chains.append(f"    chain {chain} {{\n{filters}    }}\n")
        else:
            ingress.append(f"        {family} daddr != {vip} accept\n{filters}")

    out = ["table inet lapis_bench {\n", "\n".join(sets), "\n\n", *chains]
    out.append("    chain prerouting {\n        type filter hook prerouting priority raw; policy accept;\n")
    if hook == "forward":
        out.extend(f'        iifname "{inside_if}" {rule} accept\n' for rule in reply)
    out.extend((f'        iifname != "{outside_if}" accept\n', *ingress, "    }\n"))
    if hook == "input":
        out.append("    chain output {\n        type filter hook output priority raw; policy accept;\n")
        out.extend(f'        oifname "{outside_if}" {rule}\n' for rule in reply)
        out.append("    }\n")
    out.append("}\n")
    return "".join(out)


def render_nftables_tuned_ruleset(outside_if, inside_if=None, protected_ip=BENCH_VIP_V4, hook="forward",
                                  *, protected_ip6=None):
    """Render enterprise-tuned nftables ruleset: RFC 4987 SYNPROXY + aggregate + classified DoS limits (WP-5)."""
    _validate_hook(hook)
    if not IFACE_RE.fullmatch(outside_if):
        raise ValueError("invalid interface name")
    if hook == "forward" and (not inside_if or not IFACE_RE.fullmatch(inside_if)):
        raise ValueError("invalid interface name")
    vip6 = _protected_ipv6(protected_ip, protected_ip6)
    vip4 = str(ipaddress.IPv4Address(protected_ip))
    families = [("ip", vip4)]
    if vip6:
        families.append(("ip6", vip6))

    sets, raw_rules, filter_rules = [], [], []
    for family, vip in families:
        suffix = "_v6" if family == "ip6" else ""
        addr_type = "ipv6_addr" if suffix else "ipv4_addr"
        icmp = "icmpv6" if suffix else "icmp"
        fragment = "exthdr frag exists" if suffix else "ip frag-off & 0x3fff != 0"
        icmp_types = "echo-request, echo-reply, destination-unreachable, time-exceeded"
        if suffix:
            icmp_types += ", packet-too-big, parameter-problem, nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert, nd-redirect"
        sets.append("\n".join(
            f"    set flood_{name}{suffix} {{ type {addr_type}; size 262144; flags dynamic,timeout; timeout 10s; }}"
            for name in ("frag", "rst", "tcp_fin", "udp", "icmp", "dns_amp", "dns_qry", "ntp_amp")
        ))
        raw_rules.append(
            f'        iifname "{outside_if}" {family} daddr {vip} tcp flags & (fin|syn|rst|ack) == syn notrack\n'
            f'        iifname "{outside_if}" {family} daddr {vip} meta l4proto {{ udp, {icmp} }} notrack\n'
        )
        filter_rules.append(f"""        iifname "{outside_if}" {family} daddr {vip} {fragment} add @flood_frag{suffix} {{ {family} saddr limit rate over 40/second burst 60 packets }} counter drop comment "drop_frag{suffix}"
        iifname "{outside_if}" {family} daddr {vip} {fragment} limit rate over 400/second burst 600 packets counter drop comment "drop_frag_agg{suffix}"
        iifname "{outside_if}" {family} daddr {vip} tcp flags & (fin|syn|rst|psh|ack|urg) == 0 counter drop comment "drop_tcp_null{suffix}"
        iifname "{outside_if}" {family} daddr {vip} tcp flags & (fin|syn) == (fin|syn) counter drop comment "drop_tcp_synfin{suffix}"
        iifname "{outside_if}" {family} daddr {vip} tcp flags & (syn|rst) == (syn|rst) counter drop comment "drop_tcp_synrst{suffix}"
        iifname "{outside_if}" {family} daddr {vip} tcp flags & (fin|urg|psh) == (fin|urg|psh) counter drop comment "drop_tcp_xmas{suffix}"
        iifname "{outside_if}" {family} daddr {vip} meta l4proto tcp ct state established,related accept
        iifname "{outside_if}" {family} daddr {vip} tcp flags & (fin|syn|rst|ack) == syn ct state untracked counter synproxy mss 1460 wscale 7 timestamp sack-perm comment "synproxy_challenge{suffix}"
        iifname "{outside_if}" {family} daddr {vip} tcp flags & (fin|syn|rst|ack) == ack ct state invalid synproxy mss 1460 wscale 7 timestamp sack-perm comment "synproxy_ack{suffix}"
        iifname "{outside_if}" {family} daddr {vip} meta l4proto tcp ct state invalid counter drop comment "drop_synproxy_invalid{suffix}"
        iifname "{outside_if}" {family} daddr {vip} tcp flags & rst == rst add @flood_rst{suffix} {{ {family} saddr limit rate over 20/second burst 40 packets }} counter drop comment "drop_rst{suffix}"
        iifname "{outside_if}" {family} daddr {vip} tcp flags == fin add @flood_tcp_fin{suffix} {{ {family} saddr limit rate over 200/second burst 400 packets }} counter drop comment "drop_tcp_fin{suffix}"
        iifname "{outside_if}" {family} daddr {vip} udp sport 53 add @flood_dns_amp{suffix} {{ {family} saddr limit rate over 40/second burst 60 packets }} counter drop comment "drop_dns_amp{suffix}"
        iifname "{outside_if}" {family} daddr {vip} udp sport 53 limit rate over 200/second burst 300 packets counter drop comment "drop_dns_amp_agg{suffix}"
        iifname "{outside_if}" {family} daddr {vip} udp dport 53 add @flood_dns_qry{suffix} {{ {family} saddr limit rate over 60/second burst 100 packets }} counter drop comment "drop_dns_qry{suffix}"
        iifname "{outside_if}" {family} daddr {vip} udp sport 123 add @flood_ntp_amp{suffix} {{ {family} saddr limit rate over 40/second burst 60 packets }} counter drop comment "drop_ntp_amp{suffix}"
        iifname "{outside_if}" {family} daddr {vip} udp sport 123 limit rate over 100/second burst 150 packets counter drop comment "drop_ntp_amp_agg{suffix}"
        iifname "{outside_if}" {family} daddr {vip} udp sport != {{ 53, 123 }} udp dport != 53 add @flood_udp{suffix} {{ {family} saddr limit rate over 100/second burst 200 packets }} counter drop comment "drop_udp{suffix}"
        iifname "{outside_if}" {family} daddr {vip} udp sport != {{ 53, 123 }} udp dport != 53 limit rate over 500/second burst 750 packets counter drop comment "drop_udp_agg{suffix}"
        iifname "{outside_if}" {family} daddr {vip} {icmp} type echo-request add @flood_icmp{suffix} {{ {family} saddr limit rate over 20/second burst 40 packets }} counter drop comment "drop_icmp{suffix}"
        iifname "{outside_if}" {family} daddr {vip} {icmp} type echo-request limit rate over 200/second burst 300 packets counter drop comment "drop_icmp_agg{suffix}"
        iifname "{outside_if}" {family} daddr {vip} {icmp} type != {{ {icmp_types} }} counter drop comment "drop_icmp_other{suffix}"
""")

    return (
        "table inet lapis_bench {\n"
        + "\n".join(sets)
        + "\n\n    chain prerouting {\n"
        "        type filter hook prerouting priority raw; policy accept;\n"
        + "".join(raw_rules)
        + "    }\n"
        f"    chain protect_tuned {{\n"
        f"        type filter hook {hook} priority filter; policy accept;\n"
        + "".join(filter_rules)
        + "    }\n}\n"
    )


def render_nfq_queue_ruleset(outside_if, queue_num=0, hook="forward", protected_ip=None,
                             queue_count=2, fail_open=False, *, protected_ip6=None, inside_if=None):
    """Queue both legs of VIP flows and bypass conntrack in the benchmark namespace."""
    _validate_hook(hook)
    if not IFACE_RE.fullmatch(outside_if) or (inside_if and not IFACE_RE.fullmatch(inside_if)):
        raise ValueError("invalid interface name")
    q_start = int(queue_num)
    q_end = q_start + max(1, int(queue_count)) - 1
    if not 0 <= q_start <= q_end <= 65535:
        raise ValueError("queue_num range must be 0..65535")
    queue = str(q_start) if q_start == q_end else f"{q_start}-{q_end}"
    # Preserve kernel flow hashing across RSS queues and directions.
    q_expr = f'counter queue num {queue}{" bypass" if fail_open else ""} comment "nfq_enqueue"'
    vips = []
    if protected_ip:
        vips.append(("ip", str(ipaddress.IPv4Address(protected_ip))))
    if protected_ip6:
        vips.append(("ip6", str(ipaddress.IPv6Address(protected_ip6))))
    incoming = [f'iifname "{outside_if}" {family} daddr {vip}' for family, vip in vips]
    outgoing_iface = f'iifname "{inside_if}"' if hook == "forward" and inside_if else f'oifname "{outside_if}"'
    outgoing = [f'{outgoing_iface} {family} saddr {vip}' for family, vip in vips]
    incoming_raw = incoming or [f'iifname "{outside_if}"']
    outbound_hook = "output" if hook == "input" else "forward"

    def chain(name, hook_name, priority, matches, verdict):
        rules = "".join(f"        {match} {verdict}\n" for match in matches)
        return f"    chain {name} {{\n        type filter hook {hook_name} priority {priority}; policy accept;\n{rules}    }}\n"

    out = ["table inet lapis_nfq {\n"]
    reverse_raw = []
    if hook == "forward" and inside_if:
        reverse_raw = outgoing
    out.append(chain("raw_ingress", "prerouting", "raw", incoming_raw + reverse_raw, "notrack"))
    if outgoing and hook == "input":
        out.append(chain("raw_output", "output", "raw", outgoing, "notrack"))
    out.append(chain("inspect_ingress", hook, "filter", incoming_raw, q_expr))
    if outgoing:
        out.append(chain("inspect_reply", outbound_hook, "filter", outgoing, q_expr))
    out.append("}\n")
    return "".join(out)


def render_ids_rules(protected_ip=BENCH_VIP_V4, *, protected_ip6=None):
    """Generate inline IPS drop rules compatible with both Suricata and Snort 3 syntax."""
    return _render_ids_rules(protected_ip, _protected_ipv6(protected_ip, protected_ip6))


def _render_ids_rules(protected_ip, protected_ip6, *, engine="suricata", tuned=False):
    # Use `dsize:0<>65535;` on stateless UDP and IPv6 fragment rules so Suricata 7 evaluates every
    # packet (0 IP-only rules) across BOTH IPv4 and IPv6. Do NOT use IPv4-only `ttl:>0;` or
    # `fragbits:M;` on IPv6 rules (Suricata 7's DetectTtlMatch / DetectFragBitsMatch return 0 on IPv6).
    protected_ip = str(ipaddress.IPv4Address(protected_ip))
    dst = f"[{protected_ip},{protected_ip6}]" if protected_ip6 else protected_ip
    rules = f"""# LAPIS benchmark baseline IPS rules{" (tuned: by_src + by_dst aggregate + NTP)" if tuned else ""}
drop tcp any any -> {dst} any (msg:"LAPIS_BENCH TCP SYN flood"; flags:S; detection_filter:track by_src, count 50, seconds 1; sid:9100001; rev:1;)
drop udp any any -> {dst} any (msg:"LAPIS_BENCH UDP flood"; dsize:0<>65535; detection_filter:track by_src, count 100, seconds 1; sid:9100002; rev:1;)
drop udp any 53 -> {dst} any (msg:"LAPIS_BENCH DNS amplification burst"; dsize:0<>65535; detection_filter:track by_src, count 40, seconds 1; sid:9100003; rev:1;)
drop icmp any any -> {protected_ip} any (msg:"LAPIS_BENCH ICMP flood"; itype:8; detection_filter:track by_src, count 20, seconds 1; sid:9100004; rev:1;)
drop tcp any any -> {dst} any (msg:"LAPIS_BENCH TCP RST flood"; flags:R; detection_filter:track by_src, count 20, seconds 1; sid:9100005; rev:1;)
drop tcp any any -> {dst} any (msg:"LAPIS_BENCH TCP ACK flood"; flags:A,12; flow:not_established; dsize:0; detection_filter:track by_src, count 200, seconds 1; sid:9100006; rev:1;)
drop tcp any any -> {dst} any (msg:"LAPIS_BENCH TCP SYN FIN"; flags:SF; sid:9100007; rev:1;)
drop tcp any any -> {dst} any (msg:"LAPIS_BENCH TCP NULL"; flags:0; sid:9100010; rev:1;)
drop tcp any any -> {dst} any (msg:"LAPIS_BENCH TCP SYN RST"; flags:SR; sid:9100011; rev:1;)
drop tcp any any -> {dst} any (msg:"LAPIS_BENCH TCP XMAS"; flags:FPU; sid:9100012; rev:1;)
drop ip any any -> {protected_ip} any (msg:"LAPIS_BENCH IP fragment flood"; fragbits:M; detection_filter:track by_src, count 40, seconds 1; sid:9100008; rev:1;)
"""
    if protected_ip6:
        icmp_proto = "icmpv6" if engine == "suricata" else "icmp"
        rules += f'drop {icmp_proto} any any -> {protected_ip6} any (msg:"LAPIS_BENCH ICMPv6 echo flood"; itype:128; detection_filter:track by_src, count 20, seconds 1; sid:9100009; rev:1;)\n'
        rules += (f'drop ip any any -> {protected_ip6} any '
                  '(msg:"LAPIS_BENCH IPv6 fragment limit"; ip_proto:44; dsize:0<>65535; '
                  'detection_filter:track by_src, count 40, seconds 1; sid:9100013; rev:1;)\n')
    if tuned:
        rules += (
            f'drop udp any 123 -> {dst} any (msg:"LAPIS_BENCH NTP amplification burst"; dsize:0<>65535; detection_filter:track by_src, count 40, seconds 1; sid:9100014; rev:1;)\n'
            f'drop tcp any any -> {dst} any (msg:"LAPIS_BENCH TCP SYN flood aggregate"; flags:S; detection_filter:track by_dst, count 250, seconds 1; sid:9100015; rev:1;)\n'
            f'drop udp any any -> {dst} any (msg:"LAPIS_BENCH UDP flood aggregate"; dsize:0<>65535; detection_filter:track by_dst, count 500, seconds 1; sid:9100016; rev:1;)\n'
            f'drop udp any 53 -> {dst} any (msg:"LAPIS_BENCH DNS amp aggregate"; dsize:0<>65535; detection_filter:track by_dst, count 200, seconds 1; sid:9100017; rev:1;)\n'
            f'drop udp any 123 -> {dst} any (msg:"LAPIS_BENCH NTP amp aggregate"; dsize:0<>65535; detection_filter:track by_dst, count 100, seconds 1; sid:9100018; rev:1;)\n'
            f'drop icmp any any -> {protected_ip} any (msg:"LAPIS_BENCH ICMP flood aggregate"; itype:8; detection_filter:track by_dst, count 200, seconds 1; sid:9100019; rev:1;)\n'
        )
        if protected_ip6:
            icmp_proto = "icmpv6" if engine == "suricata" else "icmp"
            rules += f'drop {icmp_proto} any any -> {protected_ip6} any (msg:"LAPIS_BENCH ICMPv6 flood aggregate"; itype:128; detection_filter:track by_dst, count 200, seconds 1; sid:9100020; rev:1;)\n'
    return rules


def render_suricata_yaml(rules_path, log_dir, outside_if, inside_if, ips_mode="nfq", queue_num=0,
                         queue_count=2, fail_open=False):
    """Render minimal self-contained Suricata YAML configuration for inline NFQ or AF_PACKET IPS (no fast.log disk I/O)."""
    if ips_mode == "nfq":
        fo_val = "yes" if fail_open else "no"
        capture_block = f"""nfq:
  mode: accept
  repeat-mark: 0
  repeat-mask: 0
  fail-open: {fo_val}
  batchcount: 20
"""
    elif ips_mode == "afpacket":
        if not IFACE_RE.fullmatch(outside_if) or not IFACE_RE.fullmatch(inside_if):
            raise ValueError("invalid interface name")
        capture_block = f"""af-packet:
  - interface: {outside_if}
    threads: auto
    cluster-id: 99
    cluster-type: cluster_flow
    copy-mode: ips
    copy-iface: {inside_if}
  - interface: {inside_if}
    threads: auto
    cluster-id: 98
    cluster-type: cluster_flow
    copy-mode: ips
    copy-iface: {outside_if}
"""
    else:
        raise ValueError(f"unsupported ips_mode: {ips_mode}")

    return f"""%YAML 1.1
---
default-log-dir: {log_dir}
# Suricata 7 multiplies max-pending-packets by four for the NFQ queue.
max-pending-packets: 1024
outputs:
  - fast:
      enabled: no
      filename: fast.log
      append: yes
  - stats:
      enabled: yes
      filename: stats.log
      interval: 5
      append: no
default-rule-path: {Path(rules_path).parent}
rule-files:
  - {Path(rules_path).name}
{capture_block}
stream:
  inline: yes
  checksum-validation: no
  midstream: true
host:
  hash-size: 65536
  prealloc: 16384
"""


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
                      protected_ip=BENCH_VIP_V4, queue_count=2, fail_open=False, *, protected_ip6=None):
    """Render minimal self-contained Snort 3 Lua configuration for multi-queue inline NFQ or AF_PACKET DAQ (no per-packet alert disk I/O)."""
    if ips_mode == "nfq":
        q_start = int(queue_num)
        q_cnt = max(1, int(queue_count))
        inputs_lua = ", ".join(f"'{q}'" for q in range(q_start, q_start + q_cnt))
        vars_list = ["'queue_maxlen=4096'"]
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
    return f"""HOME_NET = '{home_net}'
EXTERNAL_NET = 'any'
network = {{ checksum_eval = 'none', checksum_drop = 'none' }}
stream = {{ }}
stream_ip = {{ }}
stream_icmp = {{ }}
stream_tcp = {{ policy = 'linux' }}
stream_udp = {{ }}
{daq_block}
ips = {{
    mode = 'inline',
    enable_builtin_rules = false,
    include = '{rules_path}'
}}
"""


ACL_SCALE_TABLE = "lapis_acl_scale"


def acl_scale_matches(count):
    """Return the shared LAPIS and nftables ACL scale rule identities."""
    if type(count) is not int or count not in (0, 100, 512, 1024):
        raise ValueError("unsupported ACL scale")
    for index in range(count):
        group, position = divmod(index, 128)
        yield group + 1, (position + 1) * 10, f"198.19.{group + 1}.0/24", 100 + position


def render_nft_acl_scale(outside_if, count):
    if not IFACE_RE.fullmatch(outside_if):
        raise ValueError("invalid interface name")
    rules = [f'table netdev {ACL_SCALE_TABLE} {{', '    chain ingress {',
             f'        type filter hook ingress device "{outside_if}" priority 0; policy accept;']
    for acl_id, seq, source, vlan in acl_scale_matches(count):
        rules.append(f'        vlan id {vlan} ip saddr {source} udp dport 9001 '
                     f'counter drop comment "acl-scale-{acl_id}-{seq}"')
    return "\n".join([*rules, "    }", "}", ""])


@contextmanager
def activate_nft_acl_scale(runner, outside_if, count, work_dir):
    """Install an ingress ACL with the same VLAN, source and UDP keys as LAPIS."""
    ruleset = work_dir / "lapis_acl_scale.nft"
    ruleset.write_text(render_nft_acl_scale(outside_if, count), encoding="utf-8")
    command = ["sudo", "-n", "nft"]
    loaded = runner.run([*command, "-f", str(ruleset)], timeout=15)
    if loaded.returncode != 0:
        raise RuntimeError(f"nftables ACL scale load failed: {loaded.stderr.strip()}")
    try:
        yield
    finally:
        removed = runner.run([*command, "delete", "table", "netdev", ACL_SCALE_TABLE], timeout=15)
        if removed.returncode != 0:
            raise RuntimeError(f"nftables ACL scale teardown failed: {removed.stderr.strip()}")


def read_nft_acl_scale(runner, count):
    snapshot = runner.run(["sudo", "-n", "nft", "-j", "list", "table", "netdev", ACL_SCALE_TABLE], timeout=10)
    if snapshot.returncode != 0:
        raise RuntimeError(f"nftables ACL scale listing failed: {snapshot.stderr.strip()}")
    ruleset = json.loads(snapshot.stdout)
    items = ruleset["nftables"]
    chains = [entry["chain"] for entry in items if "chain" in entry]
    if len(chains) != 1 or chains[0].get("hook") != "ingress" or chains[0].get("policy") != "accept":
        raise RuntimeError("missing nftables ACL scale ingress chain")
    rules = [entry["rule"] for entry in items if "rule" in entry]
    expected = {f"acl-scale-{acl_id}-{seq}" for acl_id, seq, _, _ in acl_scale_matches(count)}
    actual = {rule.get("comment") for rule in rules}
    if len(rules) != len(expected) or actual != expected:
        raise RuntimeError("installed nftables ACL rules differ from the scale plan")
    stats = parse_nftables_table_counters(ruleset)
    if set(stats["by_comment"]) != expected or not all(rule["drop"] for rule in stats["by_comment"].values()):
        raise RuntimeError("installed nftables ACL rules lack drop counters")
    return len(rules), stats


def parse_nftables_table_counters(nft_obj):
    """Extract per-comment/action packet & byte totals from `nft -j list table ...` output (incl. synproxy)."""
    drop_packets = 0
    drop_bytes = 0
    synproxy_packets = 0
    synproxy_bytes = 0
    by_comment = {}
    items = (nft_obj or {}).get("nftables") if isinstance(nft_obj, dict) else None
    if not isinstance(items, list):
        return {"drop_packets": 0, "drop_bytes": 0, "synproxy_packets": 0, "synproxy_bytes": 0, "by_comment": {}}
    for entry in items:
        rule = entry.get("rule") if isinstance(entry, dict) else None
        if not isinstance(rule, dict):
            continue
        exprs = rule.get("expr") or []
        pkt = byt = 0
        has_counter = False
        is_drop = False
        is_synproxy = False
        for ex in exprs:
            if isinstance(ex, dict):
                if "counter" in ex and isinstance(ex["counter"], dict):
                    pkt += int(ex["counter"].get("packets") or 0)
                    byt += int(ex["counter"].get("bytes") or 0)
                    has_counter = True
                if "drop" in ex:
                    is_drop = True
                if "synproxy" in ex:
                    is_synproxy = True
        if has_counter:
            comment = rule.get("comment") or f"handle_{rule.get('handle', 'unknown')}"
            totals = by_comment.setdefault(comment, {"packets": 0, "bytes": 0, "drop": False})
            totals["packets"] += pkt
            totals["bytes"] += byt
            totals["drop"] |= is_drop
            if is_synproxy:
                totals["synproxy"] = True
            if is_drop:
                drop_packets += pkt
                drop_bytes += byt
            if is_synproxy:
                synproxy_packets += pkt
                synproxy_bytes += byt
    return {
        "drop_packets": drop_packets,
        "drop_bytes": drop_bytes,
        "synproxy_packets": synproxy_packets,
        "synproxy_bytes": synproxy_bytes,
        "by_comment": by_comment,
    }


def read_nftables_table_counters(table_name="lapis_bench"):
    """Read live packet/byte counters from an active `inet <table_name>` nftables table."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", table_name or ""):
        raise ValueError("invalid nftables table name")
    res = subprocess.run(
        ["sudo", "-n", "nft", "-j", "list", "table", "inet", table_name],
        capture_output=True, text=True, timeout=8,
    )
    if res.returncode != 0 or not res.stdout.strip():
        return {"drop_packets": 0, "drop_bytes": 0, "by_comment": {}}
    return parse_nftables_table_counters(json.loads(res.stdout))


def read_nfnetlink_queue_stats():
    """Read per-queue drop/overflow/sequence counters from /proc/net/netfilter/nfnetlink_queue."""
    path = Path("/proc/net/netfilter/nfnetlink_queue")
    text = ""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        res = subprocess.run(["sudo", "-n", "cat", str(path)], capture_output=True, text=True, timeout=5)
        if res.returncode == 0:
            text = res.stdout or ""
    queues = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 8:
            continue
        try:
            queues.append({
                "queue_num": int(parts[0]),
                "peer_portid": int(parts[1]),
                "queue_total": int(parts[2]),
                "copy_mode": int(parts[3]),
                "copy_range": int(parts[4]),
                "queue_dropped": int(parts[5]),
                "user_dropped": int(parts[6]),
                "id_sequence": int(parts[7]),
            })
        except ValueError:
            continue
    return {
        "queues": queues,
        "queues_active": len(queues),
        "queue_dropped_total": sum(q["queue_dropped"] for q in queues),
        "user_dropped_total": sum(q["user_dropped"] for q in queues),
        "id_sequence_total": sum(q["id_sequence"] for q in queues),
    }


def _parse_suricata_stats_log(stats_path):
    """Extract final counter values from Suricata stats.log."""
    p = Path(stats_path)
    if not p.is_file():
        return {}
    keys = (
        "capture.kernel_packets", "capture.kernel_drops",
        "ips.accepted", "ips.blocked", "ips.dropped", "ips.rejected",
        "decoder.pkts", "detect.alert",
    )
    out = {}
    try:
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = [c.strip() for c in line.split("|")]
            if len(parts) >= 3 and parts[0] in keys:
                try:
                    out[parts[0]] = int(parts[2])
                except ValueError:
                    pass
    except OSError:
        pass
    return out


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


def _parse_xdp_filter_status(text):
    """Parse Aggregate XDP_DROP packet count from `xdp-filter status` output."""
    out = {}
    for action in ("XDP_ABORTED", "XDP_DROP", "XDP_PASS"):
        m = re.search(rf"^\s*{action}\s+(\d+)\s+pkts\b", text or "", re.M)
        if m:
            out[action.lower()] = int(m.group(1))
    return out


def read_suricata_stats(cfg_dir):
    """Read current cumulative Suricata stats.log counters for before/after delta accounting (B12)."""
    return _parse_suricata_stats_log(Path(cfg_dir) / "stats.log")


def suricata_stats_delta(before, after):
    """Compute non-negative counter deltas between pre-window and post-window Suricata stats snapshots (B12)."""
    after_map = dict(after or {})
    if not before:
        return after_map
    delta = {}
    for k, v_after in after_map.items():
        v_before = int(before.get(k, 0))
        delta[k] = max(0, int(v_after) - v_before)
    return delta


def collect_baseline_diag(engine, cfg_dir, *, before_diag=None):
    """Collect post-run diagnostic stats (alert log bytes, NFQ overflow/bypass, IPS/nft counters)."""
    d = Path(cfg_dir)
    if not d.exists():
        return None
    alert_bytes = 0
    for fname in ("fast.log", "alert_fast.txt"):
        fp = d / fname
        if fp.is_file():
            try:
                alert_bytes += fp.stat().st_size
            except OSError:
                pass
    diag = {"engine": engine, "alert_log_bytes": alert_bytes}
    nfq_p = d / "nfq-stats.json"
    if nfq_p.is_file():
        try:
            nfq = json.loads(nfq_p.read_text())
            diag["nfq"] = nfq
            diag["nfq_policy"] = nfq.get("nfq_policy")
            diag["nfq_queues_active"] = nfq.get("queues_active")
            diag["nfq_queue_dropped"] = nfq.get("queue_dropped_total", 0)
            diag["nfq_user_dropped"] = nfq.get("user_dropped_total", 0)
            diag["nfq_enqueue_packets"] = nfq.get("nft_enqueue_packets")
        except (OSError, json.JSONDecodeError):
            pass
    nft_p = d / "nft-stats.json"
    if nft_p.is_file():
        try:
            diag["nft"] = json.loads(nft_p.read_text())
        except (OSError, json.JSONDecodeError):
            pass
    if engine in ("suricata", "suricata-tuned"):
        s_stats = _parse_suricata_stats_log(d / "stats.log")
        if s_stats:
            s_before = (before_diag or {}).get("suricata_stats") if isinstance(before_diag, dict) else None
            diag["suricata_stats"] = suricata_stats_delta(s_before, s_stats)
            if s_before:
                diag["suricata_stats_before"] = dict(s_before)
                diag["suricata_stats_after"] = dict(s_stats)
    elif engine in ("snort3", "snort3-tuned"):
        sn_stats = _parse_snort3_stdout_stats(d / "snort3-stdout.txt")
        if sn_stats:
            diag["snort3_stats"] = sn_stats
    elif engine == "xdp-filter":
        xf_p = d / "xdp-filter-stats.json"
        if xf_p.is_file():
            try:
                diag["xdp_filter_stats"] = json.loads(xf_p.read_text())
            except (OSError, json.JSONDecodeError):
                pass
    elif engine == "xdpfw":
        xw_p = d / "xdpfw-stats.json"
        if xw_p.is_file():
            try:
                diag["xdpfw_stats"] = json.loads(xw_p.read_text())
            except (OSError, json.JSONDecodeError):
                pass
    return diag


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
    if outside_if:
        eth = runner.run(["ethtool", "-S", outside_if], timeout=10)
        if eth.returncode == 0 and eth.stdout:
            xdp_drop = 0
            q_drop = 0
            saw_direct = saw_q = False
            for name, value in re.findall(r"^\s*([A-Za-z0-9_.-]+):\s*(\d+)\s*$", eth.stdout, re.M):
                v = int(value)
                if name in {"xdp_drop", "rx_xdp_drop"}:
                    xdp_drop = max(xdp_drop, v)
                    saw_direct = True
                elif re.fullmatch(r"rx_queue_\d+_xdp_drops?", name):
                    q_drop += v
                    saw_q = True
            if saw_direct or saw_q:
                return {"allowed": 0, "dropped": xdp_drop if saw_direct else q_drop, "passed": 0,
                        "source": f"ethtool:{outside_if}"}
    return None


def _kill_proc_tree(runner, pid, sig_flag):
    """Recursively signal all descendants of `pid` (handles sudo -> timeout -> daemon)."""
    if not isinstance(pid, int) or pid <= 0:
        return
    descendants = []
    seen = {pid}
    frontier = [(pid, 0)]
    while frontier:
        cur, depth = frontier.pop(0)
        if depth >= 8:
            continue
        res = runner.run(["pgrep", "-P", str(cur)], timeout=5)
        if res.returncode != 0:
            continue
        for tok in re.findall(r"\d+", res.stdout or ""):
            cpid = int(tok)
            if cpid > 0 and cpid not in seen:
                seen.add(cpid)
                descendants.append(cpid)
                frontier.append((cpid, depth + 1))
    for target in reversed(descendants):
        runner.run(["sudo", "-n", "kill", sig_flag, str(target)], timeout=10)
    runner.run(["sudo", "-n", "kill", sig_flag, str(pid)], timeout=10)


def _popen_runner(runner, cmd, cwd=None, stderr_path=None, stdout_path=None):
    """Invoke runner.popen with optional stdout_path when supported by the runner implementation."""
    kwargs = {}
    if cwd is not None:
        kwargs["cwd"] = cwd
    if stderr_path is not None:
        kwargs["stderr_path"] = stderr_path
    if stdout_path is not None:
        try:
            if "stdout_path" in inspect.signature(runner.popen).parameters:
                kwargs["stdout_path"] = stdout_path
        except (TypeError, ValueError):
            pass
    return runner.popen(cmd, **kwargs)


def effective_queue_count(engine, requested):
    if requested is not None:
        count = int(requested)
        if count < 1:
            raise ValueError("queue count must be positive")
        return count
    return 2 if engine in ("suricata", "suricata-tuned", "snort3", "snort3-tuned") else 1


def detect_nic_rx_queues(iface):
    if not IFACE_RE.fullmatch(iface):
        raise ValueError("invalid interface name")
    queues = len(list((Path("/sys/class/net") / iface / "queues").glob("rx-*")))
    cpus = len(os.sched_getaffinity(0))
    return max(1, min(queues, cpus))


def read_xdp_attach_mode(runner, iface):
    result = runner.run(["ip", "-j", "link", "show", "dev", iface], timeout=10)
    if result.returncode:
        raise RuntimeError(f"cannot inspect XDP attachment on {iface}: {result.stderr}")
    links = json.loads(result.stdout or "[]")
    if not links:
        return None
    if len(links) != 1:
        raise RuntimeError(f"expected one link for {iface}")
    xdp = links[0].get("xdp")
    if not isinstance(xdp, dict):
        return None
    mode = xdp.get("mode")
    if mode is None:
        attached = xdp.get("attached")
        if isinstance(attached, list):
            first = attached[0] if attached else None
            mode = first.get("mode") if isinstance(first, dict) else first
        else:
            mode = attached
    if isinstance(mode, (list, dict)):
        return None
    return {1: "native", 2: "generic", 3: "offload", 4: "multi"}.get(mode, mode)


def write_baseline_configs(engine, work_dir, outside_if, inside_if=None, protected_ip=BENCH_VIP_V4,
                           ips_mode="nfq", queue_num=0, hook="forward", queue_count=None, fail_open=False,
                           *, protected_ip6=None, require_native=False):
    """Materialize configuration files for the chosen baseline engine in `work_dir`."""
    _validate_hook(hook)
    vip6 = _protected_ipv6(protected_ip, protected_ip6) if engine != "snort" else None
    d = Path(work_dir)
    d.mkdir(parents=True, exist_ok=True)
    eff_qcount = effective_queue_count(engine, queue_count)
    if engine == "none":
        return {}
    if engine == "xdp-filter":
        info_path = d / "xdp_filter.info"
        info_path.write_text(f"xdp-filter baseline on {outside_if}\n")
        return {"info": info_path}
    if engine == "ebpf-firewall":
        cfg_path = d / "firewall.config"
        ebpf_mode = "drv" if require_native else "native"
        cfg_content = f"""dev = {outside_if}
attach_mode = {ebpf_mode}
black_ip_duration = 30
syn_threshold = 50
syn_burst_pkt = 100
syn_burst_count_per_sec = 10
syn_fixed_threshold = 50
syn_fixed_check_duration = 1
challenge_timeout = 3
ack_threshold = 2000
ack_burst_pkt = 200
ack_burst_count_per_sec = 100
ack_fixed_threshold = 500
ack_fixed_check_duration = 5
rst_threshold = 200
rst_burst_pkt = 20
rst_burst_count_per_sec = 10
rst_fixed_threshold = 50
rst_fixed_check_duration = 5
icmp_threshold = 20
icmp_burst_pkt = 40
icmp_burst_count_per_sec = 10
icmp_fixed_threshold = 20
icmp_fixed_check_duration = 1
udp_threshold = 100
udp_burst_pkt = 200
udp_burst_count_per_sec = 10
udp_fixed_threshold = 100
udp_fixed_check_duration = 1
gre_threshold = 200000
gre_burst_pkt = 20
gre_burst_count_per_sec = 10
gre_fixed_threshold = 2000
gre_fixed_check_duration = 15
"""
        cfg_path.write_text(cfg_content)
        return {"config": cfg_path}
    if engine == "xdpfw":
        cfg_path = d / "xdpfw.conf"
        vips = [("dst_ip", ipaddress.IPv4Address(protected_ip))]
        if vip6:
            vips.append(("dst_ip6", vip6))
        limits = (
            # Use per-source ip_pps (not 5-tuple flow_pps) for SYN flood so randomized-sport floods
            # still trigger fairly while staying above the ~180-220 pps 6-service benign probe peak.
            ("tcp", "ip_pps = 400L, tcp_syn = true, tcp_ack = false"),
            # xdpfw ip_pps counts all protocols combined per source IP (prog.c:update_ip_stats),
            # so UDP/ICMP thresholds must sit above the ~180-220 pps 6-service benign probe peak.
            ("udp", "ip_pps = 400L"),
            ("icmp", "ip_pps = 300L"),
        )
        filters = ",\n".join(
            f"""    {{
        enabled = true,
        action = 0,
        {match} = "{vip}",
        {limit},
        block_time = 10,
        {proto}_enabled = true
    }}"""
            for match, vip in vips
            for proto, limit in limits
        )
        cfg_path.write_text(f"""interface = "{outside_if}";
update_time = 10;
no_stats = false;
verbose = 0;
filters = (
{filters}
);
""")
        return {"config": cfg_path}
    nfq_daddr = protected_ip
    if engine in ("nftables", "nftables-tuned"):
        cfg_path = d / "lapis_bench.nft"
        renderer = render_nftables_tuned_ruleset if engine == "nftables-tuned" else render_nftables_ruleset
        cfg_path.write_text(renderer(
            outside_if, inside_if, protected_ip, hook=hook, protected_ip6=vip6,
        ))
        return {"ruleset": cfg_path}
    if engine in ("suricata", "suricata-tuned"):
        rules = d / "lapis_bench.rules"
        rules.write_text(_render_ids_rules(protected_ip, vip6, tuned=(engine == "suricata-tuned")))
        yaml_path = d / "suricata.yaml"
        yaml_path.write_text(render_suricata_yaml(
            rules, d, outside_if, inside_if, ips_mode, queue_num,
            queue_count=eff_qcount, fail_open=fail_open,
        ))
        nfq_path = d / "lapis_nfq.nft"
        if ips_mode == "nfq":
            nfq_path.write_text(render_nfq_queue_ruleset(
                outside_if, queue_num, hook=hook, protected_ip=nfq_daddr,
                queue_count=eff_qcount, fail_open=fail_open, protected_ip6=vip6, inside_if=inside_if,
            ))
        return {"rules": rules, "yaml": yaml_path, "nfq_nft": nfq_path if ips_mode == "nfq" else None}
    if engine == "snort":
        rules = d / "lapis_bench.rules"
        rules.write_text(_render_ids_rules(protected_ip, None))
        conf_path = d / "snort_lapis.conf"
        conf_path.write_text(render_snort2_conf(rules, d, outside_if, inside_if, ips_mode, queue_num, protected_ip=protected_ip))
        alert_path = d / "alert_fast.txt"
        alert_path.write_text("")
        alert_path.chmod(0o666)
        nfq_path = d / "lapis_nfq.nft"
        if ips_mode == "nfq":
            nfq_path.write_text(render_nfq_queue_ruleset(
                outside_if, queue_num, hook=hook, protected_ip=nfq_daddr,
                queue_count=1, fail_open=fail_open, inside_if=inside_if,
            ))
        return {"rules": rules, "conf": conf_path, "nfq_nft": nfq_path if ips_mode == "nfq" else None}
    if engine in ("snort3", "snort3-tuned"):
        rules = d / "lapis_bench.rules"
        rules.write_text(_render_ids_rules(protected_ip, vip6, engine="snort3", tuned=(engine == "snort3-tuned")))
        lua_path = d / "snort_lapis.lua"
        lua_path.write_text(render_snort3_lua(
            rules, d, outside_if, inside_if, ips_mode, queue_num,
            protected_ip=protected_ip, queue_count=eff_qcount, fail_open=fail_open, protected_ip6=vip6,
        ))
        nfq_path = d / "lapis_nfq.nft"
        if ips_mode == "nfq":
            nfq_path.write_text(render_nfq_queue_ruleset(
                outside_if, queue_num, hook=hook, protected_ip=nfq_daddr,
                queue_count=eff_qcount, fail_open=fail_open, protected_ip6=vip6, inside_if=inside_if,
            ))
        return {"rules": rules, "lua": lua_path, "nfq_nft": nfq_path if ips_mode == "nfq" else None}
    raise ValueError(f"unsupported baseline engine: {engine}")


def _read_stderr_tail(path, max_bytes=800):
    try:
        data = Path(path).read_text(encoding="utf-8", errors="replace").strip()
        return data[-max_bytes:] if data else ""
    except OSError:
        return ""


XDPFW_BPF_OBJ_PATH = Path("/etc/xdpfw/xdp_prog.o")


@contextmanager
def activate_baseline(engine, work_dir, outside_if, inside_if, runner, protected_ip=BENCH_VIP_V4,
                      ips_mode="nfq", queue_num=0, dry_run=False, hook="forward", duration_s=None,
                      xdp_filter_mode="oracle", queue_count=None, fail_open=False,
                      *, protected_ip6=None, attacker_source_ips=(), require_native=False):
    """Start an inline/host baseline and clean it up on exit.

    For xdp-filter, attacker_source_ips supplies the run's exact source blacklist.
    An empty list leaves the default allow policy with no blacklist entries.
    """
    eff_qcount = effective_queue_count(engine, queue_count)
    files = {} if dry_run else write_baseline_configs(
        engine, work_dir, outside_if, inside_if, protected_ip, ips_mode, queue_num,
        hook=hook, queue_count=eff_qcount, fail_open=fail_open, protected_ip6=protected_ip6,
        require_native=require_native,
    )
    d = Path(work_dir)
    proc = None
    nfq_loaded = False
    nft_loaded = False
    xdp_loaded = False
    saved_sysctls: dict[str, str] = {}
    try:
        if engine == "none":
            pass
        elif engine == "xdp-filter":
            if xdp_filter_mode != "oracle":
                raise ValueError(f"unsupported xdp_filter_mode: {xdp_filter_mode}")
            vips = {ipaddress.IPv4Address(protected_ip), ipaddress.IPv4Address(BENCH_VIP_V4),
                    ipaddress.IPv6Address(BENCH_VIP_V6)}
            vip6 = _protected_ipv6(protected_ip, protected_ip6)
            if vip6:
                vips.add(ipaddress.IPv6Address(vip6))
            sources = tuple(dict.fromkeys(ipaddress.ip_address(ip) for ip in attacker_source_ips))
            if any(ip in vips or getattr(ip, "ipv4_mapped", None) in vips or "%" in str(ip)
                   for ip in sources):
                raise ValueError("xdp-filter requires exact, unscoped attacker IPs distinct from the protected VIPs")
            tools = detect_tools()
            if not dry_run and not tools["xdp-filter"]["installed"]:
                raise RuntimeError("xdp-filter is not installed or built in third_party/xdp_tools")
            bin_path = tools["xdp-filter"]["path"] or "xdp-filter"
            obj_dir = None
            for cand in (
                Path(__file__).resolve().parents[2] / "third_party" / "xdp_tools" / "xdp-filter",
                Path("/usr/lib/x86_64-linux-gnu/bpf"),
            ):
                if (cand / "xdpfilt_alw_ip.o").is_file():
                    obj_dir = str(cand)
                    break
            env_prefix = ["env", f"LIBXDP_OBJECT_PATH={obj_dir}"] if obj_dir else []
            mode_args = ["-m", "native"] if require_native else []
            cmd_load = ["sudo", "-n", *env_prefix, bin_path, "load", outside_if, *mode_args,
                        "-p", "allow", "-f", "ipv4,ipv6"]
            res = runner.run(cmd_load, timeout=15)
            if not dry_run and res.returncode != 0:
                raise RuntimeError(f"xdp-filter load failed: {res.stderr.strip()}")
            xdp_loaded = True
            if sources:
                load_timeout = max(30, min(180, 15 + len(sources) // 40))
                res = runner.run(
                    ["sudo", "-n", "bash", "-e", "-c",
                     'bin="$1"; shift; for ip in "$@"; do "$bin" ip -m src "$ip"; done',
                     "bash", bin_path, *(str(ip) for ip in sources)],
                    timeout=load_timeout,
                )
                if not dry_run and res.returncode != 0:
                    raise RuntimeError(f"xdp-filter source blacklist failed: {res.stderr.strip()}")
        elif engine == "ebpf-firewall":
            tools = detect_tools()
            if not dry_run and not tools["ebpf-firewall"]["installed"]:
                raise RuntimeError("ebpf-firewall is not built in third_party/ebpf_firewall")
            bin_path = tools["ebpf-firewall"]["path"] or "ebpf_firewall_userspace"
            bpf_obj = Path(__file__).resolve().parents[2] / "third_party" / "ebpf_firewall" / "build" / "ebpf_firewall_kernel.o"
            if not dry_run and not (d / "ebpf_firewall_kernel.o").is_file():
                shutil.copy(bpf_obj, d / "ebpf_firewall_kernel.o")
            if files.get("config") and Path(files["config"]).resolve() != (d / "firewall.config").resolve():
                shutil.copy(files["config"], d / "firewall.config")
            cmd = ["sudo", "-n", bin_path]
            stderr_path = d / "ebpf_firewall_stderr.txt"
            proc = runner.popen(cmd, cwd=str(d), stderr_path=stderr_path)
            time.sleep(1.0)
            if not dry_run and proc.poll() is not None:
                tail = _read_stderr_tail(stderr_path)
                raise RuntimeError(f"ebpf-firewall exited prematurely: {tail}")
            xdp_loaded = True
        elif engine == "xdpfw":
            tools = detect_tools()
            if not dry_run and not tools["xdpfw"]["installed"]:
                raise RuntimeError("xdpfw is not built in third_party/xdp_firewall")
            if not dry_run and not XDPFW_BPF_OBJ_PATH.is_file():
                raise RuntimeError(
                    f"xdpfw BPF object missing at {XDPFW_BPF_OBJ_PATH} "
                    "(run `sudo make -C third_party/xdp_firewall install`)"
                )
            bin_path = tools["xdpfw"]["path"] or "xdpfw"
            cfg_abs = str(files.get("config", d / "xdpfw.conf").resolve())
            libxdp_obj_dir = Path(__file__).resolve().parents[2] / "third_party" / "xdp_tools" / "lib" / "libxdp"
            xdpfw_env = ["env", f"LIBXDP_OBJECT_PATH={libxdp_obj_dir}"] if (libxdp_obj_dir / "xdp-dispatcher.o").is_file() else []
            cmd = ["sudo", "-n", *xdpfw_env, bin_path, "-c", cfg_abs, "-i", outside_if]
            stderr_path = d / "xdpfw_stderr.txt"
            proc = runner.popen(cmd, cwd=str(d), stderr_path=stderr_path)
            time.sleep(1.0)
            if not dry_run and proc.poll() is not None:
                tail = _read_stderr_tail(stderr_path)
                raise RuntimeError(f"xdpfw exited prematurely: {tail}")
            xdp_loaded = True
        elif engine in ("nftables", "nftables-tuned"):
            if engine == "nftables-tuned" and not dry_run:
                if not Path("/proc/sys/net/netfilter/nf_conntrack_tcp_loose").exists():
                    runner.run(["sudo", "-n", "modprobe", "-q", "nf_conntrack"], timeout=5)
                for key, wanted in (
                    ("net.ipv4.tcp_syncookies", "1"),
                    ("net.ipv4.tcp_timestamps", "1"),
                    ("net.netfilter.nf_conntrack_tcp_loose", "0"),
                ):
                    cur = runner.run(["sysctl", "-n", key], timeout=5)
                    if cur.returncode == 0 and (cur.stdout or "").strip():
                        saved_sysctls[key] = cur.stdout.strip()
                    runner.run(["sudo", "-n", "sysctl", "-qw", f"{key}={wanted}"], timeout=5)
            nft_file = files.get("ruleset", d / "lapis_bench.nft")
            res = runner.run(["sudo", "-n", "nft", "-f", str(nft_file)], timeout=15)
            if not dry_run and res.returncode != 0:
                raise RuntimeError(f"nft -f failed: {res.stderr.strip()}")
            nft_loaded = True
        elif engine in ("suricata", "suricata-tuned", "snort", "snort3", "snort3-tuned"):
            tools = detect_tools()
            base_engine = "suricata" if engine in ("suricata", "suricata-tuned") else ("snort3" if engine in ("snort3", "snort3-tuned") else "snort")
            if base_engine == "suricata":
                if not dry_run and not tools["suricata"]["installed"]:
                    raise RuntimeError("suricata is not installed on this host")
                bin_path = tools["suricata"]["path"] or "suricata"
                cmd = ["sudo", "-n", bin_path, "-c", str(files.get("yaml", d / "suricata.yaml")), "-l", str(d)]
                if ips_mode == "nfq":
                    for q in range(int(queue_num), int(queue_num) + eff_qcount):
                        cmd += ["-q", str(q)]
                else:
                    cmd += ["--af-packet"]
            elif base_engine == "snort":
                if not dry_run and not tools["snort"]["installed"]:
                    raise RuntimeError("snort is not installed on this host (install with: sudo apt install -y snort)")
                if not dry_run and tools["snort"].get("major") == 3:
                    raise RuntimeError("installed `snort` binary is Snort 3; use `--engines snort3` instead of `snort`")
                bin_path = tools["snort"]["path"] or "snort"
                cmd = ["sudo", "-n", bin_path, "-c", str(files.get("conf", d / "snort_lapis.conf")),
                       "-l", str(d), "-Q", "--daq", ips_mode, "--daq-mode", "inline"]
                if ips_mode == "nfq":
                    cmd += ["--daq-var", f"queue={int(queue_num)}", "--daq-var", "queue_len=4096"]
                else:
                    cmd += ["-i", f"{outside_if}:{inside_if}"]
            else:
                if not dry_run and not tools["snort3"]["installed"]:
                    hint = (" (found Snort 2.x; use `--engines snort` or run `deploy/provisioning/install_snort3.sh`)"
                            if tools["snort"]["installed"]
                            else " (run `deploy/provisioning/install_snort3.sh` to build Snort 3 + libdaq 3)")
                    raise RuntimeError(f"snort3 is not installed on this host{hint}")
                bin_path = tools["snort3"]["path"] or "snort3"
                cmd = ["sudo", "-n", bin_path, "-c", str(files.get("lua", d / "snort_lapis.lua")),
                       "-l", str(d), "-Q", "-A", "none", "-z", str(eff_qcount)]
                for cand in ("/usr/local/snort/lib/daq", "/usr/local/lib/daq"):
                    if (Path(cand) / f"daq_{ips_mode}.so").is_file():
                        cmd += ["--daq-dir", cand]
                        break
            stderr_path = d / f"{base_engine}-stderr.txt"
            stdout_path = (d / "snort3-stdout.txt") if base_engine == "snort3" else None
            if duration_s is not None and not dry_run:
                cmd = [*cmd[:2], "/usr/bin/timeout", "-s", "TERM", str(max(1, int(round(duration_s)))), *cmd[2:]]
            proc = _popen_runner(runner, cmd, stderr_path=stderr_path, stdout_path=stdout_path)
            if not dry_run and proc is not None:
                if ips_mode == "nfq":
                    expected = set(range(queue_num, queue_num + eff_qcount))
                    deadline = time.monotonic() + 10.0
                    while True:
                        if proc.poll() is not None:
                            tail = _read_stderr_tail(stderr_path)
                            raise RuntimeError(f"{engine} exited prematurely with code {proc.returncode}: {tail}")
                        bound = {q["queue_num"] for q in read_nfnetlink_queue_stats()["queues"]}
                        if expected <= bound:
                            break
                        if time.monotonic() >= deadline:
                            raise RuntimeError(f"{engine}: unbound NFQ queues {sorted(expected - bound)}")
                        time.sleep(0.1)
                else:
                    time.sleep(0.5)
                    if proc.poll() is not None:
                        raise RuntimeError(f"{engine} exited prematurely: {_read_stderr_tail(stderr_path)}")
            if ips_mode == "nfq":
                nfq_file = files.get("nfq_nft", d / "lapis_nfq.nft")
                res = runner.run(["sudo", "-n", "nft", "-f", str(nfq_file)], timeout=15)
                if not dry_run and res.returncode != 0:
                    raise RuntimeError(f"nft -f (nfq) failed: {res.stderr.strip()}")
                nfq_loaded = True
        else:
            raise ValueError(f"unsupported baseline engine: {engine}")
        if xdp_loaded and not dry_run and require_native and read_xdp_attach_mode(runner, outside_if) != "native":
            raise RuntimeError(f"{engine} requires native XDP on {outside_if}")
        if proc is not None:
            files = {**files, "_proc": proc}
        yield files
    finally:
        if xdp_loaded and not dry_run and engine == "xdpfw":
            xw_stats = _read_xdpfw_map_stats(runner, outside_if=outside_if)
            if xw_stats:
                save(d / "xdpfw-stats.json", xw_stats)
        if nfq_loaded:
            if not dry_run:
                nfq_snap = read_nfnetlink_queue_stats()
                nfq_nft = read_nftables_table_counters("lapis_nfq")
                enq = (nfq_nft.get("by_comment") or {}).get("nfq_enqueue") or {}
                nfq_snap["nfq_policy"] = "fail-open" if fail_open else "fail-closed"
                nfq_snap["configured_queues"] = eff_qcount
                nfq_snap["nft_enqueue_packets"] = enq.get("packets", 0)
                nfq_snap["nft_enqueue_bytes"] = enq.get("bytes", 0)
                save(d / "nfq-stats.json", nfq_snap)
            runner.run(["sudo", "-n", "nft", "delete", "table", "inet", "lapis_nfq"], timeout=15)
        if proc is not None and proc.poll() is None:
            pid = getattr(proc, "pid", None)
            if not dry_run and isinstance(pid, int) and pid > 0:
                pstats = read_proc_tree_stats(pid)
                if pstats:
                    save(d / "engine-proc.json", pstats)
            terminating_signal = signal.SIGINT if engine == "ebpf-firewall" else signal.SIGTERM
            try:
                if terminating_signal == signal.SIGINT:
                    proc.send_signal(terminating_signal)
                else:
                    proc.terminate()
            except PermissionError:
                if isinstance(pid, int) and pid > 0:
                    name = f"-{terminating_signal.name.removeprefix('SIG')}"
                    _kill_proc_tree(runner, pid, name)
            wait_s = 15
            try:
                proc.wait(timeout=wait_s)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except PermissionError:
                    if isinstance(pid, int) and pid > 0:
                        _kill_proc_tree(runner, pid, "-KILL")
        if not dry_run and engine in ("suricata", "suricata-tuned", "snort", "snort3", "snort3-tuned"):
            runner.run(["sudo", "-n", "chmod", "-R", "a+rX", str(d)], timeout=10)
        if nft_loaded:
            if not dry_run:
                save(d / "nft-stats.json", read_nftables_table_counters("lapis_bench"))
            runner.run(["sudo", "-n", "nft", "delete", "table", "inet", "lapis_bench"], timeout=15)
        if saved_sysctls and not dry_run:
            for key, old_val in saved_sysctls.items():
                runner.run(["sudo", "-n", "sysctl", "-qw", f"{key}={old_val}"], timeout=5)
            # Scope conntrack cleanup strictly to RFC 2544 / RFC 5180 / RFC 6598 lab prefixes (never flush OOB/Tailscale!).
            ct_bin = _which_bin("conntrack")
            if ct_bin:
                for ct_cmd in (
                    ["sudo", "-n", ct_bin, "-D", "-d", "198.18.0.0/15"],
                    ["sudo", "-n", ct_bin, "-D", "-s", "198.18.0.0/15"],
                    ["sudo", "-n", ct_bin, "-D", "-s", "100.64.24.0/24"],
                    ["sudo", "-n", ct_bin, "-f", "ipv6", "-D", "-d", "2001:2::/48"],
                    ["sudo", "-n", ct_bin, "-f", "ipv6", "-D", "-s", "2001:2::/48"],
                ):
                    runner.run(ct_cmd, timeout=5)
        if xdp_loaded:
            tools = detect_tools()
            bin_path = (tools.get("xdp-filter") or {}).get("path") or "xdp-filter"
            if not dry_run and engine == "xdp-filter":
                st_res = runner.run(["sudo", "-n", bin_path, "status"], timeout=10)
                if st_res.returncode == 0 and st_res.stdout:
                    xf_stats = _parse_xdp_filter_status(st_res.stdout)
                    if xf_stats:
                        save(d / "xdp-filter-stats.json", xf_stats)
            xdp_loader = Path(__file__).resolve().parents[2] / "third_party" / "xdp_tools" / "xdp-loader" / "xdp-loader"
            if xdp_loader.is_file():
                runner.run(["sudo", "-n", str(xdp_loader), "unload", "-a", outside_if], timeout=15)
            runner.run(["sudo", "-n", bin_path, "unload", outside_if, "--all"], timeout=15)
            runner.run(["sudo", "-n", "ip", "link", "set", "dev", outside_if, "xdp", "off"], timeout=15)
            runner.run(["sudo", "-n", "ip", "link", "set", "dev", outside_if, "xdpgeneric", "off"], timeout=15)


def main(argv=None):
    import argparse

    parser = argparse.ArgumentParser(description="Inspect available baseline mitigation tools on this host.")
    parser.add_argument("--check-tools", action="store_true", help="Emit JSON availability report for external baselines")
    args = parser.parse_args(argv)
    if args.check_tools:
        print(json.dumps(detect_tools(), indent=2, sort_keys=True))
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


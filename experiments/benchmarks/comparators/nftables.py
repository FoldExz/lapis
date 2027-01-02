#!/usr/bin/env python3
"""nftables baseline comparators, ACL scale helpers, and node2 raw notrack management."""
from __future__ import annotations

from contextlib import contextmanager
import ipaddress
import json
from pathlib import Path
import tempfile

from .base import (
    BENCH_VIP_V4,
    IFACE_RE,
    ComparatorBase,
    ComparatorContext,
    _protected_ipv6,
    _validate_hook,
    _which_bin,
    parse_nftables_table_counters,
    save,
)


def _render_nftables_family(family):
    suffix = "_v6" if family == "ip6" else ""
    addr_type = "ipv6_addr" if suffix else "ipv4_addr"
    icmp = "icmpv6" if suffix else "icmp"
    icmp_types = "echo-request, echo-reply, destination-unreachable, time-exceeded"
    if suffix:
        icmp_types += ", packet-too-big, parameter-problem, nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert, nd-redirect"
    sets = "\n".join(
        f"    set flood_{name}{suffix} {{ type {addr_type}; size 262144; flags dynamic,timeout; timeout 10s; }}"
        for name in ("frag", "syn", "rst", "tcp_fin", "udp", "icmp", "dns_amp", "dns_qry")
    )
    return sets, f"""
        tcp flags & (fin|syn|rst|psh|ack|urg) == 0 counter drop comment "drop_tcp_null{suffix}"
        tcp flags & (fin|syn) == (fin|syn) counter drop comment "drop_tcp_synfin{suffix}"
        tcp flags & (syn|rst) == (syn|rst) counter drop comment "drop_tcp_synrst{suffix}"
        tcp flags & (fin|urg|psh) == (fin|urg|psh) counter drop comment "drop_tcp_xmas{suffix}"

        tcp flags & (fin|syn|rst|ack) == syn add @flood_syn{suffix} {{ {family} saddr limit rate over 50/second burst 100 packets }} counter drop comment "drop_syn{suffix}"
        tcp flags & rst == rst add @flood_rst{suffix} {{ {family} saddr limit rate over 20/second burst 40 packets }} counter drop comment "drop_rst{suffix}"
        tcp flags & (fin|syn|rst|ack) == fin add @flood_tcp_fin{suffix} {{ {family} saddr limit rate over 200/second burst 400 packets }} counter drop comment "drop_tcp_fin{suffix}"

        udp sport 53 add @flood_dns_amp{suffix} {{ {family} saddr limit rate over 40/second burst 60 packets }} counter drop comment "drop_dns_amp{suffix}"
        udp dport 53 add @flood_dns_qry{suffix} {{ {family} saddr limit rate over 60/second burst 100 packets }} counter drop comment "drop_dns_qry{suffix}"
        udp sport != 53 udp dport != 53 add @flood_udp{suffix} {{ {family} saddr limit rate over 100/second burst 200 packets }} counter drop comment "drop_udp{suffix}"

        {icmp} type echo-request add @flood_icmp{suffix} {{ {family} saddr limit rate over 20/second burst 40 packets }} counter drop comment "drop_icmp{suffix}"
        {icmp} type != {{ {icmp_types} }} counter drop comment "drop_icmp_other{suffix}"

        notrack
"""


def render_nftables_ruleset(outside_if, inside_if=None, protected_ip=BENCH_VIP_V4, hook="forward",
                            *, protected_ip6=None, enforce=True):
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

    sets, pre_defrag_rules, chains, ingress, reply = [], [], [], [], []
    for family, vip in families:
        suffix = "_v6" if family == "ip6" else ""
        fragment = "exthdr frag exists" if suffix else "ip frag-off & 0x3fff != 0"
        frag_block = (
            f'        iifname "{outside_if}" {family} daddr {vip} {fragment} add @flood_frag{suffix} {{ {family} saddr limit rate over 40/second burst 60 packets }} counter drop comment "drop_frag{suffix}"\n'
            f'        iifname "{outside_if}" {family} daddr {vip} {fragment} notrack accept\n'
        )
        if not enforce:
            frag_block = frag_block.replace("counter drop ", "counter ")
        pre_defrag_rules.append(frag_block)
        family_sets, filters = _render_nftables_family(family)
        if not enforce:
            filters = filters.replace("counter drop ", "counter ")
        sets.append(family_sets)
        reply.append(f'{family} saddr {vip} notrack')
        if vip6:
            chain = f"protect_{family}"
            ingress.append(f"        {family} daddr {vip} jump {chain}\n")
            chains.append(f"    chain {chain} {{\n{filters}    }}\n")
        else:
            ingress.append(f"        meta nfproto != ipv4 accept\n        {family} daddr != {vip} accept\n{filters}")

    out = ["table inet lapis_bench {\n", "\n".join(sets), "\n\n", *chains]
    # Rate-limit fragments at priority -450 before NF_IP_PRI_CONNTRACK_DEFRAG (-400).
    out.append("    chain pre_defrag {\n        type filter hook prerouting priority -450; policy accept;\n")
    out.extend(pre_defrag_rules)
    out.append("    }\n")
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
                                  *, protected_ip6=None, enforce=True):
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

    sets, pre_defrag_rules, helper_chains, raw_inside_rules, raw_ingress_rules, raw_output_rules, filter_ingress_rules = [], [], [], [], [], [], []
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
        # Audit AUD-CONF-01 + P0-NFT-DEFRAG: nf_defrag_ipv4/ipv6 hooks at -400 when ct state is used.
        # Rate-limit fragments at priority -450 before defrag and mark surviving fragments `notrack accept`
        # (parity with untuned nftables.py) so S3.1/S3.2 fragments do not enter conntrack/ovl 1:1.
        frag_block = (
            f'        {family} daddr {vip} {fragment} add @flood_frag{suffix} {{ {family} saddr limit rate over 40/second burst 60 packets }} counter drop comment "drop_frag{suffix}"\n'
            f'        {family} daddr {vip} {fragment} limit rate over 400/second burst 600 packets counter drop comment "drop_frag_agg{suffix}"\n'
            f'        {family} daddr {vip} {fragment} notrack accept\n'
        )
        if not enforce:
            frag_block = frag_block.replace("counter drop ", "counter ")
        pre_defrag_rules.append(frag_block)

        raw_family_body = []
        if enforce:
            # P0-NFT-SYN-CAP + AUD-NFT-FAST: Cap SYNPROXY challenge TX at 10000/s (parity with LAPIS
            # challenge rate cap) in prerouting raw before routing/conntrack, then early `notrack accept`
            # on surviving pure TCP SYN skips 16+ stateless UDP/ICMP rules before SYNPROXY in filter.
            raw_family_body.append(
                f'        tcp flags & (fin|syn|rst|ack) == syn limit rate over 10000/second burst 10000 packets counter drop comment "drop_syn_cap{suffix}"\n'
                f'        tcp flags & (fin|syn|rst|ack) == syn notrack accept\n'
                f'        meta l4proto {{ udp, {icmp} }} notrack\n'
            )
            if hook == "forward" and inside_if:
                raw_inside_rules.append(
                    f'        iifname "{inside_if}" {family} saddr {vip} meta l4proto {{ udp, {icmp} }} notrack accept\n'
                )
            elif hook == "input":
                raw_output_rules.append(
                    f'        oifname "{outside_if}" {family} saddr {vip} meta l4proto {{ udp, {icmp} }} notrack\n'
                )
            # AUD-MQ-06: Match family wire MSS (1460 IPv4 / 1440 IPv6 on MTU 1500) and omit
            # `timestamp` on SYNPROXY to work around unpatched Linux 7.0.0-48-generic double-tsoff
            # server-ACK TSecr bug (upstream fix 3b09b4aa5f54 vs strict SYN_RECV check 3ba075278c11)
            # which otherwise stalls ~3.5% of zero-attack benign connections by ~1.45-1.69s.
            sp_mss = 1440 if family == "ip6" else 1460
            synproxy_block = (
                f'        meta l4proto tcp ct state established,related accept\n'
                f'        tcp flags & (fin|syn|rst|ack) == syn ct state untracked counter synproxy mss {sp_mss} wscale 7 sack-perm comment "synproxy_challenge{suffix}"\n'
                f'        tcp flags & (fin|syn|rst|ack) == ack ct state invalid counter synproxy mss {sp_mss} wscale 7 sack-perm comment "synproxy_ack{suffix}"\n'
                f'        meta l4proto tcp ct state invalid counter drop comment "drop_synproxy_invalid{suffix}"\n'
            )
        else:
            raw_family_body.append(
                f'        notrack\n'
            )
            if hook == "forward" and inside_if:
                raw_inside_rules.append(f'        iifname "{inside_if}" {family} saddr {vip} notrack accept\n')
            elif hook == "input":
                raw_output_rules.append(f'        oifname "{outside_if}" {family} saddr {vip} notrack\n')
            synproxy_block = ""
        # AUD-NFT-RAW: Drop stateless malformed TCP, RST/FIN, UDP/DNS/NTP, and ICMP floods in
        # prerouting priority raw (before routing & conntrack) so high-rate floods never saturate
        # forward/conntrack; keep only conntrack-dependent SYNPROXY rules in protect_tuned.
        raw_stateless = f"""        tcp flags & (fin|syn|rst|psh|ack|urg) == 0 counter drop comment "drop_tcp_null{suffix}"
        tcp flags & (fin|syn) == (fin|syn) counter drop comment "drop_tcp_synfin{suffix}"
        tcp flags & (syn|rst) == (syn|rst) counter drop comment "drop_tcp_synrst{suffix}"
        tcp flags & (fin|urg|psh) == (fin|urg|psh) counter drop comment "drop_tcp_xmas{suffix}"
        tcp flags & rst == rst add @flood_rst{suffix} {{ {family} saddr limit rate over 20/second burst 40 packets }} counter drop comment "drop_rst{suffix}"
        tcp flags & (fin|syn|rst|ack) == fin add @flood_tcp_fin{suffix} {{ {family} saddr limit rate over 200/second burst 400 packets }} counter drop comment "drop_tcp_fin{suffix}"
        udp sport 53 add @flood_dns_amp{suffix} {{ {family} saddr limit rate over 40/second burst 60 packets }} counter drop comment "drop_dns_amp{suffix}"
        udp sport 53 limit rate over 200/second burst 300 packets counter drop comment "drop_dns_amp_agg{suffix}"
        udp dport 53 add @flood_dns_qry{suffix} {{ {family} saddr limit rate over 60/second burst 100 packets }} counter drop comment "drop_dns_qry{suffix}"
        udp sport 123 add @flood_ntp_amp{suffix} {{ {family} saddr limit rate over 40/second burst 60 packets }} counter drop comment "drop_ntp_amp{suffix}"
        udp sport 123 limit rate over 100/second burst 150 packets counter drop comment "drop_ntp_amp_agg{suffix}"
        udp sport != {{ 53, 123 }} udp dport != {{ 53, 9000-9002 }} limit rate over 500/second burst 750 packets counter drop comment "drop_udp_agg{suffix}"
        udp sport != {{ 53, 123 }} udp dport != 53 add @flood_udp{suffix} {{ {family} saddr limit rate over 100/second burst 200 packets }} counter drop comment "drop_udp{suffix}"
        {icmp} type echo-request limit rate over 200/second burst 300 packets counter drop comment "drop_icmp_agg{suffix}"
        {icmp} type echo-request add @flood_icmp{suffix} {{ {family} saddr limit rate over 20/second burst 40 packets }} counter drop comment "drop_icmp{suffix}"
        {icmp} type != {{ {icmp_types} }} counter drop comment "drop_icmp_other{suffix}"
"""
        if not enforce:
            raw_stateless = raw_stateless.replace("counter drop ", "counter ")
        raw_family_body.append(raw_stateless)
        raw_body = "".join(raw_family_body)
        if vip6:
            raw_chain = f"raw_{family}"
            raw_ingress_rules.append(f"        {family} daddr {vip} jump {raw_chain}\n")
            helper_chains.append(f"    chain {raw_chain} {{\n{raw_body}    }}\n")
            if synproxy_block:
                prot_chain = f"protect_{family}"
                filter_ingress_rules.append(f"        {family} daddr {vip} jump {prot_chain}\n")
                helper_chains.append(f"    chain {prot_chain} {{\n{synproxy_block}    }}\n")
        else:
            raw_ingress_rules.append(
                f"        meta nfproto != ipv4 accept\n"
                f"        {family} daddr != {vip} accept\n"
                f"{raw_body}"
            )
            if synproxy_block:
                filter_ingress_rules.append(
                    f"        meta nfproto != ipv4 accept\n"
                    f"        {family} daddr != {vip} accept\n"
                    f"{synproxy_block}"
                )

    raw_output_chain = (
        "    chain raw_output {\n"
        "        type filter hook output priority raw; policy accept;\n"
        + "".join(raw_output_rules)
        + "    }\n"
        if raw_output_rules
        else ""
    )
    pre_defrag_fast_exit = (
        f'        iifname != "{outside_if}" accept\n'
        f'        ip frag-off & 0x3fff == 0 accept\n'
    )
    prerouting_body = (
        "".join(raw_inside_rules)
        + f'        iifname != "{outside_if}" accept\n'
        + "".join(raw_ingress_rules)
    )
    protect_body = (
        f'        iifname != "{outside_if}" accept\n'
        + "".join(filter_ingress_rules)
        if filter_ingress_rules
        else ""
    )
    return (
        "table inet lapis_bench {\n"
        + "\n".join(sets)
        + "\n\n"
        + "".join(helper_chains)
        + "    chain pre_defrag {\n"
        "        type filter hook prerouting priority -450; policy accept;\n"
        + pre_defrag_fast_exit
        + "".join(pre_defrag_rules)
        + "    }\n"
        "    chain prerouting {\n"
        "        type filter hook prerouting priority raw; policy accept;\n"
        + prerouting_body
        + "    }\n"
        + raw_output_chain
        + f"    chain protect_tuned {{\n"
        f"        type filter hook {hook} priority filter; policy accept;\n"
        + protect_body
        + "    }\n}\n"
    )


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


def render_node2_raw_notrack_ruleset(outside_if, inside_if=None,
                                     vip_v4_prefix="198.18.20.0/24",
                                     vip_v6_prefix="2001:2:0:20::/64",
                                     topology="inline"):
    """Render VIP-scoped `inet lapis_node2_raw` notrack table matching setup_testbed_v2.sh (Audit C3)."""
    if not outside_if or not IFACE_RE.fullmatch(outside_if):
        raise ValueError("invalid outside interface name")
    if topology == "inline" and (not inside_if or not IFACE_RE.fullmatch(inside_if)):
        raise ValueError("invalid inside interface name")
    v4_net = str(ipaddress.IPv4Network(vip_v4_prefix, strict=False))
    v6_net = str(ipaddress.IPv6Network(vip_v6_prefix, strict=False))
    if topology == "host":
        return (
            "table inet lapis_node2_raw {\n"
            "\tchain prerouting {\n"
            "\t\ttype filter hook prerouting priority raw; policy accept;\n"
            f'\t\tiifname "{outside_if}" ip daddr {{ {v4_net} }} notrack\n'
            f'\t\tiifname "{outside_if}" ip6 daddr {{ {v6_net} }} notrack\n'
            "\t}\n"
            "\tchain output {\n"
            "\t\ttype filter hook output priority raw; policy accept;\n"
            f'\t\toifname "{outside_if}" ip saddr {{ {v4_net} }} notrack\n'
            f'\t\toifname "{outside_if}" ip6 saddr {{ {v6_net} }} notrack\n'
            "\t}\n"
            "}\n"
        )
    return (
        "table inet lapis_node2_raw {\n"
        "\tchain prerouting {\n"
        "\t\ttype filter hook prerouting priority raw; policy accept;\n"
        f'\t\tiifname "{outside_if}" ip daddr {{ {v4_net} }} notrack\n'
        f'\t\tiifname "{outside_if}" ip6 daddr {{ {v6_net} }} notrack\n'
        f'\t\tiifname "{inside_if}" ip saddr {{ {v4_net} }} notrack\n'
        f'\t\tiifname "{inside_if}" ip6 saddr {{ {v6_net} }} notrack\n'
        "\t}\n"
        "}\n"
    )


def ensure_node2_raw_notrack(runner, outside_if, inside_if=None, *,
                             vip_v4_prefix="198.18.20.0/24",
                             vip_v6_prefix="2001:2:0:20::/64",
                             topology="inline") -> bool:
    """Self-heal `inet lapis_node2_raw` if missing (e.g. after SIGKILL mid-nftables-tuned; Audit AUD-V6-02)."""
    if not outside_if or not IFACE_RE.fullmatch(outside_if):
        return False
    if topology == "inline" and (not inside_if or not IFACE_RE.fullmatch(inside_if)):
        return False
    chk = runner.run(["sudo", "-n", "nft", "list", "table", "inet", "lapis_node2_raw"], timeout=5)
    if chk.returncode == 0 and (chk.stdout or "").strip():
        return False
    ruleset = render_node2_raw_notrack_ruleset(
        outside_if, inside_if, vip_v4_prefix=vip_v4_prefix, vip_v6_prefix=vip_v6_prefix, topology=topology,
    )
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile("w", prefix="lapis_node2_raw_", suffix=".nft",
                                         encoding="utf-8", delete=False) as tf:
            tf.write(ruleset)
            tmp_path = Path(tf.name)
        res = runner.run(["sudo", "-n", "nft", "-f", str(tmp_path)], timeout=10)
        return res.returncode == 0
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def _flush_lab_conntrack(runner) -> None:
    """Scope conntrack cleanup strictly to RFC 2544 / RFC 5180 / RFC 6598 lab prefixes (never flush OOB/Tailscale!)."""
    ct_bin = _which_bin("conntrack")
    if not ct_bin:
        return
    for ct_cmd in (
        ["sudo", "-n", ct_bin, "-D", "-d", "198.18.0.0/15"],
        ["sudo", "-n", ct_bin, "-D", "-s", "198.18.0.0/15"],
        ["sudo", "-n", ct_bin, "-D", "-s", "100.64.24.0/24"],
        ["sudo", "-n", ct_bin, "-f", "ipv6", "-D", "-d", "2001:2::/48"],
        ["sudo", "-n", ct_bin, "-f", "ipv6", "-D", "-s", "2001:2::/48"],
    ):
        runner.run(ct_cmd, timeout=5)


class NftablesBase(ComparatorBase):
    """Shared config materialization, load, and teardown for nftables baselines."""

    public = True
    capabilities = {"inline": True, "host": True, "ipv4": True, "ipv6": True}
    tuned = False

    def write_configs(self, ctx: ComparatorContext) -> dict:
        cfg_path = ctx.work_dir / "lapis_bench.nft"
        renderer = render_nftables_tuned_ruleset if self.tuned else render_nftables_ruleset
        cfg_path.write_text(renderer(
            ctx.outside_if, ctx.inside_if, ctx.protected_ip, hook=ctx.hook,
            protected_ip6=ctx.vip6, enforce=ctx.enforce,
        ))
        return {"ruleset": cfg_path}

    def start(self, ctx: ComparatorContext) -> None:
        nft_file = ctx.files.get("ruleset", ctx.work_dir / "lapis_bench.nft")
        res = ctx.runner.run(["sudo", "-n", "nft", "-f", str(nft_file)], timeout=15)
        if not ctx.dry_run and res.returncode != 0:
            raise RuntimeError(f"nft -f failed: {res.stderr.strip()}")
        ctx.nft_loaded = True

    def stop(self, ctx: ComparatorContext) -> None:
        if ctx.nft_loaded:
            if not ctx.dry_run:
                save(ctx.work_dir / "nft-stats.json", ctx.deps.read_nft_counters("lapis_bench"))
            ctx.runner.run(["sudo", "-n", "nft", "delete", "table", "inet", "lapis_bench"], timeout=15)
        if ctx.saved_node2_raw and not ctx.dry_run:
            raw_restore = ctx.work_dir / "restore_node2_raw.nft"
            raw_restore.write_text(ctx.saved_node2_raw, encoding="utf-8")
            ctx.runner.run(["sudo", "-n", "nft", "-f", str(raw_restore)], timeout=10)
        if ctx.saved_sysctls and not ctx.dry_run:
            for key, old_val in ctx.saved_sysctls.items():
                ctx.runner.run(["sudo", "-n", "sysctl", "-qw", f"{key}={old_val}"], timeout=5)
            _flush_lab_conntrack(ctx.runner)


class NftablesComparator(NftablesBase):
    """Stateless VIP-scoped prerouting-raw nftables baseline."""

    name = "nftables"
    tuned = False


class NftablesTunedComparator(NftablesBase):
    """Enterprise-tuned nftables baseline with RFC 4987 SYNPROXY and aggregate DoS limits."""

    name = "nftables-tuned"
    tuned = True

    def start(self, ctx: ComparatorContext) -> None:
        if ctx.enforce and not ctx.dry_run:
            # SYNPROXY requires conntrack on TCP ACK/established packets; suspend symmetric
            # lab notrack (`lapis_node2_raw`) for this run and restore it on teardown.
            raw_dump = ctx.runner.run(["sudo", "-n", "nft", "list", "table", "inet", "lapis_node2_raw"], timeout=5)
            if raw_dump.returncode == 0 and (raw_dump.stdout or "").strip():
                ctx.saved_node2_raw = raw_dump.stdout
                ctx.runner.run(["sudo", "-n", "nft", "delete", "table", "inet", "lapis_node2_raw"], timeout=5)
            if not Path("/proc/sys/net/netfilter/nf_conntrack_tcp_loose").exists():
                ctx.runner.run(["sudo", "-n", "modprobe", "-q", "nf_conntrack"], timeout=5)
            # COMP-AUD-04: Because nginx (node3) initiates FIN on HTTP/1.1 Connection: close,
            # node1 enters CLOSED immediately (0s client TIME_WAIT) and can reuse ephemeral
            # ports while node2 conntrack still holds TIME_WAIT, causing nf_synproxy_core
            # cookie_invalid drops when SYN is notracked. Shorten conntrack close/TIME_WAIT
            # timeouts (restored on teardown) so backend TCP enforces TIME_WAIT cleanly.
            for key, wanted in (
                ("net.ipv4.tcp_syncookies", "1"),
                ("net.ipv4.tcp_timestamps", "1"),
                ("net.netfilter.nf_conntrack_tcp_loose", "0"),
                ("net.netfilter.nf_conntrack_tcp_timeout_time_wait", "1"),
                ("net.netfilter.nf_conntrack_tcp_timeout_close", "1"),
                ("net.netfilter.nf_conntrack_tcp_timeout_fin_wait", "5"),
            ):
                cur = ctx.runner.run(["sysctl", "-n", key], timeout=5)
                if cur.returncode == 0 and (cur.stdout or "").strip():
                    ctx.saved_sysctls[key] = cur.stdout.strip()
                ctx.runner.run(["sudo", "-n", "sysctl", "-qw", f"{key}={wanted}"], timeout=5)
            _flush_lab_conntrack(ctx.runner)
        super().start(ctx)

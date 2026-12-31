#!/usr/bin/env python3
"""Shared NFQ/AF_PACKET IPS base class and IDS/NFQ rendering and queue helpers."""
from __future__ import annotations

from abc import abstractmethod
import ipaddress
import os
from pathlib import Path
import subprocess
import time

from .base import (
    BENCH_VIP_V4,
    IFACE_RE,
    ComparatorBase,
    ComparatorContext,
    _popen_runner,
    _protected_ipv6,
    _read_stderr_tail,
    _validate_hook,
    save,
    stop_managed_proc,
)


def _cidr_24_for_ip(ip_str, default="192.168.20.0/24"):
    try:
        addr = ipaddress.IPv4Address(ip_str)
        return str(ipaddress.IPv4Network(f"{addr}/24", strict=False))
    except ValueError:
        return default


def render_nfq_queue_ruleset(outside_if, queue_num=0, hook="forward", protected_ip=None,
                             queue_count=2, fail_open=False, *, protected_ip6=None, inside_if=None):
    """Queue both legs of VIP flows and bypass conntrack in the benchmark namespace."""
    _validate_hook(hook)
    if not IFACE_RE.fullmatch(outside_if) or (inside_if and not IFACE_RE.fullmatch(inside_if)):
        raise ValueError("invalid interface name")
    q_start = int(queue_num)
    q_cnt = max(1, int(queue_count))
    q_end = q_start + q_cnt - 1
    if not 0 <= q_start <= q_end <= 65535:
        raise ValueError("queue_num range must be 0..65535")
    # AUD-NFQ-SYMHASH: Use symmetric L3+L4 symhash across multi-queue NFQ workers so multi-flow
    # traffic between the same IP pair utilizes all queues while preserving bidirectional stream
    # affinity across ingress/reply NICs (unlike L3-only `queue num a-b` or CPU-modulo `fanout`).
    if q_cnt == 1:
        q_expr = f'counter queue num {q_start}{" bypass" if fail_open else ""} comment "nfq_enqueue"'
    else:
        flags_part = " flags bypass" if fail_open else ""
        offset_part = f" offset {q_start}" if q_start else ""
        q_expr = f'counter queue{flags_part} to symhash mod {q_cnt}{offset_part} comment "nfq_enqueue"'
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


def _render_ids_rules(protected_ip, protected_ip6, *, engine="suricata", tuned=False, enforce=True):
    # Use `dsize:<65535;` on stateless UDP and IPv6 fragment rules so Suricata 7/8 and Snort 3 evaluate every
    # packet including 0-byte payloads (0 IP-only rules) across BOTH IPv4 and IPv6. Use `+` mask on
    # RST/SYN+FIN/SYN+RST/XMAS so RST|ACK and ECN/CWR combinations are not evaded.
    protected_ip = str(ipaddress.IPv4Address(protected_ip))
    dst = f"[{protected_ip},{protected_ip6}]" if protected_ip6 else protected_ip
    act = "drop" if enforce else "alert"
    udp_sport_excl = "![53,123]" if tuned else "!53"
    rules = f"""# LAPIS benchmark baseline IPS rules{" (tuned: by_src + scoped by_dst aggregate + NTP)" if tuned else ""}{"" if enforce else " [observe/alert-only RFC 2544]"}
{act} tcp any any -> {dst} any (msg:"LAPIS_BENCH TCP SYN flood"; flags:S,12; detection_filter:track by_src, count 50, seconds 1; sid:9100001; rev:1;)
{act} udp any {udp_sport_excl} -> {dst} !53 (msg:"LAPIS_BENCH UDP flood"; dsize:<65535; detection_filter:track by_src, count 100, seconds 1; sid:9100002; rev:1;)
{act} udp any any -> {dst} 53 (msg:"LAPIS_BENCH DNS query flood"; dsize:<65535; detection_filter:track by_src, count 60, seconds 1; sid:9100021; rev:1;)
{act} udp any 53 -> {dst} any (msg:"LAPIS_BENCH DNS amplification burst"; dsize:<65535; detection_filter:track by_src, count 40, seconds 1; sid:9100003; rev:1;)
{act} icmp any any -> {protected_ip} any (msg:"LAPIS_BENCH ICMP flood"; itype:8; detection_filter:track by_src, count 20, seconds 1; sid:9100004; rev:1;)
{act} tcp any any -> {dst} any (msg:"LAPIS_BENCH TCP RST flood"; flags:R+; detection_filter:track by_src, count 20, seconds 1; sid:9100005; rev:1;)
{act} tcp any any -> {dst} any (msg:"LAPIS_BENCH TCP ACK flood"; flags:A,12; flow:not_established; dsize:0; detection_filter:track by_src, count 200, seconds 1; sid:9100006; rev:1;)
{act} tcp any any -> {dst} any (msg:"LAPIS_BENCH TCP FIN flood"; flags:F,12; detection_filter:track by_src, count 200, seconds 1; sid:9100022; rev:1;)
{act} tcp any any -> {dst} any (msg:"LAPIS_BENCH TCP SYN FIN"; flags:SF+; sid:9100007; rev:1;)
{act} tcp any any -> {dst} any (msg:"LAPIS_BENCH TCP NULL"; flags:0; sid:9100010; rev:1;)
{act} tcp any any -> {dst} any (msg:"LAPIS_BENCH TCP SYN RST"; flags:SR+; sid:9100011; rev:1;)
{act} tcp any any -> {dst} any (msg:"LAPIS_BENCH TCP XMAS"; flags:FPU+; sid:9100012; rev:1;)
{act} ip any any -> {protected_ip} any (msg:"LAPIS_BENCH IP fragment flood"; fragbits:M; detection_filter:track by_src, count 40, seconds 1; sid:9100008; rev:1;)
{act} ip any any -> {protected_ip} any (msg:"LAPIS_BENCH IP non-initial fragment flood"; fragoffset:>0; detection_filter:track by_src, count 40, seconds 1; sid:9100023; rev:1;)
"""
    if protected_ip6:
        icmp_proto = "icmpv6" if engine == "suricata" else "icmp"
        rules += f'{act} {icmp_proto} any any -> {protected_ip6} any (msg:"LAPIS_BENCH ICMPv6 echo flood"; itype:128; detection_filter:track by_src, count 20, seconds 1; sid:9100009; rev:1;)\n'
        # COMP-AUD-02: Snort 3 decodes IPv6 FragHdr (44) to inner L4 so ip_proto:44 never fires;
        # fragoffset:>0 matches non-initial IPv6 fragments empirically in Snort 3.13.
        v6_frag_match = "fragoffset:>0;" if engine == "snort3" else "ip_proto:44; dsize:<65535;"
        rules += (f'{act} ip any any -> {protected_ip6} any '
                  f'(msg:"LAPIS_BENCH IPv6 fragment limit"; {v6_frag_match} '
                  'detection_filter:track by_src, count 40, seconds 1; sid:9100013; rev:1;)\n')
    if engine == "suricata":
        # AUD-S42-SURI-DECODE: Enable Suricata built-in fragment/IPv6 extension-header decode-event
        # rules in IPS mode (parity with /etc/suricata/rules/decoder-events.rules converted alert->drop)
        # so Suricata is evaluated fairly on malformed fragments (S4.2) and IPv6 torture (S5.2).
        rules += (
            f'{act} pkthdr any any -> any any (msg:"LAPIS_BENCH IPv4 frag too large"; decode-event:ipv4.frag_pkt_too_large; sid:9100031; rev:1;)\n'
            f'{act} pkthdr any any -> any any (msg:"LAPIS_BENCH IPv4 frag overlap"; decode-event:ipv4.frag_overlap; sid:9100032; rev:1;)\n'
            f'{act} pkthdr any any -> any any (msg:"LAPIS_BENCH IPv6 frag too large"; decode-event:ipv6.frag_pkt_too_large; sid:9100033; rev:1;)\n'
            f'{act} pkthdr any any -> any any (msg:"LAPIS_BENCH IPv6 frag overlap"; decode-event:ipv6.frag_overlap; sid:9100034; rev:1;)\n'
            f'{act} pkthdr any any -> any any (msg:"LAPIS_BENCH IPv6 frag invalid len"; decode-event:ipv6.frag_invalid_length; sid:9100035; rev:1;)\n'
            f'{act} pkthdr any any -> any any (msg:"LAPIS_BENCH IPv6 useless frag hdr"; decode-event:ipv6.exthdr_useless_fh; sid:9100036; rev:1;)\n'
            f'{act} ipv6 any any -> any any (msg:"LAPIS_BENCH IPv6 frag reserved nonzero"; decode-event:ipv6.fh_non_zero_reserved_field; sid:9100037; rev:1;)\n'
            f'{act} ipv6 any any -> any any (msg:"LAPIS_BENCH IPv6 RH type 0"; decode-event:ipv6.rh_type_0; sid:9100038; rev:1;)\n'
            f'{act} pkthdr any any -> any any (msg:"LAPIS_BENCH IPv6 dup frag hdr"; decode-event:ipv6.exthdr_dupl_fh; sid:9100039; rev:1;)\n'
            f'{act} pkthdr any any -> any any (msg:"LAPIS_BENCH IPv6 dup routing hdr"; decode-event:ipv6.exthdr_dupl_rh; sid:9100040; rev:1;)\n'
            f'{act} pkthdr any any -> any any (msg:"LAPIS_BENCH IPv6 dup hbh hdr"; decode-event:ipv6.exthdr_dupl_hh; sid:9100041; rev:1;)\n'
            f'{act} pkthdr any any -> any any (msg:"LAPIS_BENCH IPv6 dup dstopt hdr"; decode-event:ipv6.exthdr_dupl_dh; sid:9100042; rev:1;)\n'
            f'{act} pkthdr any any -> any any (msg:"LAPIS_BENCH IPv6 trunc exthdr"; decode-event:ipv6.trunc_exthdr; sid:9100043; rev:1;)\n'
        )
    elif engine == "snort3":
        # AUD-S52-SNORT3-DECODE: Symmetric parity with Suricata decode-event rules; enable only
        # targeted Snort 3 builtin IPv6/fragment decoder (gid:116) and stream_ip (gid:123) rules
        # while keeping enable_builtin_rules=false so unrelated noisy builtin rules stay off.
        rules += (
            f"{act} ( gid:116; sid:461; )\n"
            f"{act} ( gid:116; sid:456; )\n"
            f"{act} ( gid:116; sid:272; )\n"
            f"{act} ( gid:116; sid:282; )\n"
            f"{act} ( gid:116; sid:283; )\n"
            f"{act} ( gid:116; sid:292; )\n"
            f"{act} ( gid:116; sid:296; )\n"
            f"{act} ( gid:116; sid:458; )\n"
            f"{act} ( gid:116; sid:459; )\n"
            f"{act} ( gid:116; sid:407; )\n"
            f"{act} ( gid:123; sid:5; )\n"
            f"{act} ( gid:123; sid:7; )\n"
            f"{act} ( gid:123; sid:8; )\n"
            f"{act} ( gid:123; sid:13; )\n"
        )
    if tuned:
        # COMP-AUD-03: Omit by_dst TCP SYN (self-DoS on benign VIP connections without SYNPROXY)
        # and exclude benign UDP service ports (53, 9000-9002) from by_dst UDP aggregate limit.
        rules += (
            f'{act} udp any 123 -> {dst} any (msg:"LAPIS_BENCH NTP amplification burst"; dsize:<65535; detection_filter:track by_src, count 40, seconds 1; sid:9100014; rev:1;)\n'
            f'{act} udp any ![53,123] -> {dst} ![53,9000:9002] (msg:"LAPIS_BENCH UDP flood aggregate"; dsize:<65535; detection_filter:track by_dst, count 500, seconds 1; sid:9100016; rev:1;)\n'
            f'{act} udp any 53 -> {dst} any (msg:"LAPIS_BENCH DNS amp aggregate"; dsize:<65535; detection_filter:track by_dst, count 200, seconds 1; sid:9100017; rev:1;)\n'
            f'{act} udp any 123 -> {dst} any (msg:"LAPIS_BENCH NTP amp aggregate"; dsize:<65535; detection_filter:track by_dst, count 100, seconds 1; sid:9100018; rev:1;)\n'
            f'{act} icmp any any -> {protected_ip} any (msg:"LAPIS_BENCH ICMP flood aggregate"; itype:8; detection_filter:track by_dst, count 200, seconds 1; sid:9100019; rev:1;)\n'
            f'{act} ip any any -> {protected_ip} any (msg:"LAPIS_BENCH IP fragment aggregate"; fragbits:M; detection_filter:track by_dst, count 400, seconds 1; sid:9100024; rev:1;)\n'
            f'{act} ip any any -> {protected_ip} any (msg:"LAPIS_BENCH IP non-initial fragment aggregate"; fragoffset:>0; detection_filter:track by_dst, count 400, seconds 1; sid:9100025; rev:1;)\n'
        )
        if protected_ip6:
            icmp_proto = "icmpv6" if engine == "suricata" else "icmp"
            v6_frag_match = "fragoffset:>0;" if engine == "snort3" else "ip_proto:44; dsize:<65535;"
            rules += f'{act} {icmp_proto} any any -> {protected_ip6} any (msg:"LAPIS_BENCH ICMPv6 flood aggregate"; itype:128; detection_filter:track by_dst, count 200, seconds 1; sid:9100020; rev:1;)\n'
            rules += f'{act} ip any any -> {protected_ip6} any (msg:"LAPIS_BENCH IPv6 fragment aggregate"; {v6_frag_match} detection_filter:track by_dst, count 400, seconds 1; sid:9100026; rev:1;)\n'
    return rules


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


def detect_nic_rx_queues(iface):
    if not IFACE_RE.fullmatch(iface):
        raise ValueError("invalid interface name")
    queues = len(list((Path("/sys/class/net") / iface / "queues").glob("rx-*")))
    cpus = len(os.sched_getaffinity(0))
    return max(1, min(queues, cpus))


def resolve_nfq_queue_count(iface, nfq_queues="auto"):
    """Resolve NFQ queue count from a hardware profile spec (positive int or 'auto')."""
    if nfq_queues is not None and nfq_queues != "auto":
        if isinstance(nfq_queues, bool):
            raise ValueError("nfq_queues must be a positive integer or 'auto'")
        count = int(nfq_queues)
        if count < 1:
            raise ValueError("nfq_queues must be positive")
        return count
    return detect_nic_rx_queues(iface)


class NfqIpsComparator(ComparatorBase):
    """Shared inline NFQ/AF_PACKET IPS lifecycle for Suricata and Snort 2/3 baselines."""

    base_engine: str
    tuned: bool = False
    default_queues: int = 2

    def _write_nfq_ruleset(self, ctx: ComparatorContext, *, queue_count: int, protected_ip6: str | None) -> Path | None:
        if ctx.ips_mode != "nfq":
            return None
        nfq_path = ctx.work_dir / "lapis_nfq.nft"
        nfq_path.write_text(render_nfq_queue_ruleset(
            ctx.outside_if, ctx.queue_num, hook=ctx.hook, protected_ip=ctx.protected_ip,
            queue_count=queue_count, fail_open=ctx.fail_open, protected_ip6=protected_ip6,
            inside_if=ctx.inside_if,
        ))
        return nfq_path

    @abstractmethod
    def _build_command(self, ctx: ComparatorContext, tools: dict) -> list[str]:
        """Validate binary availability and return the engine launch command."""

    def start(self, ctx: ComparatorContext) -> None:
        tools = ctx.deps.detect_tools()
        cmd = self._build_command(ctx, tools)
        stderr_path = ctx.work_dir / f"{self.base_engine}-stderr.txt"
        stdout_path = (ctx.work_dir / "snort3-stdout.txt") if self.base_engine == "snort3" else None
        if ctx.duration_s is not None and not ctx.dry_run:
            cmd = [*cmd[:2], "/usr/bin/timeout", "-s", "TERM", str(max(1, int(round(ctx.duration_s)))), *cmd[2:]]
        proc = _popen_runner(ctx.runner, cmd, stderr_path=stderr_path, stdout_path=stdout_path)
        ctx.proc = proc
        if not ctx.dry_run and proc is not None:
            if ctx.ips_mode == "nfq":
                expected = set(range(ctx.queue_num, ctx.queue_num + ctx.eff_qcount))
                deadline = time.monotonic() + 10.0
                while True:
                    if proc.poll() is not None:
                        tail = _read_stderr_tail(stderr_path)
                        raise RuntimeError(f"{ctx.engine} exited prematurely with code {proc.returncode}: {tail}")
                    bound = {q["queue_num"] for q in read_nfnetlink_queue_stats()["queues"]}
                    if expected <= bound:
                        break
                    if time.monotonic() >= deadline:
                        raise RuntimeError(f"{ctx.engine}: unbound NFQ queues {sorted(expected - bound)}")
                    time.sleep(0.1)
            else:
                time.sleep(0.5)
                if proc.poll() is not None:
                    raise RuntimeError(f"{ctx.engine} exited prematurely: {_read_stderr_tail(stderr_path)}")
        if ctx.ips_mode == "nfq":
            nfq_file = ctx.files.get("nfq_nft", ctx.work_dir / "lapis_nfq.nft")
            res = ctx.runner.run(["sudo", "-n", "nft", "-f", str(nfq_file)], timeout=15)
            if not ctx.dry_run and res.returncode != 0:
                raise RuntimeError(f"nft -f (nfq) failed: {res.stderr.strip()}")
            ctx.nfq_loaded = True

    def stop(self, ctx: ComparatorContext) -> None:
        if ctx.nfq_loaded:
            if not ctx.dry_run:
                nfq_snap = read_nfnetlink_queue_stats()
                nfq_nft = ctx.deps.read_nft_counters("lapis_nfq")
                enq = (nfq_nft.get("by_comment") or {}).get("nfq_enqueue") or {}
                nfq_snap["nfq_policy"] = "fail-open" if ctx.fail_open else "fail-closed"
                nfq_snap["configured_queues"] = ctx.eff_qcount
                nfq_snap["nft_enqueue_packets"] = enq.get("packets", 0)
                nfq_snap["nft_enqueue_bytes"] = enq.get("bytes", 0)
                save(ctx.work_dir / "nfq-stats.json", nfq_snap)
            ctx.runner.run(["sudo", "-n", "nft", "delete", "table", "inet", "lapis_nfq"], timeout=15)
        stop_managed_proc(ctx)
        if not ctx.dry_run:
            ctx.runner.run(["sudo", "-n", "chmod", "-R", "a+rX", str(ctx.work_dir)], timeout=10)

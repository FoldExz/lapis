#!/usr/bin/env python3
"""Suricata inline IPS baseline comparators and stats log helpers."""
from __future__ import annotations

from pathlib import Path

from .base import IFACE_RE, ComparatorContext
from .nfq import NfqIpsComparator, _render_ids_rules


def render_suricata_yaml(rules_path, log_dir, outside_if, inside_if, ips_mode="nfq", queue_num=0,
                         queue_count=2, fail_open=False, *, tuned=False, enforce=True):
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

    runmode_line = "runmode: workers\n" if ips_mode == "nfq" else ""
    high_cap = tuned or not enforce
    flow_memcap = "512mb" if high_cap else "256mb"
    flow_hash = 262144 if high_cap else 131072
    flow_prealloc = 65536 if high_cap else 32768
    defrag_memcap = "128mb" if high_cap else "64mb"
    host_memcap = "128mb" if high_cap else "64mb"
    stream_memcap = "256mb" if high_cap else "128mb"
    thresh_memcap = "64mb" if high_cap else "32mb"
    exc_policy = "ignore"
    midstream = "true" if not enforce else "false"
    max_pending = 2048 if tuned else 1024
    udp_new_to = 5 if high_cap else 15
    udp_emerg_to = 2 if high_cap else 5
    return f"""%YAML 1.1
---
default-log-dir: {log_dir}
{runmode_line}# Suricata 7/8 multiplies max-pending-packets by four for the NFQ queue.
max-pending-packets: {max_pending}
exception-policy: {exc_policy}
stats:
  enabled: yes
  interval: 5
outputs:
  - fast:
      enabled: no
      filename: fast.log
      append: yes
  - stats:
      enabled: yes
      filename: stats.log
      append: no
default-rule-path: {Path(rules_path).parent}
rule-files:
  - {Path(rules_path).name}
{capture_block}
flow:
  memcap: {flow_memcap}
  hash-size: {flow_hash}
  prealloc: {flow_prealloc}
flow-timeouts:
  udp:
    new: {udp_new_to}
    established: 60
    emergency-new: {udp_emerg_to}
    emergency-established: 10
defrag:
  memcap: {defrag_memcap}
detect:
  thresholds:
    memcap: {thresh_memcap}
    # AUD-SURI-HASH: Prime hash-size avoids Suricata 8 little-endian IPv4 /16 power-of-2
    # modulo bucket collapse (addr_data32[0] % 16384 == 0x13C6 for all 198.19.*.* sources).
    hash-size: 65537
stream:
  memcap: {stream_memcap}
  inline: yes
  drop-invalid: no
  checksum-validation: no
  midstream: {midstream}
host:
  memcap: {host_memcap}
  hash-size: 65537
  prealloc: 16384
"""


def _parse_suricata_stats_log(stats_path):
    """Extract final counter values from Suricata stats.log."""
    p = Path(stats_path)
    if not p.is_file():
        return {}
    keys = (
        "capture.kernel_packets", "capture.kernel_drops",
        "ips.accepted", "ips.blocked", "ips.dropped", "ips.rejected",
        "ips.drop_reason.rules", "ips.drop_reason.flow_drop",
        "ips.drop_reason.flow_memcap", "ips.drop_reason.stream_midstream",
        "ips.drop_reason.stream_error", "ips.drop_reason.applayer_error",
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


class SuricataComparator(NfqIpsComparator):
    """Suricata inline IPS comparator."""

    name = "suricata"
    base_engine = "suricata"
    public = True
    capabilities = {"inline": True, "host": True, "ipv4": True, "ipv6": True}
    tuned = False
    default_queues = 2

    def write_configs(self, ctx: ComparatorContext) -> dict:
        vip6 = ctx.vip6
        rules = ctx.work_dir / "lapis_bench.rules"
        rules.write_text(_render_ids_rules(ctx.protected_ip, vip6, tuned=self.tuned, enforce=ctx.enforce))
        yaml_path = ctx.work_dir / "suricata.yaml"
        yaml_path.write_text(render_suricata_yaml(
            rules, ctx.work_dir, ctx.outside_if, ctx.inside_if, ctx.ips_mode, ctx.queue_num,
            queue_count=ctx.eff_qcount, fail_open=ctx.fail_open, tuned=self.tuned, enforce=ctx.enforce,
        ))
        nfq_path = self._write_nfq_ruleset(ctx, queue_count=ctx.eff_qcount, protected_ip6=vip6)
        return {"rules": rules, "yaml": yaml_path, "nfq_nft": nfq_path}

    def _build_command(self, ctx: ComparatorContext, tools: dict) -> list[str]:
        if not ctx.dry_run and not tools["suricata"]["installed"]:
            raise RuntimeError("suricata is not installed on this host")
        bin_path = tools["suricata"]["path"] or "suricata"
        cmd = ["sudo", "-n", bin_path, "-c", str(ctx.files.get("yaml", ctx.work_dir / "suricata.yaml")), "-l", str(ctx.work_dir)]
        if ctx.ips_mode == "nfq":
            for q in range(int(ctx.queue_num), int(ctx.queue_num) + ctx.eff_qcount):
                cmd += ["-q", str(q)]
        else:
            cmd += ["--af-packet"]
        return cmd


class SuricataTunedComparator(SuricataComparator):
    """Enterprise-tuned Suricata inline IPS comparator."""

    name = "suricata-tuned"
    tuned = True

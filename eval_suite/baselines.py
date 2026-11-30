#!/usr/bin/env python3
"""Config/rule generators and lifecycle managers for inline & host comparative baselines (nftables, Suricata, Snort 2/3)."""
from contextlib import contextmanager
import ipaddress
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

_COMMON_DIR = str(Path(__file__).resolve().parents[1] / "testbed" / "common")
if _COMMON_DIR not in sys.path:
    sys.path.insert(0, _COMMON_DIR)
from labutil import read_proc_tree_stats, save  # noqa: E402

IFACE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}")
SNORT_VER_RE = re.compile(r"Version\s+(\d+)\.")
SEARCH_PATH = "/usr/local/snort/bin:/usr/sbin:/sbin:/usr/local/bin:/usr/bin:/bin"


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
        local_xdp = Path(__file__).resolve().parents[1] / "tools" / "xdp-tools" / "xdp-filter" / "xdp-filter"
        if local_xdp.is_file():
            xdp_path = str(local_xdp)
    out["xdp-filter"] = {"installed": bool(xdp_path), "path": xdp_path}

    ebpf_fw_path = _which_bin("ebpf_firewall_userspace")
    if not ebpf_fw_path:
        local_ebpf_fw = Path(__file__).resolve().parents[1] / "tools" / "ebpf_firewall" / "build" / "ebpf_firewall_userspace"
        if local_ebpf_fw.is_file():
            ebpf_fw_path = str(local_ebpf_fw)
    out["ebpf-firewall"] = {"installed": bool(ebpf_fw_path), "path": ebpf_fw_path}

    xdpfw_path = _which_bin("xdpfw")
    if not xdpfw_path:
        local_xdpfw = Path(__file__).resolve().parents[1] / "tools" / "xdp-firewall" / "build" / "loader" / "xdpfw"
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


def render_nftables_ruleset(outside_if, inside_if=None, protected_ip="192.168.20.3", hook="forward"):
    """Generate a self-contained isolated nftables table (`inet lapis_bench`) for L3/L4 flood mitigation."""
    _validate_hook(hook)
    if not IFACE_RE.fullmatch(outside_if):
        raise ValueError("invalid interface name")
    if hook == "forward" and (not inside_if or not IFACE_RE.fullmatch(inside_if)):
        raise ValueError("invalid interface name")
    estab_rule = "        ct state established,related accept\n" if hook == "input" else ""
    return f"""table inet lapis_bench {{
    set flood_syn {{ type ipv4_addr; size 65535; flags dynamic,timeout; timeout 10s; }}
    set flood_udp {{ type ipv4_addr; size 65535; flags dynamic,timeout; timeout 10s; }}
    set flood_icmp {{ type ipv4_addr; size 65535; flags dynamic,timeout; timeout 10s; }}
    set flood_dns_amp {{ type ipv4_addr; size 65535; flags dynamic,timeout; timeout 10s; }}

    chain {hook} {{
        type filter hook {hook} priority filter; policy accept;
        iifname != "{outside_if}" accept
        ip daddr != {protected_ip} accept
{estab_rule}
        # SYN flood protection: allow normal TCP handshake bursts, drop high-rate SYN floods per source
        tcp flags & (fin|syn|rst|ack) == syn add @flood_syn {{ ip saddr limit rate over 50/second burst 100 packets }} counter drop comment "drop_syn"
        # Non-SYN invalid TCP flag combinations without established state
        ct state invalid counter drop comment "drop_ct_invalid"

        # UDP flood & DNS amplification protection (keep moderate benign UDP/DNS bursts intact)
        udp sport 53 add @flood_dns_amp {{ ip saddr limit rate over 40/second burst 60 packets }} counter drop comment "drop_dns_amp"
        udp sport != 53 udp dport != 53 add @flood_udp {{ ip saddr limit rate over 100/second burst 200 packets }} counter drop comment "drop_udp"

        # ICMP echo flood protection
        icmp type echo-request add @flood_icmp {{ ip saddr limit rate over 20/second burst 40 packets }} counter drop comment "drop_icmp"
    }}
}}
"""


def render_nfq_queue_ruleset(outside_if, queue_num=0, hook="forward", protected_ip=None):
    """Generate an isolated nftables table (`inet lapis_nfq`) forwarding outside-ingress L3 packets via NFQUEUE."""
    _validate_hook(hook)
    if not IFACE_RE.fullmatch(outside_if):
        raise ValueError("invalid interface name")
    if not 0 <= int(queue_num) <= 65535:
        raise ValueError("queue_num must be 0..65535")
    daddr_match = f"ip daddr {protected_ip} " if protected_ip else ""
    return f"""table inet lapis_nfq {{
    chain {hook} {{
        type filter hook {hook} priority filter; policy accept;
        iifname "{outside_if}" {daddr_match}counter queue num {int(queue_num)} bypass comment "nfq_enqueue"
    }}
}}
"""


def render_ids_rules(protected_ip="192.168.20.3"):
    """Generate inline IPS drop rules compatible with both Suricata and Snort 3 syntax."""
    # Include `ttl:>0;` on stateless UDP rules so Suricata does not downgrade them to IP-only
    # (evaluated once per 5-tuple flow), and use `detection_filter` so every flood packet past the
    # per-source 1s rate cap is dropped cleanly rather than 1-per-N via `threshold:type threshold`.
    return f"""# LAPIS benchmark baseline IPS rules (protecting {protected_ip})
drop tcp any any -> {protected_ip} any (msg:"LAPIS_BENCH TCP SYN flood"; flags:S; detection_filter:track by_src, count 50, seconds 1; sid:9100001; rev:1;)
drop udp any any -> {protected_ip} any (msg:"LAPIS_BENCH UDP flood"; ttl:>0; detection_filter:track by_src, count 100, seconds 1; sid:9100002; rev:1;)
drop udp any 53 -> {protected_ip} any (msg:"LAPIS_BENCH DNS amplification burst"; ttl:>0; detection_filter:track by_src, count 40, seconds 1; sid:9100003; rev:1;)
drop icmp any any -> {protected_ip} any (msg:"LAPIS_BENCH ICMP flood"; itype:8; detection_filter:track by_src, count 20, seconds 1; sid:9100004; rev:1;)
"""


def render_suricata_yaml(rules_path, log_dir, outside_if, inside_if, ips_mode="nfq", queue_num=0):
    """Render minimal self-contained Suricata YAML configuration for inline NFQ or AF_PACKET IPS."""
    if ips_mode == "nfq":
        capture_block = f"""nfq:
  mode: accept
  repeat-mark: 0
  repeat-mask: 0
  fail-open: yes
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
outputs:
  - fast:
      enabled: yes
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
  midstream: false
host:
  hash-size: 4096
  prealloc: 1000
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
                      protected_ip="192.168.20.3"):
    """Render minimal self-contained Snort 3 Lua configuration for inline NFQ or AF_PACKET DAQ."""
    if ips_mode == "nfq":
        daq_block = f"""daq = {{
    modules = {{ {{ name = 'nfq', mode = 'inline', variables = {{ 'queue_maxlen=4096', 'fail_open' }} }} }},
    inputs = {{ '{int(queue_num)}' }}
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
alert_fast = {{ file = true }}
"""


def parse_nftables_table_counters(nft_obj):
    """Extract per-comment/action packet & byte totals from `nft -j list table ...` output."""
    drop_packets = 0
    drop_bytes = 0
    by_comment = {}
    items = (nft_obj or {}).get("nftables") if isinstance(nft_obj, dict) else None
    if not isinstance(items, list):
        return {"drop_packets": 0, "drop_bytes": 0, "by_comment": {}}
    for entry in items:
        rule = entry.get("rule") if isinstance(entry, dict) else None
        if not isinstance(rule, dict):
            continue
        exprs = rule.get("expr") or []
        pkt = byt = 0
        has_counter = False
        is_drop = False
        for ex in exprs:
            if isinstance(ex, dict):
                if "counter" in ex and isinstance(ex["counter"], dict):
                    pkt += int(ex["counter"].get("packets") or 0)
                    byt += int(ex["counter"].get("bytes") or 0)
                    has_counter = True
                if "drop" in ex:
                    is_drop = True
        if has_counter:
            comment = rule.get("comment") or f"handle_{rule.get('handle', 'unknown')}"
            by_comment[comment] = {"packets": pkt, "bytes": byt, "drop": is_drop}
            if is_drop:
                drop_packets += pkt
                drop_bytes += byt
    return {"drop_packets": drop_packets, "drop_bytes": drop_bytes, "by_comment": by_comment}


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


def write_baseline_configs(engine, work_dir, outside_if, inside_if=None, protected_ip="192.168.20.3",
                           ips_mode="nfq", queue_num=0, hook="forward"):
    """Materialize configuration files for the chosen baseline engine in `work_dir`."""
    _validate_hook(hook)
    d = Path(work_dir)
    d.mkdir(parents=True, exist_ok=True)
    if engine == "none":
        return {}
    if engine == "xdp-filter":
        info_path = d / "xdp_filter.info"
        info_path.write_text(f"xdp-filter baseline on {outside_if}\n")
        return {"info": info_path}
    if engine == "ebpf-firewall":
        cfg_path = d / "firewall.config"
        cfg_content = f"""dev = {outside_if}
attach_mode = native
black_ip_duration = 30
syn_threshold = 50
syn_burst_pkt = 100
syn_burst_count_per_sec = 10
syn_fixed_threshold = 50
syn_fixed_check_duration = 1
challenge_timeout = 3
ack_threshold = 200000
ack_burst_pkt = 200
ack_burst_count_per_sec = 100
ack_fixed_threshold = 2000
ack_fixed_check_duration = 15
rst_threshold = 200000
rst_burst_pkt = 20
rst_burst_count_per_sec = 10
rst_fixed_threshold = 2000
rst_fixed_check_duration = 15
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
        cfg_content = f"""interface = "{outside_if}";
update_time = 10;
filters = (
    {{
        enabled = true,
        action = 0,
        dst_ip = "{protected_ip}",
        flow_pps = 100L,
        block_time = 10,
        tcp_enabled = true
    }},
    {{
        enabled = true,
        action = 0,
        dst_ip = "{protected_ip}",
        flow_pps = 100L,
        block_time = 10,
        udp_enabled = true
    }},
    {{
        enabled = true,
        action = 0,
        dst_ip = "{protected_ip}",
        flow_pps = 20L,
        block_time = 10,
        icmp_enabled = true
    }}
);
"""
        cfg_path.write_text(cfg_content)
        return {"config": cfg_path}
    nfq_daddr = protected_ip if hook == "input" else None
    if engine == "nftables":
        cfg_path = d / "lapis_bench.nft"
        cfg_path.write_text(render_nftables_ruleset(outside_if, inside_if, protected_ip, hook=hook))
        return {"ruleset": cfg_path}
    if engine == "suricata":
        rules = d / "lapis_bench.rules"
        rules.write_text(render_ids_rules(protected_ip))
        yaml_path = d / "suricata.yaml"
        yaml_path.write_text(render_suricata_yaml(rules, d, outside_if, inside_if, ips_mode, queue_num))
        nfq_path = d / "lapis_nfq.nft"
        if ips_mode == "nfq":
            nfq_path.write_text(render_nfq_queue_ruleset(outside_if, queue_num, hook=hook, protected_ip=nfq_daddr))
        return {"rules": rules, "yaml": yaml_path, "nfq_nft": nfq_path if ips_mode == "nfq" else None}
    if engine == "snort":
        rules = d / "lapis_bench.rules"
        rules.write_text(render_ids_rules(protected_ip))
        conf_path = d / "snort_lapis.conf"
        conf_path.write_text(render_snort2_conf(rules, d, outside_if, inside_if, ips_mode, queue_num, protected_ip=protected_ip))
        alert_path = d / "alert_fast.txt"
        alert_path.write_text("")
        alert_path.chmod(0o666)
        nfq_path = d / "lapis_nfq.nft"
        if ips_mode == "nfq":
            nfq_path.write_text(render_nfq_queue_ruleset(outside_if, queue_num, hook=hook, protected_ip=nfq_daddr))
        return {"rules": rules, "conf": conf_path, "nfq_nft": nfq_path if ips_mode == "nfq" else None}
    if engine == "snort3":
        rules = d / "lapis_bench.rules"
        rules.write_text(render_ids_rules(protected_ip))
        lua_path = d / "snort_lapis.lua"
        lua_path.write_text(render_snort3_lua(rules, d, outside_if, inside_if, ips_mode, queue_num, protected_ip=protected_ip))
        alert_path = d / "alert_fast.txt"
        alert_path.write_text("")
        alert_path.chmod(0o666)
        nfq_path = d / "lapis_nfq.nft"
        if ips_mode == "nfq":
            nfq_path.write_text(render_nfq_queue_ruleset(outside_if, queue_num, hook=hook, protected_ip=nfq_daddr))
        return {"rules": rules, "lua": lua_path, "nfq_nft": nfq_path if ips_mode == "nfq" else None}
    raise ValueError(f"unsupported baseline engine: {engine}")


def _read_stderr_tail(path, max_bytes=800):
    try:
        data = Path(path).read_text(encoding="utf-8", errors="replace").strip()
        return data[-max_bytes:] if data else ""
    except OSError:
        return ""


@contextmanager
def activate_baseline(engine, work_dir, outside_if, inside_if, runner, protected_ip="192.168.20.3",
                      ips_mode="nfq", queue_num=0, dry_run=False, hook="forward", duration_s=None):
    """Context manager that starts a baseline inline/host engine cleanly and guarantees teardown on exit."""
    files = {} if dry_run else write_baseline_configs(
        engine, work_dir, outside_if, inside_if, protected_ip, ips_mode, queue_num, hook=hook
    )
    d = Path(work_dir)
    proc = None
    nfq_loaded = False
    nft_loaded = False
    xdp_loaded = False
    try:
        if engine == "none":
            pass
        elif engine == "xdp-filter":
            tools = detect_tools()
            if not dry_run and not tools["xdp-filter"]["installed"]:
                raise RuntimeError("xdp-filter is not installed or built in tools/xdp-tools")
            bin_path = tools["xdp-filter"]["path"] or "xdp-filter"
            cmd_load = ["sudo", "-n", bin_path, "load", outside_if, "-m", "native", "-p", "allow", "-f", "all"]
            res = runner.run(cmd_load, timeout=15)
            if not dry_run and res.returncode != 0:
                raise RuntimeError(f"xdp-filter load failed: {res.stderr.strip()}")
            xdp_loaded = True
            # Blacklist known attacker IP pool (excluding benign 100..107 and crowd 60..73)
            # Safe attacker octets in testbed: 10..59 and 120..254
            atk_octets = tuple(range(10, 60)) + tuple(range(120, 255))
            runner.run(
                [
                    "bash", "-c",
                    'bin="$1"; shift; for o in "$@"; do sudo -n "$bin" ip -m src "192.168.10.$o"; done',
                    "bash", bin_path, *(str(o) for o in atk_octets),
                ],
                timeout=30,
            )
            # Blacklist attack sweep destination ports (9010..9023) without blocking benign UDP (9000..9002)
            for p in range(9010, 2024 if dry_run else 9024):
                runner.run(["sudo", "-n", bin_path, "port", "-m", "dst", str(p), "-p", "tcp"], timeout=10)
        elif engine == "ebpf-firewall":
            tools = detect_tools()
            if not dry_run and not tools["ebpf-firewall"]["installed"]:
                raise RuntimeError("ebpf-firewall is not built in tools/ebpf_firewall")
            bin_path = tools["ebpf-firewall"]["path"] or "ebpf_firewall_userspace"
            bpf_obj = Path(__file__).resolve().parents[1] / "tools" / "ebpf_firewall" / "build" / "ebpf_firewall_kernel.o"
            if not (d / "ebpf_firewall_kernel.o").is_file():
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
                raise RuntimeError("xdpfw is not built in tools/xdp-firewall")
            bin_path = tools["xdpfw"]["path"] or "xdpfw"
            cmd = ["sudo", "-n", bin_path, "-c", str(files["config"]), "-i", outside_if]
            stderr_path = d / "xdpfw_stderr.txt"
            proc = runner.popen(cmd, cwd=str(d), stderr_path=stderr_path)
            time.sleep(1.0)
            if not dry_run and proc.poll() is not None:
                tail = _read_stderr_tail(stderr_path)
                raise RuntimeError(f"xdpfw exited prematurely: {tail}")
            xdp_loaded = True
        elif engine == "nftables":
            nft_file = files.get("ruleset", d / "lapis_bench.nft")
            res = runner.run(["sudo", "-n", "nft", "-f", str(nft_file)], timeout=15)
            if not dry_run and res.returncode != 0:
                raise RuntimeError(f"nft -f failed: {res.stderr.strip()}")
            nft_loaded = True
        elif engine in ("suricata", "snort", "snort3"):
            tools = detect_tools()
            if engine == "suricata":
                if not dry_run and not tools["suricata"]["installed"]:
                    raise RuntimeError("suricata is not installed on this host")
                bin_path = tools["suricata"]["path"] or "suricata"
                cmd = ["sudo", "-n", bin_path, "-c", str(files.get("yaml", d / "suricata.yaml")), "-l", str(d)]
                cmd += ["-q", str(int(queue_num))] if ips_mode == "nfq" else ["--af-packet"]
            elif engine == "snort":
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
                    hint = (" (found Snort 2.x; use `--engines snort` or run `eval_suite/install_snort3.sh`)"
                            if tools["snort"]["installed"]
                            else " (run `eval_suite/install_snort3.sh` to build Snort 3 + libdaq 3)")
                    raise RuntimeError(f"snort3 is not installed on this host{hint}")
                bin_path = tools["snort3"]["path"] or "snort3"
                cmd = ["sudo", "-n", bin_path, "-c", str(files.get("lua", d / "snort_lapis.lua")),
                       "-l", str(d), "-Q", "-A", "alert_fast"]
                for cand in ("/usr/local/snort/lib/daq", "/usr/local/lib/daq"):
                    if (Path(cand) / f"daq_{ips_mode}.so").is_file():
                        cmd += ["--daq-dir", cand]
                        break
            stderr_path = d / f"{engine}-stderr.txt"
            if duration_s is not None and not dry_run:
                cmd = ["/usr/bin/timeout", "-s", "TERM", str(max(1, int(round(duration_s)))), *cmd]
            proc = runner.popen(cmd, stderr_path=stderr_path)
            if proc is not None:
                # Allow IPS engine to bind AF_PACKET / NFQ before loading NFQ redirect rule
                deadline = time.monotonic() + 10.0
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        tail = _read_stderr_tail(stderr_path)
                        raise RuntimeError(f"{engine} exited prematurely with code {proc.returncode}: {tail}")
                    if ips_mode == "nfq":
                        break
                    time.sleep(0.25)
                if ips_mode == "nfq":
                    time.sleep(1.5)
                    if proc.poll() is not None:
                        tail = _read_stderr_tail(stderr_path)
                        raise RuntimeError(f"{engine} exited prematurely with code {proc.returncode}: {tail}")
            if ips_mode == "nfq":
                nfq_file = files.get("nfq_nft", d / "lapis_nfq.nft")
                res = runner.run(["sudo", "-n", "nft", "-f", str(nfq_file)], timeout=15)
                if not dry_run and res.returncode != 0:
                    raise RuntimeError(f"nft -f (nfq) failed: {res.stderr.strip()}")
                nfq_loaded = True
        else:
            raise ValueError(f"unsupported baseline engine: {engine}")
        yield files
    finally:
        if nfq_loaded:
            runner.run(["sudo", "-n", "nft", "delete", "table", "inet", "lapis_nfq"], timeout=15)
        if proc is not None and proc.poll() is None:
            pid = getattr(proc, "pid", None)
            if not dry_run and isinstance(pid, int) and pid > 0:
                pstats = read_proc_tree_stats(pid)
                if pstats:
                    save(d / "engine-proc.json", pstats)
            try:
                proc.terminate()
            except PermissionError:
                if duration_s is None and isinstance(pid, int) and pid > 0:
                    runner.run(["sudo", "-n", "pkill", "-TERM", "-P", str(pid)], timeout=10)
                    runner.run(["sudo", "-n", "kill", "-TERM", str(pid)], timeout=10)
            try:
                proc.wait(timeout=max(15, int(duration_s or 0) + 5))
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except PermissionError:
                    if isinstance(pid, int) and pid > 0:
                        runner.run(["sudo", "-n", "pkill", "-KILL", "-P", str(pid)], timeout=10)
                        runner.run(["sudo", "-n", "kill", "-KILL", str(pid)], timeout=10)
        if not dry_run and engine in ("suricata", "snort", "snort3"):
            runner.run(["sudo", "-n", "chmod", "-R", "a+rX", str(d)], timeout=10)
        if nft_loaded:
            runner.run(["sudo", "-n", "nft", "delete", "table", "inet", "lapis_bench"], timeout=15)
        if xdp_loaded:
            tools = detect_tools()
            xdp_loader = Path(__file__).resolve().parents[1] / "tools" / "xdp-tools" / "xdp-loader" / "xdp-loader"
            if xdp_loader.is_file():
                runner.run(["sudo", "-n", str(xdp_loader), "unload", "-a", outside_if], timeout=15)
            bin_path = (tools.get("xdp-filter") or {}).get("path") or "xdp-filter"
            runner.run(["sudo", "-n", bin_path, "unload", outside_if, "--all"], timeout=15)
            runner.run(["sudo", "-n", "ip", "link", "set", "dev", outside_if, "xdp", "off"], timeout=15)


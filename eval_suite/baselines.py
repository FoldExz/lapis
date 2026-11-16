#!/usr/bin/env python3
"""Config/rule generators and lifecycle managers for inline comparative baselines (nftables, Suricata, Snort 2/3)."""
from contextlib import contextmanager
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

IFACE_RE = re.compile(r"[A-Za-z0-9_.-]{1,15}")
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
    return out


def render_nftables_ruleset(outside_if, inside_if, protected_ip="192.168.20.3"):
    """Generate a self-contained isolated nftables table (`inet lapis_bench`) for L3/L4 flood mitigation."""
    if not IFACE_RE.fullmatch(outside_if) or not IFACE_RE.fullmatch(inside_if):
        raise ValueError("invalid interface name")
    return f"""table inet lapis_bench {{
    set flood_syn {{ type ipv4_addr; size 65535; flags dynamic,timeout; timeout 10s; }}
    set flood_udp {{ type ipv4_addr; size 65535; flags dynamic,timeout; timeout 10s; }}
    set flood_icmp {{ type ipv4_addr; size 65535; flags dynamic,timeout; timeout 10s; }}
    set flood_dns_amp {{ type ipv4_addr; size 65535; flags dynamic,timeout; timeout 10s; }}

    chain forward {{
        type filter hook forward priority filter; policy accept;
        iifname != "{outside_if}" accept
        ip daddr != {protected_ip} accept

        # SYN flood protection: allow normal TCP handshake bursts, drop high-rate SYN floods per source
        tcp flags & (fin|syn|rst|ack) == syn add @flood_syn {{ ip saddr limit rate over 50/second burst 100 packets }} counter drop
        # Non-SYN invalid TCP flag combinations without established state
        ct state invalid counter drop

        # UDP flood & DNS amplification protection (keep moderate benign UDP/DNS bursts intact)
        udp sport 53 add @flood_dns_amp {{ ip saddr limit rate over 40/second burst 60 packets }} counter drop
        udp dport != 53 add @flood_udp {{ ip saddr limit rate over 100/second burst 200 packets }} counter drop

        # ICMP echo flood protection
        icmp type echo-request add @flood_icmp {{ ip saddr limit rate over 20/second burst 40 packets }} counter drop
    }}
}}
"""


def render_nfq_queue_ruleset(outside_if, queue_num=0):
    """Generate an isolated nftables table (`inet lapis_nfq`) forwarding outside-ingress L3 packets via NFQUEUE."""
    if not IFACE_RE.fullmatch(outside_if):
        raise ValueError("invalid interface name")
    if not 0 <= int(queue_num) <= 65535:
        raise ValueError("queue_num must be 0..65535")
    return f"""table inet lapis_nfq {{
    chain forward {{
        type filter hook forward priority filter; policy accept;
        iifname "{outside_if}" counter queue num {int(queue_num)} bypass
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


def render_snort2_conf(rules_path, log_dir, outside_if, inside_if, ips_mode="nfq", queue_num=0):
    """Render minimal self-contained Snort 2.9 configuration for inline NFQ or AF_PACKET DAQ."""
    if ips_mode == "nfq":
        if not 0 <= int(queue_num) <= 65535:
            raise ValueError("queue_num must be 0..65535")
    elif ips_mode == "afpacket":
        if not IFACE_RE.fullmatch(outside_if) or not IFACE_RE.fullmatch(inside_if):
            raise ValueError("invalid interface name")
    else:
        raise ValueError(f"unsupported ips_mode: {ips_mode}")

    return f"""# Minimal self-contained Snort 2.9 inline IPS configuration (LAPIS benchmark)
ipvar HOME_NET 192.168.20.0/24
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


def render_snort3_lua(rules_path, log_dir, outside_if, inside_if, ips_mode="nfq", queue_num=0):
    """Render minimal self-contained Snort 3 Lua configuration for inline NFQ or AF_PACKET DAQ."""
    if ips_mode == "nfq":
        daq_block = f"""daq = {{
    modules = {{ {{ name = 'nfq', mode = 'inline', variables = {{ 'queue_maxlen=4096', 'fail_open' }} }} }},
    inputs = {{ '{int(queue_num)}' }}
}}"""
    elif ips_mode == "afpacket":
        if not IFACE_RE.fullmatch(outside_if) or not IFACE_RE.fullmatch(inside_if):
            raise ValueError("invalid interface name")
        daq_block = f"""daq = {{
    modules = {{ {{ name = 'afpacket', mode = 'inline' }} }},
    inputs = {{ '{outside_if}:{inside_if}' }}
}}"""
    else:
        raise ValueError(f"unsupported ips_mode: {ips_mode}")

    return f"""HOME_NET = '192.168.20.0/24'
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


def write_baseline_configs(engine, work_dir, outside_if, inside_if, protected_ip="192.168.20.3",
                           ips_mode="nfq", queue_num=0):
    """Materialize configuration files for the chosen baseline engine in `work_dir`."""
    d = Path(work_dir)
    d.mkdir(parents=True, exist_ok=True)
    if engine == "none":
        return {}
    if engine == "nftables":
        cfg_path = d / "lapis_bench.nft"
        cfg_path.write_text(render_nftables_ruleset(outside_if, inside_if, protected_ip))
        return {"ruleset": cfg_path}
    if engine == "suricata":
        rules = d / "lapis_bench.rules"
        rules.write_text(render_ids_rules(protected_ip))
        yaml_path = d / "suricata.yaml"
        yaml_path.write_text(render_suricata_yaml(rules, d, outside_if, inside_if, ips_mode, queue_num))
        nfq_path = d / "lapis_nfq.nft"
        if ips_mode == "nfq":
            nfq_path.write_text(render_nfq_queue_ruleset(outside_if, queue_num))
        return {"rules": rules, "yaml": yaml_path, "nfq_nft": nfq_path if ips_mode == "nfq" else None}
    if engine == "snort":
        rules = d / "lapis_bench.rules"
        rules.write_text(render_ids_rules(protected_ip))
        conf_path = d / "snort_lapis.conf"
        conf_path.write_text(render_snort2_conf(rules, d, outside_if, inside_if, ips_mode, queue_num))
        alert_path = d / "alert_fast.txt"
        alert_path.write_text("")
        alert_path.chmod(0o666)
        nfq_path = d / "lapis_nfq.nft"
        if ips_mode == "nfq":
            nfq_path.write_text(render_nfq_queue_ruleset(outside_if, queue_num))
        return {"rules": rules, "conf": conf_path, "nfq_nft": nfq_path if ips_mode == "nfq" else None}
    if engine == "snort3":
        rules = d / "lapis_bench.rules"
        rules.write_text(render_ids_rules(protected_ip))
        lua_path = d / "snort_lapis.lua"
        lua_path.write_text(render_snort3_lua(rules, d, outside_if, inside_if, ips_mode, queue_num))
        alert_path = d / "alert_fast.txt"
        alert_path.write_text("")
        alert_path.chmod(0o666)
        nfq_path = d / "lapis_nfq.nft"
        if ips_mode == "nfq":
            nfq_path.write_text(render_nfq_queue_ruleset(outside_if, queue_num))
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
                      ips_mode="nfq", queue_num=0, dry_run=False):
    """Context manager that starts a baseline inline engine cleanly and guarantees teardown on exit."""
    files = {} if dry_run else write_baseline_configs(
        engine, work_dir, outside_if, inside_if, protected_ip, ips_mode, queue_num
    )
    d = Path(work_dir)
    proc = None
    nfq_loaded = False
    nft_loaded = False
    try:
        if engine == "none":
            pass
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
            proc.terminate()
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
        if not dry_run and engine in ("suricata", "snort", "snort3"):
            runner.run(["sudo", "-n", "chmod", "-R", "a+rX", str(d)], timeout=10)
        if nft_loaded:
            runner.run(["sudo", "-n", "nft", "delete", "table", "inet", "lapis_bench"], timeout=15)


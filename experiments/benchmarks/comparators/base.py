#!/usr/bin/env python3
"""Shared runtime primitives, helpers, and Template Method base classes for benchmark comparators."""
from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, field
import inspect
import ipaddress
import json
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parents[3]
_COMMON_DIR = str(REPO_ROOT / "experiments" / "testbed" / "common")
if _COMMON_DIR not in sys.path:
    sys.path.insert(0, _COMMON_DIR)
from labutil import read_proc_tree_stats, save  # noqa: E402

IFACE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}")
SNORT_VER_RE = re.compile(r"Version\s+(\d+)\.")
SEARCH_PATH = "/usr/local/snort/bin:/usr/sbin:/sbin:/usr/local/bin:/usr/bin:/bin"
BENCH_VIP_V4 = "198.18.20.10"
BENCH_VIP_V6 = "2001:2:0:20::10"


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
        local_xdp = REPO_ROOT / "third_party" / "xdp_tools" / "xdp-filter" / "xdp-filter"
        if local_xdp.is_file():
            xdp_path = str(local_xdp)
    out["xdp-filter"] = {"installed": bool(xdp_path), "path": xdp_path}

    ebpf_fw_path = _which_bin("ebpf_firewall_userspace")
    if not ebpf_fw_path:
        local_ebpf_fw = REPO_ROOT / "third_party" / "ebpf_firewall" / "build" / "ebpf_firewall_userspace"
        if local_ebpf_fw.is_file():
            ebpf_fw_path = str(local_ebpf_fw)
    out["ebpf-firewall"] = {"installed": bool(ebpf_fw_path), "path": ebpf_fw_path}

    xdpfw_path = _which_bin("xdpfw")
    if not xdpfw_path:
        local_xdpfw = REPO_ROOT / "third_party" / "xdp_firewall" / "build" / "loader" / "xdpfw"
        if local_xdpfw.is_file():
            xdpfw_path = str(local_xdpfw)
    out["xdpfw"] = {"installed": bool(xdpfw_path), "path": xdpfw_path}
    return out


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


def parse_nftables_table_counters(nft_obj):
    """Extract per-comment/action packet & byte totals from `nft -j list table ...` output (incl. synproxy)."""
    drop_packets = 0
    drop_bytes = 0
    synproxy_packets = 0
    synproxy_bytes = 0
    synproxy_challenge_packets = 0
    synproxy_ack_packets = 0
    by_comment = {}
    items = (nft_obj or {}).get("nftables") if isinstance(nft_obj, dict) else None
    if not isinstance(items, list):
        return {
            "drop_packets": 0, "drop_bytes": 0,
            "synproxy_packets": 0, "synproxy_bytes": 0,
            "synproxy_challenge_packets": 0, "synproxy_ack_packets": 0,
            "by_comment": {},
        }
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
                if comment.startswith("synproxy_ack"):
                    synproxy_ack_packets += pkt
                else:
                    synproxy_challenge_packets += pkt
    return {
        "drop_packets": drop_packets,
        "drop_bytes": drop_bytes,
        "synproxy_packets": synproxy_packets,
        "synproxy_bytes": synproxy_bytes,
        "synproxy_challenge_packets": synproxy_challenge_packets,
        "synproxy_ack_packets": synproxy_ack_packets,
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


def _read_stderr_tail(path, max_bytes=800):
    try:
        data = Path(path).read_text(encoding="utf-8", errors="replace").strip()
        return data[-max_bytes:] if data else ""
    except OSError:
        return ""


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
        from .suricata import _parse_suricata_stats_log, suricata_stats_delta

        s_stats = _parse_suricata_stats_log(d / "stats.log")
        if s_stats:
            s_before = (before_diag or {}).get("suricata_stats") if isinstance(before_diag, dict) else None
            diag["suricata_stats"] = suricata_stats_delta(s_before, s_stats)
            if s_before:
                diag["suricata_stats_before"] = dict(s_before)
                diag["suricata_stats_after"] = dict(s_stats)
    elif engine in ("snort3", "snort3-tuned"):
        from .snort3 import _parse_snort3_stdout_stats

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


@dataclass(frozen=True)
class RuntimeDeps:
    """Injectable runtime dependencies so facade monkeypatches propagate cleanly."""

    detect_tools: Callable[[], dict] = detect_tools
    read_nft_counters: Callable[[str], dict] = read_nftables_table_counters
    xdpfw_bpf_obj_path: Path | None = None


@dataclass
class ComparatorContext:
    """Mutable per-activation context passed through ComparatorBase Template Method hooks."""

    engine: str
    work_dir: Path
    outside_if: str
    inside_if: str | None = None
    runner: object = None
    protected_ip: str = BENCH_VIP_V4
    ips_mode: str = "nfq"
    queue_num: int = 0
    dry_run: bool = False
    hook: str = "forward"
    duration_s: float | None = None
    xdp_filter_mode: str = "oracle"
    queue_count: int | None = None
    fail_open: bool = False
    protected_ip6: str | None = None
    attacker_source_ips: tuple = ()
    require_native: bool = False
    enforce: bool = True
    eff_qcount: int = 1
    deps: RuntimeDeps = field(default_factory=RuntimeDeps)
    files: dict = field(default_factory=dict)
    proc: object = None
    nfq_loaded: bool = False
    nft_loaded: bool = False
    xdp_loaded: bool = False
    saved_sysctls: dict[str, str] = field(default_factory=dict)
    saved_node2_raw: str | None = None

    @property
    def vip6(self) -> str | None:
        return _protected_ipv6(self.protected_ip, self.protected_ip6) if self.engine != "snort" else None


def stop_managed_proc(ctx: ComparatorContext, terminating_signal: signal.Signals = signal.SIGTERM) -> None:
    """Terminate a managed baseline subprocess and record its proc-tree stats."""
    proc = ctx.proc
    if proc is None or proc.poll() is not None:
        return
    pid = getattr(proc, "pid", None)
    if not ctx.dry_run and isinstance(pid, int) and pid > 0:
        pstats = read_proc_tree_stats(pid)
        if pstats:
            save(ctx.work_dir / "engine-proc.json", pstats)
    try:
        if terminating_signal == signal.SIGINT:
            proc.send_signal(terminating_signal)
        else:
            proc.terminate()
    except PermissionError:
        if isinstance(pid, int) and pid > 0:
            name = f"-{terminating_signal.name.removeprefix('SIG')}"
            _kill_proc_tree(ctx.runner, pid, name)
    wait_s = 15
    try:
        proc.wait(timeout=wait_s)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except PermissionError:
            if isinstance(pid, int) and pid > 0:
                _kill_proc_tree(ctx.runner, pid, "-KILL")


class ComparatorBase(ABC):
    """Template Method base class for comparative baseline engines."""

    name: str
    public: bool = True
    capabilities: dict[str, bool] = {"inline": True, "host": True, "ipv4": True, "ipv6": True}
    default_queues: int = 1

    @abstractmethod
    def write_configs(self, ctx: ComparatorContext) -> dict:
        """Materialize engine configuration files into `ctx.work_dir`."""

    def start(self, ctx: ComparatorContext) -> None:
        """Start engine runtime state/processes."""

    def before_stop(self, ctx: ComparatorContext) -> None:
        """Collect counters that must be read before terminating the daemon."""

    def stop(self, ctx: ComparatorContext) -> None:
        """Tear down runtime state/processes."""


class XdpComparator(ComparatorBase):
    """Shared native-mode check and XDP unload teardown for XDP-based baselines."""

    def _unload_xdp(self, ctx: ComparatorContext, tools: dict) -> None:
        bin_path = (tools.get("xdp-filter") or {}).get("path") or "xdp-filter"
        xdp_loader = REPO_ROOT / "third_party" / "xdp_tools" / "xdp-loader" / "xdp-loader"
        if xdp_loader.is_file():
            ctx.runner.run(["sudo", "-n", str(xdp_loader), "unload", "-a", ctx.outside_if], timeout=15)
        ctx.runner.run(["sudo", "-n", bin_path, "unload", ctx.outside_if, "--all"], timeout=15)
        ctx.runner.run(["sudo", "-n", "ip", "link", "set", "dev", ctx.outside_if, "xdp", "off"], timeout=15)
        ctx.runner.run(["sudo", "-n", "ip", "link", "set", "dev", ctx.outside_if, "xdpgeneric", "off"], timeout=15)

    def stop(self, ctx: ComparatorContext) -> None:
        if ctx.xdp_loaded:
            tools = ctx.deps.detect_tools()
            self._unload_xdp(ctx, tools)


class XdpDaemonComparator(XdpComparator):
    """Shared daemon stop-then-XDP-unload sequence for userspace-managed XDP baselines."""

    terminate_signal: signal.Signals = signal.SIGTERM

    def stop(self, ctx: ComparatorContext) -> None:
        stop_managed_proc(ctx, self.terminate_signal)
        super().stop(ctx)


def write_baseline_configs(engine, work_dir, outside_if, inside_if=None, protected_ip=BENCH_VIP_V4,
                           ips_mode="nfq", queue_num=0, hook="forward", queue_count=None, fail_open=False,
                           *, protected_ip6=None, require_native=False, enforce=True):
    """Materialize configuration files for the chosen baseline engine in `work_dir`."""
    from . import get_comparator

    _validate_hook(hook)
    d = Path(work_dir)
    d.mkdir(parents=True, exist_ok=True)
    eff_qcount = effective_queue_count(engine, queue_count)
    comp = get_comparator(engine)
    ctx = ComparatorContext(
        engine=engine,
        work_dir=d,
        outside_if=outside_if,
        inside_if=inside_if,
        protected_ip=protected_ip,
        ips_mode=ips_mode,
        queue_num=queue_num,
        hook=hook,
        queue_count=queue_count,
        fail_open=fail_open,
        protected_ip6=protected_ip6,
        require_native=require_native,
        enforce=enforce,
        eff_qcount=eff_qcount,
    )
    return comp.write_configs(ctx)


@contextmanager
def activate_baseline(engine, work_dir, outside_if, inside_if, runner, protected_ip=BENCH_VIP_V4,
                      ips_mode="nfq", queue_num=0, dry_run=False, hook="forward", duration_s=None,
                      xdp_filter_mode="oracle", queue_count=None, fail_open=False,
                      *, protected_ip6=None, attacker_source_ips=(), require_native=False, enforce=True,
                      deps: RuntimeDeps | None = None):
    """Start an inline/host baseline and clean it up on exit.

    For xdp-filter, attacker_source_ips supplies the run's exact source blacklist.
    An empty list leaves the default allow policy with no blacklist entries.
    """
    from . import get_comparator

    eff_qcount = effective_queue_count(engine, queue_count)
    files = {} if dry_run else write_baseline_configs(
        engine, work_dir, outside_if, inside_if, protected_ip, ips_mode, queue_num,
        hook=hook, queue_count=eff_qcount, fail_open=fail_open, protected_ip6=protected_ip6,
        require_native=require_native, enforce=enforce,
    )
    comp = get_comparator(engine)
    ctx = ComparatorContext(
        engine=engine,
        work_dir=Path(work_dir),
        outside_if=outside_if,
        inside_if=inside_if,
        runner=runner,
        protected_ip=protected_ip,
        ips_mode=ips_mode,
        queue_num=queue_num,
        dry_run=dry_run,
        hook=hook,
        duration_s=duration_s,
        xdp_filter_mode=xdp_filter_mode,
        queue_count=queue_count,
        fail_open=fail_open,
        protected_ip6=protected_ip6,
        attacker_source_ips=attacker_source_ips,
        require_native=require_native,
        enforce=enforce,
        eff_qcount=eff_qcount,
        deps=deps if deps is not None else RuntimeDeps(),
        files=files,
    )
    try:
        comp.start(ctx)
        if ctx.xdp_loaded and not dry_run and require_native and read_xdp_attach_mode(runner, outside_if) != "native":
            raise RuntimeError(f"{engine} requires native XDP on {outside_if}")
        if ctx.proc is not None:
            ctx.files = {**ctx.files, "_proc": ctx.proc}
        yield ctx.files
    finally:
        comp.before_stop(ctx)
        comp.stop(ctx)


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

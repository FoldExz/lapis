"""Shared subprocess, SSH, config validation, and pass-recovery utilities for testbed runners."""

from __future__ import annotations

import ipaddress
import math
from pathlib import Path
import re
import shlex
import subprocess
import time

HOST_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}")
PATH_RE = re.compile(r"/[A-Za-z0-9_./+-]{1,200}")
IFACE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}")
MAC_RE = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")


class Runner:
    """Thin subprocess layer. Tests and --dry-run swap it for a fake that records commands."""

    SSH_OPTS = (
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=5",
        "-o", "ControlMaster=auto",
        "-o", "ControlPath=/tmp/lapis-ssh-%C",
        "-o", "ControlPersist=600",
    )
    SSH_POPEN_OPTS = (
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=5",
        "-o", "ControlMaster=no",
        "-o", "ControlPath=none",
        "-o", "ServerAliveInterval=10",
        "-o", "ServerAliveCountMax=3",
    )

    def run(self, argv, timeout=120):
        return subprocess.run(list(argv), capture_output=True, text=True, timeout=timeout)

    def popen(self, argv, stderr_path=None, cwd=None, stdout_path=None):
        err = None
        out = None
        try:
            err = open(stderr_path, "wb") if stderr_path else subprocess.DEVNULL
            out = open(stdout_path, "wb") if stdout_path else subprocess.DEVNULL
            return subprocess.Popen(list(argv), stdout=out, stderr=err, cwd=cwd)
        finally:
            if stderr_path and hasattr(err, "close"):
                err.close()
            if stdout_path and hasattr(out, "close"):
                out.close()

    def ssh(self, host, argv, timeout=120):
        return self.run(["ssh", *self.SSH_OPTS, "--", host, shlex.join(argv)], timeout)

    def put(self, host, local, remote):
        return self.run(["scp", "-q", *self.SSH_OPTS, "--", str(local), f"{host}:{remote}"])

    def get(self, host, remote, local):
        return self.run(["scp", "-q", *self.SSH_OPTS, "--", f"{host}:{remote}", str(local)])

    def sleep(self, seconds):
        time.sleep(seconds)


class DryRunner(Runner):
    """Non-executing runner that prints planned commands for --dry-run validation."""

    def __init__(self, out=print):
        self.out = out

    def _show(self, argv):
        self.out("DRY: " + shlex.join(map(str, argv)))
        return subprocess.CompletedProcess(argv, 0, "", "")

    def run(self, argv, timeout=120):
        return self._show(argv)

    def popen(self, argv, stderr_path=None, cwd=None, stdout_path=None):
        self._show(argv)
        return None

    def sleep(self, seconds):
        pass


def validate_cfg(cfg: dict) -> dict:
    """Validate common host, interface, MAC, and path keys in a testbed config dictionary."""
    checks = (
        ("node1", HOST_RE),
        ("node3", HOST_RE),
        ("node1_iface", IFACE_RE),
        ("outside", IFACE_RE),
        ("inside", IFACE_RE),
        ("dst_mac", MAC_RE),
        ("remote_dir", PATH_RE),
        ("lapis_obj", PATH_RE),
        ("lapis_run", PATH_RE),
        ("node3_state", PATH_RE),
    )
    for key, rx in checks:
        if not isinstance(cfg.get(key), str) or not rx.fullmatch(cfg[key]):
            raise ValueError(f"invalid or missing config value: {key}")
    if cfg["outside"] == cfg["inside"]:
        raise ValueError("outside and inside interfaces must differ")
    return cfg


def wait_for(predicate, timeout, runner, step=0.1):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        runner.sleep(step)
    return predicate()


BENCH_SYSTEMD_UNITS = (
    "lapis-bench-nginx.service",
    "lapis-bench-coredns.service",
    "lapis-bench-udp-echo.service",
    "lapis-bench-sshd.service",
    "lapis-bench-iperf3-v4.service",
    "lapis-bench-iperf3-v6.service",
)


def _conntrack_cleanup(cfg: dict) -> list[list[str]]:
    """Delete only entries whose endpoint belongs to a configured lab prefix."""
    ranges = (cfg.get("bench_v4_prefix", "198.18.0.0/15"),
              cfg.get("cgnat_v4_prefix", "100.64.24.0/24"),
              cfg.get("bench_v6_prefix", "2001:2::/48"))
    allowed_v4 = (ipaddress.ip_network("198.18.0.0/15"), ipaddress.ip_network("100.64.24.0/24"))
    allowed_v6 = (ipaddress.ip_network("2001:2::/48"),)
    commands = []
    for prefix in ranges:
        network = ipaddress.ip_network(prefix)
        allowed = allowed_v4 if network.version == 4 else allowed_v6
        if not any(network.subnet_of(net) for net in allowed):
            raise ValueError(f"conntrack cleanup prefix outside the benchmark range: {network}")
        commands.extend(
            ["sudo", "-n", "conntrack", "-D", "-f", f"ipv{network.version}", direction, str(network)]
            for direction in ("-s", "-d")
        )
    return commands


DEFAULT_INTER_RUN_COOLDOWN_VM_S = 10.0
DEFAULT_INTER_RUN_COOLDOWN_BAREMETAL_S = 20.0
# Linux TIME_WAIT lasts 2*MSL = 60 s (RFC 9293 3.3.2); cooldown(10)+timeout must exceed it (audit F1-F3).
DEFAULT_QUIESCENCE_TIMEOUT_S = 70.0
DEFAULT_QUIESCENCE_POLL_S = 1.0
DEFAULT_QUIESCENCE_MAX_IDLE_PPS = 50.0
DEFAULT_QUIESCENCE_MAX_CPU_BUSY_PCT = 10.0
DEFAULT_QUIESCENCE_MAX_SOFTIRQ_PCT = 5.0
DEFAULT_QUIESCENCE_MAX_STEAL_PCT = 5.0
DEFAULT_QUIESCENCE_MAX_TIME_WAIT = 32
DEFAULT_QUIESCENCE_MAX_SYN_RECV = 0


def _parse_proc_stat_totals(text: str) -> tuple[int, int, int, int] | None:
    """Return (busy_ticks, softirq_ticks, steal_ticks, total_ticks) from `/proc/stat`."""
    for line in (text or "").splitlines():
        if line.startswith("cpu "):
            parts = line.split()[1:]
            if len(parts) < 5:
                return None
            try:
                vals = [int(x) for x in parts[:8]]
            except ValueError:
                return None
            idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
            softirq = vals[6] if len(vals) > 6 else 0
            steal = vals[7] if len(vals) > 7 else 0
            total = sum(vals)
            return total - idle, softirq, steal, total
    return None


def _parse_endpoint_socket_counts(stdout: str) -> tuple[int, int] | None:
    """Parse `tw=<n> sr=<m>` (or legacy single integer `<n>`) from endpoint socket probe output."""
    lines = [ln.strip() for ln in (stdout or "").splitlines() if ln.strip()]
    if not lines:
        return None
    last = lines[-1]
    m = re.fullmatch(r"tw=(-?\d+)\s+sr=(-?\d+)", last)
    if m:
        tw, sr = int(m[1]), int(m[2])
        if tw < 0 or sr < 0:
            return None
        return tw, sr
    try:
        tw = int(last)
        return (tw, 0) if tw >= 0 else None
    except ValueError:
        return None


def _sample_endpoint_tcp_residual(cfg: dict, runner: Runner) -> tuple[int | None, int | None]:
    """Count lab-prefix TCP TIME_WAIT and SYN_RECV sockets on actual endpoints (node1/node3 in inline, node2 in host)."""
    pat = r"(198\.18\.|198\.19\.|100\.64\.24\.|2001:2:)"
    tw_cmd = (
        "if command -v ss >/dev/null 2>&1; then "
        f"tw=$(ss -Htan state time-wait 2>/dev/null | grep -cE '{pat}' || true); "
        f"sr=$(ss -Htan state syn-recv 2>/dev/null | grep -cE '{pat}' || true); "
        "printf 'tw=%s sr=%s\\n' \"${tw:-0}\" \"${sr:-0}\"; "
        "else echo 'tw=-1 sr=-1'; fi"
    )
    topology = cfg.get("topology", "inline")
    hosts: list[str] = []
    if topology == "inline":
        if cfg.get("node3"):
            hosts.append(str(cfg["node3"]))
        if cfg.get("node1"):
            hosts.append(str(cfg["node1"]))
    if not hosts:
        try:
            res = runner.run(["bash", "-lc", tw_cmd], timeout=10)
        except (subprocess.TimeoutExpired, OSError):
            return None, None
        if res.returncode != 0:
            return None, None
        parsed = _parse_endpoint_socket_counts(res.stdout or "")
        return (parsed[0], parsed[1]) if parsed is not None else (None, None)
    total_tw = 0
    total_sr = 0
    seen = False
    for host in hosts:
        try:
            res = runner.ssh(host, ["bash", "-lc", tw_cmd], timeout=10)
        except (subprocess.TimeoutExpired, OSError):
            continue
        if res.returncode == 0:
            parsed = _parse_endpoint_socket_counts(res.stdout or "")
            if parsed is not None:
                total_tw += parsed[0]
                total_sr += parsed[1]
                seen = True
    return (total_tw, total_sr) if seen else (None, None)


def _sample_syn_recv_offenders(cfg: dict, runner: Runner, limit: int = 5) -> list[str]:
    """Capture up to `limit` offending lab-prefix SYN_RECV lines for quiescence failure triage."""
    pat = r"(198\.18\.|198\.19\.|100\.64\.24\.|2001:2:)"
    cmd = f"ss -Htan state syn-recv 2>/dev/null | grep -E '{pat}' | head -n {int(limit)} || true"
    topology = cfg.get("topology", "inline")
    hosts: list[str] = []
    if topology == "inline":
        for key in ("node3", "node1"):
            if cfg.get(key):
                hosts.append(str(cfg[key]))
    offenders: list[str] = []
    if not hosts:
        try:
            res = runner.run(["bash", "-lc", cmd], timeout=10)
            if res.returncode == 0:
                offenders.extend(ln.strip() for ln in (res.stdout or "").splitlines() if ln.strip())
        except (subprocess.TimeoutExpired, OSError):
            pass
        return offenders[:limit]
    for host in hosts:
        try:
            res = runner.ssh(host, ["bash", "-lc", cmd], timeout=10)
            if res.returncode == 0:
                for ln in (res.stdout or "").splitlines():
                    if ln.strip():
                        offenders.append(f"{host}: {ln.strip()}")
        except (subprocess.TimeoutExpired, OSError):
            continue
    return offenders[:limit]


def _sample_node2_quiescence(runner: Runner, ifaces: tuple[str, ...]) -> dict | None:
    """Collect a lightweight local snapshot of NIC packets, /proc/stat, and conntrack on node2."""
    valid_ifaces = set(str(i) for i in ifaces if i and IFACE_RE.fullmatch(str(i)))
    parts = [
        "head -n 1 /proc/stat 2>/dev/null || true",
        "echo '---NIC---'",
        "cat /proc/net/dev 2>/dev/null || true",
        "echo '---CT---'",
        (
            "PATH=\"$PATH:/usr/sbin:/sbin\"; "
            "if command -v conntrack >/dev/null 2>&1 && sudo -n true 2>/dev/null; then "
            "out=$({ "
            "sudo -n conntrack -L -f ipv4 -s 198.18.0.0/15 2>/dev/null || true; "
            "sudo -n conntrack -L -f ipv4 -d 198.18.0.0/15 2>/dev/null || true; "
            "sudo -n conntrack -L -f ipv4 -s 100.64.24.0/24 2>/dev/null || true; "
            "sudo -n conntrack -L -f ipv4 -d 100.64.24.0/24 2>/dev/null || true; "
            "sudo -n conntrack -L -f ipv6 -s 2001:2::/48 2>/dev/null || true; "
            "sudo -n conntrack -L -f ipv6 -d 2001:2::/48 2>/dev/null || true; "
            "} | sed '/^$/d' | sort -u); "
            "if [ -z \"$out\" ]; then echo 0; else printf '%s\\n' \"$out\" | wc -l; fi; "
            "else echo -1; fi"
        ),
        "echo '---CT_PROC---'",
        "cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo -1",
    ]
    try:
        res = runner.run(["bash", "-lc", "; ".join(parts)], timeout=10)
    except (subprocess.TimeoutExpired, OSError):
        return None
    if res.returncode != 0 or not (res.stdout or "").strip():
        return None
    sections: dict[str, list[str]] = {"CPU": [], "NIC": [], "CT": [], "CT_PROC": []}
    cur = "CPU"
    for line in res.stdout.splitlines():
        s = line.strip()
        if s == "---NIC---":
            cur = "NIC"
            continue
        if s == "---CT---":
            cur = "CT"
            continue
        if s == "---CT_PROC---":
            cur = "CT_PROC"
            continue
        if s:
            sections[cur].append(s)
    cpu = _parse_proc_stat_totals("\n".join(sections["CPU"]))
    nic_pkts: dict[str, int] = {}
    for row in sections["NIC"]:
        if ":" not in row:
            continue
        name, rest = row.split(":", 1)
        iface = name.strip()
        if valid_ifaces and iface not in valid_ifaces:
            continue
        toks = rest.split()
        if len(toks) >= 10:
            try:
                rx_v, tx_v = int(toks[1]), int(toks[9])
            except ValueError:
                continue
            if rx_v >= 0 and tx_v >= 0:
                nic_pkts[iface] = rx_v + tx_v
    ct_val: int | None = None
    if sections["CT"]:
        try:
            parsed_ct = int(sections["CT"][0])
            if parsed_ct >= 0:
                ct_val = parsed_ct
        except ValueError:
            pass
    ct_proc: int | None = None
    if sections["CT_PROC"]:
        try:
            parsed_proc = int(sections["CT_PROC"][0])
            if parsed_proc >= 0:
                ct_proc = parsed_proc
        except ValueError:
            pass
    if cpu is None and not nic_pkts and ct_val is None and ct_proc is None:
        return None
    return {
        "cpu": cpu,
        "nic_pkts": nic_pkts,
        "conntrack_entries": ct_val,
        "nf_conntrack_count": ct_proc,
    }


def quiescence_thresholds(cfg: dict | None = None, **overrides) -> dict:
    """Resolve effective quiescence gate thresholds from explicit overrides, cfg, or defaults."""
    src = cfg if isinstance(cfg, dict) else {}

    def _pick(key: str, cfg_key: str, default, cast):
        if key in overrides and overrides[key] is not None:
            return cast(overrides[key])
        if cfg_key in src and src[cfg_key] is not None:
            return cast(src[cfg_key])
        return cast(default)

    return {
        "timeout_s": _pick("timeout_s", "quiescence_timeout_s", DEFAULT_QUIESCENCE_TIMEOUT_S, float),
        "poll_s": _pick("poll_s", "quiescence_poll_s", DEFAULT_QUIESCENCE_POLL_S, float),
        "max_idle_pps": _pick("max_idle_pps", "quiescence_max_idle_pps", DEFAULT_QUIESCENCE_MAX_IDLE_PPS, float),
        "max_cpu_busy_pct": _pick(
            "max_cpu_busy_pct", "quiescence_max_cpu_busy_pct", DEFAULT_QUIESCENCE_MAX_CPU_BUSY_PCT, float
        ),
        "max_softirq_pct": _pick(
            "max_softirq_pct", "quiescence_max_softirq_pct", DEFAULT_QUIESCENCE_MAX_SOFTIRQ_PCT, float
        ),
        "max_steal_pct": _pick("max_steal_pct", "quiescence_max_steal_pct", DEFAULT_QUIESCENCE_MAX_STEAL_PCT, float),
        "max_time_wait": _pick("max_time_wait", "quiescence_max_time_wait", DEFAULT_QUIESCENCE_MAX_TIME_WAIT, int),
        "max_syn_recv": _pick("max_syn_recv", "quiescence_max_syn_recv", DEFAULT_QUIESCENCE_MAX_SYN_RECV, int),
    }


def wait_for_quiescence(
    cfg: dict,
    runner: Runner,
    *,
    timeout_s: float | None = None,
    poll_s: float | None = None,
    max_idle_pps: float | None = None,
    max_cpu_busy_pct: float | None = None,
    max_softirq_pct: float | None = None,
    max_steal_pct: float | None = None,
    max_time_wait: int | None = None,
    max_syn_recv: int | None = None,
    monotonic=time.monotonic,
) -> dict:
    """Poll NIC PPS, CPU/softirq/steal, conntrack, and endpoint TIME_WAIT/SYN_RECV until quiescent or timeout."""
    thresholds = quiescence_thresholds(
        cfg,
        timeout_s=timeout_s,
        poll_s=poll_s,
        max_idle_pps=max_idle_pps,
        max_cpu_busy_pct=max_cpu_busy_pct,
        max_softirq_pct=max_softirq_pct,
        max_steal_pct=max_steal_pct,
        max_time_wait=max_time_wait,
        max_syn_recv=max_syn_recv,
    )
    timeout_s = thresholds["timeout_s"]
    poll_s = thresholds["poll_s"]
    max_idle_pps = thresholds["max_idle_pps"]
    max_cpu_busy_pct = thresholds["max_cpu_busy_pct"]
    max_softirq_pct = thresholds["max_softirq_pct"]
    max_steal_pct = thresholds["max_steal_pct"]
    max_time_wait = thresholds["max_time_wait"]
    max_syn_recv = thresholds["max_syn_recv"]
    if isinstance(runner, DryRunner) or timeout_s <= 0:
        return {
            "quiescence_ok": True,
            "quiescence_waited_s": 0.0,
            "polls": 0,
            "checks": {},
            "thresholds": thresholds,
        }
    ifaces = tuple(i for i in (cfg.get("outside"), cfg.get("inside")) if i)
    step = max(0.2, float(poll_s))
    max_polls = max(1, int(math.ceil(float(timeout_s) / step)))
    t_loop_start = float(monotonic())
    prev = _sample_node2_quiescence(runner, ifaces)
    prev_ts = float(monotonic())
    if prev is None:
        return {
            "quiescence_ok": True,
            "quiescence_waited_s": 0.0,
            "polls": 0,
            "checks": {"telemetry_available": False},
            "thresholds": thresholds,
        }
    waited_logical = 0.0
    last_checks: dict = {}
    polls_done = 0
    for poll_idx in range(1, max_polls + 1):
        runner.sleep(step)
        waited_logical = round(waited_logical + step, 3)
        polls_done = poll_idx
        cur = _sample_node2_quiescence(runner, ifaces)
        cur_ts = float(monotonic())
        if cur is None:
            return {
                "quiescence_ok": True,
                "quiescence_waited_s": round(max(waited_logical, cur_ts - t_loop_start), 3),
                "polls": poll_idx,
                "checks": {"telemetry_available": False},
                "thresholds": thresholds,
            }
        # Use real elapsed wall time when available (> 0.5*step); fall back to step for fake clocks.
        raw_dt = cur_ts - prev_ts
        dt = raw_dt if raw_dt >= (0.5 * step) else step
        pps_total: float | None = None
        if prev["nic_pkts"] and cur["nic_pkts"]:
            delta_pkts = sum(
                max(0, cur["nic_pkts"][k] - prev["nic_pkts"].get(k, cur["nic_pkts"][k]))
                for k in cur["nic_pkts"]
            )
            pps_total = round(delta_pkts / dt, 2)
        cpu_busy_pct: float | None = None
        softirq_pct: float | None = None
        steal_pct: float | None = None
        if prev["cpu"] is not None and cur["cpu"] is not None:
            d_busy = max(0, cur["cpu"][0] - prev["cpu"][0])
            d_si = max(0, cur["cpu"][1] - prev["cpu"][1])
            d_st = max(0, cur["cpu"][2] - prev["cpu"][2])
            d_tot = max(0, cur["cpu"][3] - prev["cpu"][3])
            cpu_busy_pct = round((100.0 * d_busy / d_tot) if d_tot > 0 else 0.0, 2)
            softirq_pct = round((100.0 * d_si / d_tot) if d_tot > 0 else 0.0, 2)
            steal_pct = round((100.0 * d_st / d_tot) if d_tot > 0 else 0.0, 2)
        ct_val = cur["conntrack_entries"]
        ct_proc = cur["nf_conntrack_count"]
        link_ok = pps_total is None or pps_total <= max_idle_pps
        cpu_ok = cpu_busy_pct is None or cpu_busy_pct <= max_cpu_busy_pct
        si_ok = softirq_pct is None or softirq_pct <= max_softirq_pct
        st_ok = steal_pct is None or steal_pct <= max_steal_pct
        ct_ok = ct_val is None or ct_val == 0
        local_ok = link_ok and cpu_ok and si_ok and st_ok and ct_ok
        tw_val: int | None = None
        sr_val: int | None = None
        # Only run remote SSH endpoint checks once node2 is locally quiet (or on the final poll)
        # to avoid observer-effect SSH CPU/latency noise inside the node2 sampling window.
        ran_endpoint_probe = False
        if local_ok or poll_idx == max_polls:
            tw_val, sr_val = _sample_endpoint_tcp_residual(cfg, runner)
            ran_endpoint_probe = True
        last_checks = {
            "link_pps": pps_total,
            "cpu_busy_pct": cpu_busy_pct,
            "softirq_pct": softirq_pct,
            "steal_pct": steal_pct,
            "conntrack_entries": ct_val,
            "nf_conntrack_count": ct_proc,
            "tcp_time_wait": tw_val,
            "tcp_syn_recv": sr_val,
        }
        tw_ok = tw_val is None or tw_val <= max_time_wait
        sr_ok = sr_val is None or sr_val <= max_syn_recv
        waited_real = round(max(waited_logical, float(monotonic()) - t_loop_start), 3)
        last_fail = [name for name, ok in (
            ("link_pps", link_ok), ("cpu_busy_pct", cpu_ok), ("softirq_pct", si_ok), ("steal_pct", st_ok),
            ("conntrack_entries", ct_ok), ("tcp_time_wait", tw_ok), ("tcp_syn_recv", sr_ok)) if not ok]
        if local_ok and tw_ok and sr_ok:
            return {
                "quiescence_ok": True,
                "quiescence_waited_s": waited_real,
                "polls": poll_idx,
                "checks": last_checks,
                "thresholds": thresholds,
            }
        if (float(monotonic()) - t_loop_start) >= float(timeout_s):
            if not sr_ok:
                offenders = _sample_syn_recv_offenders(cfg, runner)
                if offenders:
                    last_checks["syn_recv_offenders"] = offenders
            return {
                "quiescence_ok": False,
                "quiescence_waited_s": waited_real,
                "polls": poll_idx,
                "checks": last_checks,
                "fail_reasons": last_fail,
                "thresholds": thresholds,
            }
        # If SSH ran during this poll, re-baseline `prev` AFTER SSH completes so SSH CPU/packets
        # never contaminate the next poll's node2 delta (zero observer-effect bias).
        if ran_endpoint_probe:
            rebased = _sample_node2_quiescence(runner, ifaces)
            prev = rebased if rebased is not None else cur
            prev_ts = float(monotonic())
        else:
            prev = cur
            prev_ts = cur_ts
    return {
        "quiescence_ok": False,
        "quiescence_waited_s": round(max(waited_logical, float(monotonic()) - t_loop_start), 3),
        "polls": polls_done,
        "checks": last_checks,
        "thresholds": thresholds,
    }


def recover_between_passes(cfg: dict, runner: Runner, cooldown_s=None) -> dict:
    """Reset inter-run IP/MAC/conntrack/offload/generator/service state across all 3 VMs, cool down, and verify quiescence."""
    hw_profile = str(cfg.get("hardware_profile") or "")
    default_wait = (
        DEFAULT_INTER_RUN_COOLDOWN_BAREMETAL_S
        if hw_profile == "bare_metal_multi_queue"
        else DEFAULT_INTER_RUN_COOLDOWN_VM_S
    )
    wait_s = float(cfg.get("cooldown_s", default_wait) if cooldown_s is None else cooldown_s)
    quiescence_timeout_s = float(cfg.get("quiescence_timeout_s", DEFAULT_QUIESCENCE_TIMEOUT_S))
    reset_services = bool(cfg.get("reset_services", True))
    if not isinstance(runner, DryRunner):
        cleanup = _conntrack_cleanup(cfg)
        if runner.run(["sudo", "-n", "true"], timeout=5).returncode == 0:
            for command in cleanup:
                runner.run(command, timeout=10)
            for iface in (cfg.get("outside"), cfg.get("inside")):
                if iface:
                    for nud in ("failed", "incomplete", "stale"):
                        runner.run(["sudo", "-n", "ip", "neigh", "flush", "dev", str(iface), "nud", nud], timeout=10)
                    runner.run(["sudo", "-n", "ethtool", "-K", str(iface), "gro", "off", "tso", "off", "gso", "off"], timeout=10)
        node1_ssh = cfg.get("node1")
        node1_if = cfg.get("node1_if") or cfg.get("node1_iface")
        if node1_ssh and node1_if:
            n1_if_q = shlex.quote(str(node1_if))
            n1_reset_cmd = (
                "killed=0; "
                "for p in '[b]urst_sender.py' '[p]aced_gen.py' '[m]ulti_attack_gen.py' '[a]blation_gen.py' '[m]l_warmup.py' '[c]ampaign.traffic' '[i]perf3' '[l]apis[_-]txgen' 'node1\\.[b]enign' '[p]robes.py' '[w]rk'; do "
                'if sudo -n pkill -TERM -f "$p" 2>/dev/null; then killed=1; fi; done; '
                "if [ \"$killed\" -eq 1 ]; then sleep 0.5; "
                "for p in '[b]urst_sender.py' '[p]aced_gen.py' '[m]ulti_attack_gen.py' '[a]blation_gen.py' '[m]l_warmup.py' '[c]ampaign.traffic' '[i]perf3' '[l]apis[_-]txgen' 'node1\\.[b]enign' '[p]robes.py' '[w]rk'; do "
                'sudo -n pkill -KILL -f "$p" 2>/dev/null || true; done; fi; '
                f"for i in $(seq 100 115); do sudo -n ip -4 addr del 100.64.24.${{i}}/32 dev {n1_if_q} 2>/dev/null || true; "
                f"hx=$(printf '%x' \"$i\"); sudo -n ip -6 addr del 2001:2:0:64::${{hx}}/128 dev {n1_if_q} 2>/dev/null || true; done; "
                f"for nud in failed incomplete stale; do sudo -n ip neigh flush dev {n1_if_q} nud \"$nud\" 2>/dev/null || true; done; "
                f"sudo -n ethtool -K {n1_if_q} gro off tso off gso off 2>/dev/null || true"
            )
            runner.ssh(node1_ssh, ["bash", "-lc", n1_reset_cmd], timeout=20)
        units_str = " ".join(BENCH_SYSTEMD_UNITS)
        unit_action = (
            'sudo -n systemctl reset-failed "$u" 2>/dev/null || true; sudo -n systemctl restart "$u"'
            if reset_services
            else 'systemctl is-active --quiet "$u" || { sudo -n systemctl reset-failed "$u" 2>/dev/null || true; sudo -n systemctl restart "$u"; }'
        )
        recover_units_cmd = (
            f"units=\"{units_str}\"; "
            "extra=$(systemctl list-units --plain --all --no-legend 'lapis-bench-iperf3-*@*.service' 2>/dev/null "
            "| awk '{print $1}' | tr '\\n' ' '); "
            "for u in $units $extra; do "
            'st="$(systemctl show --property=LoadState --value "$u" 2>/dev/null || echo not-found)"; '
            'if [ "$st" != "not-found" ]; then '
            f"{unit_action}; "
            "fi; done"
        )
        topology = cfg.get("topology", "inline")
        node3_ssh = cfg.get("node3")
        node3_if = cfg.get("node3_if")
        if topology == "host":
            runner.run(["bash", "-lc", recover_units_cmd], timeout=20)
        elif node3_ssh:
            n3_extra = "".join(f"{shlex.join(command)} 2>/dev/null || true; " for command in cleanup)
            if node3_if:
                n3_if_q = shlex.quote(str(node3_if))
                n3_extra += (
                    f"for nud in failed incomplete stale; do "
                    f"sudo -n ip neigh flush dev {n3_if_q} nud \"$nud\" 2>/dev/null || true; done; "
                    f"sudo -n ethtool -K {n3_if_q} gro off tso off gso off 2>/dev/null || true; "
                )
            runner.ssh(node3_ssh, ["bash", "-lc", n3_extra + recover_units_cmd], timeout=25)
    if wait_s > 0:
        runner.sleep(wait_s)
    quiescence = wait_for_quiescence(cfg, runner, timeout_s=quiescence_timeout_s)
    return {
        "cooldown_s": wait_s,
        "quiescence_timeout_s": quiescence_timeout_s,
        "reset_services": reset_services,
        **quiescence,
    }

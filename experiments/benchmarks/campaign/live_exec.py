"""Live 3-VM and 2-VM execution engine for LAPIS campaign scenarios S1-S11."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from pathlib import Path

from experiments.benchmarks import baselines, engine_names
from experiments.benchmarks.campaign import latency_history, manifest, metrics, scenarios, traffic

_COMMON_DIR = str(manifest.ROOT / "experiments" / "testbed" / "common")
if _COMMON_DIR not in sys.path:
    sys.path.insert(0, _COMMON_DIR)
import bpf_metrics  # noqa: E402
import env as lab_env  # noqa: E402
import labutil  # noqa: E402
from runner_util import DryRunner, Runner, IFACE_RE, recover_between_passes, wait_for  # noqa: E402

DEFAULT_CONFIG_PATH = manifest.ROOT / "experiments" / "testbed" / "config.env"
SETUP_SCRIPT = manifest.ROOT / "experiments" / "testbed" / "setup_testbed_v2.sh"
DEFAULT_PIN_DIR = "/sys/fs/bpf/lapis"
DEFAULT_BENCHMARK_HISTORY = Path("/var/lib/lapis-benchmark-history")
DEFAULT_CGROUP_PATH = "/sys/fs/cgroup"
DEFAULT_WEBUI_HEALTH = "http://127.0.0.1:8080/api/v1/health"
DEFAULT_ATTACKER_IPS = tuple(f"198.19.1.{i}" for i in range(1, 33))

_TC_DROP_RE = re.compile(r"dropped\s+(\d+)")
_KV_INT_RE = re.compile(r"([A-Za-z0-9_]+)=(\d+)")
_KV_STR_RE = re.compile(r"([A-Za-z0-9_]+)=([^\s]+)")
_V5_POP_NORM_STRUCT = struct.Struct("<I2B2x6i6I6i6I")
_V5_MAX_MAD = 6144
_TSTATE_WINDOW_GEN_OFFSET = 64  # struct tstate: 4*u32 (16B) + 6*u64 (48B) -> window_gen_id at byte 64
_CLS_INDEX = {"arp": 0, "icmp": 1, "tcp": 2, "udp": 3, "dns": 4}
_CLS_NAMES = ("arp", "icmp", "tcp", "udp", "dns")
_MACRO_ENGINE_INDEX = {"rule": 0, "dt": 1, "rf": 2, "mlp": 3, "hst": 4, "loda": 5}
_MACRO_REPORT_NAMES = ("LAPIS-R+", "v4-DT", "v4-RF", "v4-MLP", "v4A-HST", "v4A-LODA")
_MODE_NUM_TO_STATE = {0: "NORMAL", 1: "SUSPECT", 2: "ATTACK"}


def _is_macro_only_engine(engine: str) -> bool:
    return str(engine).startswith("lapis-macro-only-")


def _build_disjoint_attacker_pool(count: int = 4096) -> tuple[str, ...]:
    """Build the deterministic disjoint RFC 2544 botnet IP pool matching multi_attack_gen.py."""
    count = int(count)
    if count < 1 or count > 254 * 254:
        raise ValueError(f"disjoint pool size out of range: {count}")
    ips = []
    for host in range(1, 255):
        for third in range(1, 255):
            ips.append(f"198.19.{third}.{host}")
            if len(ips) >= count:
                return tuple(ips)
    return tuple(ips)


def _extract_generator_attacker_ips(stdout: str, *, fallback_ips: tuple[str, ...] = ()) -> tuple[str, ...]:
    """Read actual attacker source IPs reported by a generator's JSON stdout, falling back deterministically."""
    try:
        info = _parse_json_stdout(stdout, "generator")
    except RuntimeError:
        return tuple(fallback_ips)
    raw_ips = info.get("attacker_ips") or info.get("source_ips")
    if isinstance(raw_ips, list) and raw_ips:
        cleaned = [str(ip).strip() for ip in raw_ips if str(ip).strip()]
        if cleaned:
            return tuple(dict.fromkeys(cleaned))
    if info.get("ip_mode") == "disjoint":
        pool_n = info.get("unique_pool_ips")
        if isinstance(pool_n, int) and pool_n > 0:
            return _build_disjoint_attacker_pool(pool_n)
    return tuple(fallback_ips)


class LapisCtlError(RuntimeError):
    """Raised when a lapisctl command fails or returns a non-OK response."""


def resolve_binary(name, *, root=manifest.ROOT, environ=None, sbin=Path("/usr/local/sbin")):
    if name not in {"lapis_run", "lapisctl"}:
        raise ValueError(f"unknown LAPIS executable {name}")
    environ = os.environ if environ is None else environ
    configured = environ.get("LAPIS_BIN_DIR")
    paths = [root / "build" / name, sbin / name]
    if configured:
        paths.insert(0, Path(configured).resolve() / name)
    return next((path for path in paths if path.is_file() and os.access(path, os.X_OK)), paths[0])


def resolve_bpf_object(*, root=manifest.ROOT, environ=None, configured_obj=None):
    environ = os.environ if environ is None else environ
    candidates = []
    if environ.get("LAPIS_BIN_DIR"):
        candidates.append(Path(environ["LAPIS_BIN_DIR"]).resolve() / "lapis.bpf.o")
    if configured_obj:
        candidates.append(Path(configured_obj))
    candidates.extend((
        root / "build" / "lapis.bpf.o",
        Path("/usr/local/share/lapis/lapis.bpf.o"),
    ))
    return next((p for p in candidates if p.is_file()), candidates[0])


def load_testbed_config(config_path=None, *, environ=None, ssh_user=None, ssh_key=None, benign_ssh_key=None):
    """Load testbed addresses, interfaces, and binary paths from config.env and environment."""
    env_map = dict(os.environ if environ is None else environ)
    cfg_file = Path(config_path) if config_path else DEFAULT_CONFIG_PATH
    effective_cfg = cfg_file if cfg_file.is_file() else DEFAULT_CONFIG_PATH.with_name("config.env.example")
    if effective_cfg.is_file():
        loaded = lab_env.load_env(effective_cfg, override=False, mutate_environ=False, base_env=env_map)
        for key, value in loaded.items():
            env_map.setdefault(key, value)

    def get(key, default):
        return env_map.get(key) or default

    lapis_run_bin = resolve_binary("lapis_run", environ=env_map)
    lapisctl_bin = resolve_binary("lapisctl", environ=env_map)
    lapis_obj = resolve_bpf_object(environ=env_map, configured_obj=env_map.get("LAPIS_OBJ"))
    remote_repo = get("LAPIS_REMOTE_REPO_ROOT", str(manifest.ROOT))
    cfg = {
        "config_path": cfg_file,
        "setup_script": SETUP_SCRIPT,
        "node1_ssh": get("LAPIS_NODE1_SSH", "user@10.0.0.101"),
        "node3_ssh": get("LAPIS_NODE3_SSH", "user@10.0.0.103"),
        "mgmt_node2_ip": get("LAPIS_MGMT_NODE2_IP", "10.0.0.102"),
        "mgmt_node3_ip": get("LAPIS_MGMT_NODE3_IP", "10.0.0.103"),
        "node1_if": get("LAPIS_NODE1_IFACE", ""),
        "outside_if": get("LAPIS_NODE2_OUTSIDE_IF", ""),
        "inside_if": get("LAPIS_NODE2_INSIDE_IF", ""),
        "node3_if": get("LAPIS_NODE3_IFACE", ""),
        "node1_mac": get("LAPIS_NODE1_MAC", ""),
        "node2_outside_mac": get("LAPIS_NODE2_OUTSIDE_MAC", "bc:24:11:62:80:25"),
        "node2_inside_mac": get("LAPIS_NODE2_INSIDE_MAC", ""),
        "node3_mac": get("LAPIS_NODE3_MAC", ""),
        "vip_v4": get("LAPIS_VIP_V4", baselines.BENCH_VIP_V4),
        "vip_v6": get("LAPIS_VIP_V6", baselines.BENCH_VIP_V6),
        "gateway_inline": get("LAPIS_GATEWAY_IP", "192.168.10.2"),
        "gateway_host": get("LAPIS_NODE1_OUTBOUND_IP", "192.168.10.100"),
        "node1_outbound_ip": get("LAPIS_NODE1_OUTBOUND_IP", "192.168.10.100"),
        "node2_inside_ip": get("LAPIS_NODE2_INSIDE_IP", "192.168.20.2"),
        "node3_transit_ip": get("LAPIS_NODE3_TRANSIT_IP", "192.168.20.3"),
        "transit_out_v6_node1": get("LAPIS_TRANSIT_OUT_V6_NODE1", "2001:2:0:1::1"),
        "transit_out_v6_node2": get("LAPIS_TRANSIT_OUT_V6_NODE2", "2001:2:0:1::2"),
        "transit_in_v6_node2": get("LAPIS_TRANSIT_IN_V6_NODE2", "2001:2:0:2::2"),
        "transit_in_v6_node3": get("LAPIS_TRANSIT_IN_V6_NODE3", "2001:2:0:2::3"),
        "static_neighbors": get("LAPIS_STATIC_NEIGHBORS", "1").lower() in {"1", "true", "yes"},
        "benign_primary_v4": get("LAPIS_BENIGN_PRIMARY_V4", traffic.BENIGN_SOURCE["ipv4"]),
        "benign_primary_v6": get("LAPIS_BENIGN_PRIMARY_V6", traffic.BENIGN_SOURCE["ipv6"]),
        "known_hosts": Path(get("LAPIS_BENCH_KNOWN_HOSTS", str(traffic.DEFAULT_KNOWN_HOSTS))),
        "reflector_ips": tuple(
            ip.strip() for ip in get("LAPIS_REFLECTOR_IPS", "198.18.200.2,198.18.200.6,198.18.200.10,198.18.200.14").split(",")
            if ip.strip()
        ),
        "ctl_socket": get("LAPIS_CTL_SOCKET", "/run/lapis/lapisd.sock"),
        "pin_dir": get("LAPIS_PIN_DIR", DEFAULT_PIN_DIR),
        "cgroup_path": get("LAPIS_TCP_OBSERVER_CGROUP", DEFAULT_CGROUP_PATH),
        "remote_repo": remote_repo,
        "remote_node1_dir": get("LAPIS_REMOTE_DIR", f"{remote_repo}/experiments/testbed/node1"),
        "ssh_user": ssh_user or get("LAPIS_BENIGN_SSH_USER", "lab"),
        "ssh_key": Path(ssh_key) if ssh_key else Path(get("LAPIS_BENIGN_SSH_KEY", str(Path.home() / ".ssh/xdp_lab_ed25519"))),
        "benign_ssh_key": (
            Path(benign_ssh_key)
            if benign_ssh_key
            else Path(get("LAPIS_BENIGN_SSH_KEY", str(Path.home() / ".ssh/xdp_lab_ed25519")))
        ),
        "lapis_run_bin": lapis_run_bin,
        "lapisctl_bin": lapisctl_bin,
        "lapis_obj": lapis_obj,
        "webui_health_url": get("LAPIS_WEBUI_HEALTH_URL", DEFAULT_WEBUI_HEALTH),
        "udp_echo_ports": tuple(int(p) for p in get("LAPIS_UDP_ECHO_PORTS", "9000,9001,9002").split(",")),
        "http_port": int(get("LAPIS_HTTP_PORT", "8080")),
        "https_port": int(get("LAPIS_HTTPS_PORT", "8443")),
        "dns_port": int(get("LAPIS_DNS_PORT", "53")),
        "nginx_status_port": int(get("LAPIS_NGINX_STATUS_PORT", "8081")),
        "dns_metrics_port": int(get("LAPIS_DNS_METRICS_PORT", "9153")),
        "udp_echo_status_port": int(get("LAPIS_UDP_ECHO_STATUS_PORT", "9190")),
        "iperf_port": int(get("LAPIS_IPERF3_PORT", "5201")),
        "require_native": get("LAPIS_REQUIRE_NATIVE_XDP", get("LAPIS_REQUIRE_NATIVE", "0")).lower() in {"1", "true", "yes"},
        "rss_mode": get("LAPIS_RSS_MODE", "4tuple"),
        "inter_run_cooldown_s": (
            float(env_map["LAPIS_INTER_RUN_COOLDOWN_S"])
            if env_map.get("LAPIS_INTER_RUN_COOLDOWN_S")
            else None
        ),
        "quiescence_timeout_s": float(get("LAPIS_QUIESCENCE_TIMEOUT_S", "70.0")),
        "step_drain_s": float(get("LAPIS_STEP_DRAIN_S", "2.0")),
        "reset_bench_services": get("LAPIS_RESET_BENCH_SERVICES", "1").lower() in {"1", "true", "yes"},
    }
    for key in ("inter_run_cooldown_s", "quiescence_timeout_s", "step_drain_s"):
        if cfg[key] is not None and cfg[key] < 0:
            raise ValueError(f"{key} must be non-negative: {cfg[key]!r}")
    management = get("LAPIS_MGMT_IFACE", "")
    for name in ("node1_if", "outside_if", "inside_if", "node3_if"):
        if not IFACE_RE.fullmatch(cfg[name]) or (management and cfg[name] == management):
            raise ValueError(f"invalid data-plane interface {name}: {cfg[name]!r}")
    if cfg["outside_if"] == cfg["inside_if"]:
        raise ValueError("outside and inside interfaces must differ")
    return cfg


def _hw_spec(protocol: dict, cfg: dict) -> dict:
    hw_name = cfg.get("hardware_profile") or "virtio_single_queue"
    return protocol.get("hardware_profiles", {}).get(hw_name, {})


def is_lapis_engine(engine: str) -> bool:
    return engine in engine_names.LAPIS_ENGINE_SPECS


def build_lapis_command(engine: str, *, topology: str, cfg: dict, log_path: Path,
                        config_file: Path, audit_path: Path,
                        allow_supervised_engines: bool = False,
                        enforce: bool = True) -> list[str]:
    """Construct the exact `lapis_run` command line for one of the 12 active LAPIS variants."""
    if engine not in engine_names.LAPIS_ENGINE_SPECS:
        raise ValueError(f"unsupported LAPIS engine selector: {engine}")
    mode, macro_engine = engine_names.LAPIS_ENGINE_SPECS[engine]
    if mode not in {"macro-only", "two-tier"}:
        raise ValueError(f"unsupported live campaign detection mode: {mode}")
    supervised = engine in engine_names.SUPERVISED_LAPIS_ENGINES
    if supervised and not allow_supervised_engines:
        raise ValueError(f"engine {engine} requires --allow-supervised-engines")
    if topology not in {"inline", "host"}:
        raise ValueError(f"lapis_run does not execute topology {topology!r}")

    cmd = ["sudo", "-n", str(cfg["lapis_run_bin"]), str(cfg["lapis_obj"])]
    if topology == "host":
        cmd.extend(["--host", cfg["outside_if"], str(log_path)])
    else:
        cmd.extend([cfg["outside_if"], cfg["inside_if"], str(log_path)])
    cmd.append("--replace-log")
    if enforce:
        cmd.append("--enforce")
    cmd.extend([
        "--detection-mode", mode,
        "--macro-engine", macro_engine,
        "--control-socket", cfg["ctl_socket"],
        "--config", str(config_file),
        "--audit", str(audit_path),
        "--pin-dir", cfg["pin_dir"],
    ])
    if topology == "host":
        cmd.extend(["--tcp-observer-cgroup", cfg["cgroup_path"]])
    if supervised:
        cmd.append("--allow-supervised-engines")
    if cfg.get("require_native"):
        cmd.append("--require-native")
    return cmd


def lapisctl_cmd(cfg: dict, *args: str) -> list[str]:
    return ["sudo", "-n", str(cfg["lapisctl_bin"]), "--socket", cfg["ctl_socket"], *args]


def run_lapisctl(runner: Runner, cfg: dict, *args: str, timeout: int = 15, check: bool = True):
    res = runner.run(lapisctl_cmd(cfg, *args), timeout=timeout)
    if check:
        out = (res.stdout or "").lstrip()
        if res.returncode != 0 or not out.startswith("OK"):
            detail = (res.stdout or "").strip() or (res.stderr or "").strip() or "no output"
            raise LapisCtlError(f"lapisctl {' '.join(args)} failed (rc={res.returncode}): {detail[:300]}")
    return res


def _commit_and_confirm(runner: Runner, cfg: dict, persist_id: str, *, timeout_s: int = 30) -> bool:
    run_lapisctl(runner, cfg, "tx", "validate", check=True)
    run_lapisctl(runner, cfg, "tx", "commit", "--timeout", str(timeout_s), "--persist", persist_id, check=True)
    ready = wait_for(
        lambda: "commit_preparing=0" in (run_lapisctl(runner, cfg, "inspect", "running", check=False).stdout or ""),
        timeout=5.0,
        runner=runner,
        step=0.1,
    )
    if not ready:
        raise LapisCtlError(f"lapisctl commit {persist_id!r} stuck in commit_preparing")
    run_lapisctl(runner, cfg, "tx", "confirm", "--persist-id", persist_id, check=True)
    def persisted():
        status = run_lapisctl(runner, cfg, "inspect", "running", check=False)
        if status.returncode != 0:
            return False
        out = status.stdout or ""
        return not any(tok in out for tok in (
            "persistence=saving", "persistence=writing", "persistence=finishing", "persistence=retrying",
        ))

    if not wait_for(persisted, timeout=5.0, runner=runner, step=0.05):
        raise LapisCtlError(f"lapisctl commit {persist_id!r} did not finish persistence")
    return True


def align_lapis_runtime(runner: Runner, cfg: dict, topology: str) -> bool:
    """Align running LAPIS protected VIP, gateway, 4 bogon allowlists, and protected UDP services."""
    gateway = cfg["gateway_host"] if topology == "host" else cfg["gateway_inline"]
    run_lapisctl(runner, cfg, "tx", "discard", check=True)
    cmds = [
        ("ddos", "ip", "protected", cfg["vip_v4"]),
        ("ddos", "ip", "gateway", gateway),
        ("ddos", "allow", "0", "198.18.10.0", "255.255.255.0"),
        ("ddos", "allow", "1", "100.64.24.0", "255.255.255.0"),
        ("ddos", "allow", "2", "198.19.0.0", "255.255.0.0"),
        ("ddos", "allow", "3", "198.18.200.0", "255.255.255.0"),
        ("net", "service", "add", cfg["vip_v4"], str(cfg["dns_port"]), "udp", "server"),
    ]
    for port in cfg["udp_echo_ports"]:
        cmds.append(("net", "service", "add", cfg["vip_v4"], str(port), "udp", "server"))
    for args in cmds:
        run_lapisctl(runner, cfg, *args, check=True)
    return _commit_and_confirm(runner, cfg, "live-align")


def _find_child_pids(runner: Runner, parent_pid: int, *, max_depth: int = 8) -> list[int]:
    if not isinstance(parent_pid, int) or parent_pid <= 0:
        return []
    descendants: list[int] = []
    seen: set[int] = {parent_pid}
    frontier: list[tuple[int, int]] = [(parent_pid, 0)]
    while frontier:
        cur, depth = frontier.pop(0)
        if depth >= max_depth:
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
    return descendants


def _find_lapis_pids_by_socket(runner: Runner, ctl_socket: str | None) -> list[int]:
    if not ctl_socket:
        return []
    pattern = f"lapis_run.*--control-socket {ctl_socket}"
    res = runner.run(["pgrep", "-f", pattern], timeout=5)
    if res.returncode != 0:
        return []
    return [int(tok) for tok in re.findall(r"\d+", res.stdout or "") if int(tok) > 0]


def _kill_lapis_process_hard(runner: Runner, proc, *, ctl_socket: str | None = None) -> list[int]:
    """Send SIGKILL directly to the real child/grandchild lapis_run process(es) under sudo and confirm death."""
    parent_pid = getattr(proc, "pid", None)
    killed: list[int] = []
    killed_set: set[int] = set()
    if isinstance(parent_pid, int) and parent_pid > 0:
        descendants = _find_child_pids(runner, parent_pid)
        for lvl_parent in (*reversed(descendants), parent_pid):
            runner.run(["sudo", "-n", "pkill", "-KILL", "-P", str(lvl_parent)], timeout=10)
        for cpid in reversed(descendants):
            runner.run(["sudo", "-n", "kill", "-KILL", str(cpid)], timeout=10)
            if cpid not in killed_set:
                killed.append(cpid)
                killed_set.add(cpid)
        for spid in _find_lapis_pids_by_socket(runner, ctl_socket):
            runner.run(["sudo", "-n", "kill", "-KILL", str(spid)], timeout=10)
            if spid not in killed_set:
                killed.append(spid)
                killed_set.add(spid)
        runner.run(["sudo", "-n", "kill", "-KILL", str(parent_pid)], timeout=10)
        if not killed:
            killed.append(parent_pid)
            killed_set.add(parent_pid)
        wait_for(
            lambda: (not _find_child_pids(runner, parent_pid))
            and (not _find_lapis_pids_by_socket(runner, ctl_socket))
            and all(runner.run(["sudo", "-n", "kill", "-0", str(cpid)], timeout=5).returncode != 0
                    for cpid in killed),
            timeout=5.0,
            runner=runner,
            step=0.05,
        )
    if proc is not None:
        with suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=5)
    return killed


def terminate_process(runner: Runner, proc) -> None:
    if proc is None:
        return
    if proc.poll() is not None:
        return
    pid = getattr(proc, "pid", None)
    if isinstance(pid, int) and pid > 0:
        descendants = _find_child_pids(runner, pid)
        for cpid in reversed(descendants):
            runner.run(["sudo", "-n", "kill", "-TERM", str(cpid)], timeout=10)
        if descendants:
            runner.run(["sudo", "-n", "pkill", "-TERM", "-P", str(pid)], timeout=10)
    try:
        proc.terminate()
    except PermissionError:
        if isinstance(pid, int) and pid > 0:
            runner.run(["sudo", "-n", "kill", "-TERM", str(pid)], timeout=10)
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        _kill_lapis_process_hard(runner, proc)


def _cleanup_orphan_lapis_run(runner: Runner, cfg: dict) -> None:
    """Ensure no orphaned child/grandchild lapis_run still holds the control socket."""
    ctl_sock = str(cfg.get("ctl_socket") or "/run/lapis/lapisd.sock")
    pattern = f"lapis_run.*--control-socket {ctl_sock}"
    res = runner.run(["sudo", "-n", "pkill", "-TERM", "-f", pattern], timeout=10)
    if res.returncode == 0:
        runner.sleep(0.5)
        runner.run(["sudo", "-n", "pkill", "-KILL", "-f", pattern], timeout=10)


def _cleanup_orphan_baselines(runner: Runner) -> None:
    """Terminate any orphaned benchmark comparator daemons left behind by interrupted runs."""
    if isinstance(runner, DryRunner):
        return
    # Use exact comm matching (`-x`) for `xdpfw` (avoids self-killing `--engines xdpfw`) and
    # bracketed regexes (`[x]...`) for `-f` so `sudo pkill` never matches its own command line.
    targets: tuple[tuple[str, str], ...] = (
        ("-f", "[s]uricata.*suricata\\.yaml"),
        ("-f", "[s]nort.*snort_lapis"),
        ("-f", "[e]bpf_firewall_userspace"),
        ("-x", "xdpfw"),
    )
    killed = False
    for flag, pat in targets:
        if runner.run(["sudo", "-n", "pkill", "-TERM", flag, pat], timeout=10).returncode == 0:
            killed = True
    if killed:
        runner.sleep(0.5)
        for flag, pat in targets:
            runner.run(["sudo", "-n", "pkill", "-KILL", flag, pat], timeout=10)


def stop_system_lapisd(runner: Runner) -> bool:
    """Stop system lapisd.service if active so benchmark lapis_run owns /run/lapis/lapisd.sock."""
    chk = runner.run(["systemctl", "is-active", "--quiet", "lapisd.service"], timeout=5)
    if chk.returncode != 0:
        return False
    res = runner.run(["sudo", "-n", "systemctl", "stop", "lapisd.service"], timeout=20)
    if res.returncode != 0:
        raise RuntimeError(f"failed to stop lapisd.service (rc={res.returncode}): {(res.stderr or '').strip()}")
    return True


def restore_system_lapisd(runner: Runner, was_active: bool) -> None:
    if was_active:
        res = runner.run(["sudo", "-n", "systemctl", "start", "lapisd.service"], timeout=20)
        if res.returncode != 0:
            raise RuntimeError(f"failed to restore lapisd.service (rc={res.returncode}): {(res.stderr or '').strip()}")


def reset_bpf_pin_dir(runner: Runner, cfg: dict) -> None:
    """Clear stale pinned bpffs maps/links under /sys/fs/bpf/lapis* between independent runs."""
    path = Path(cfg.get("pin_dir") or "").resolve()
    if path.parent != Path("/sys/fs/bpf") or not re.fullmatch(r"lapis(?:[-_.][A-Za-z0-9_.-]+)?", path.name):
        raise ValueError(f"refusing to reset unexpected pin_dir: {path!s}")
    runner.run(["sudo", "-n", "rm", "-rf", "--", str(path)], timeout=15)


def detach_stale_xdp(runner: Runner, cfg: dict, *, topology: str = "inline") -> None:
    """Ensure no stale XDP program or pinned LAPIS links remain attached before running comparators."""
    reset_bpf_pin_dir(runner, cfg)
    for table in ("lapis_bench", "lapis_nfq"):
        runner.run(["sudo", "-n", "nft", "delete", "table", "inet", table], timeout=10)
    runner.run(["sudo", "-n", "nft", "delete", "table", "netdev", baselines.ACL_SCALE_TABLE], timeout=10)
    ifaces = [cfg["outside_if"]]
    if topology == "inline" and cfg.get("inside_if"):
        ifaces.append(cfg["inside_if"])
    xdp_loader = manifest.ROOT / "third_party" / "xdp_tools" / "xdp-loader" / "xdp-loader"
    for iface in ifaces:
        if xdp_loader.is_file():
            runner.run(["sudo", "-n", str(xdp_loader), "unload", "-a", iface], timeout=10)
        runner.run(["sudo", "-n", "ip", "link", "set", "dev", iface, "xdp", "off"], timeout=10)
        runner.run(["sudo", "-n", "ip", "link", "set", "dev", iface, "xdpgeneric", "off"], timeout=10)


def _source_ip_ground_truth(ip_str: str) -> int:
    """Classify an observed IPv4/IPv6 source strictly against the SSOT benign vs attacker pools."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return 1
    if isinstance(addr, ipaddress.IPv4Address):
        if addr in ipaddress.IPv4Network("198.18.10.0/24"):
            return 0
        if addr in ipaddress.IPv4Network("100.64.24.0/24"):
            last_octet = int(addr) & 0xFF
            return 0 if 10 <= last_octet <= 41 else 1
        return 1
    if addr in ipaddress.IPv6Network("2001:2:0:10::/64"):
        return 0
    if addr in ipaddress.IPv6Network("2001:2:0:64::/64"):
        low16 = int(addr) & 0xFFFF
        return 0 if 0x10 <= low16 <= 0x2F else 1
    return 1


def _build_micro_source_classification(ddos_srcs: list[dict], families: list[str], *,
                                       cohort_roster: dict[str, int] | None = None,
                                       truncated: bool = False,
                                       ev_v5_src: list[dict] | None = None) -> dict:
    """Build honest per-source classification via left-join onto an independent cohort roster."""
    _act_rank = {"pass": 0, "probation": 1, "block": 2}
    detections: dict[str, dict] = {}
    for row in ddos_srcs:
        ip_s = str(row.get("ip") or "").strip()
        if not ip_s:
            continue
        detections[ip_s] = {
            "ip": ip_s,
            "action": str(row.get("action") or "pass"),
            "loda_score": float(row.get("loda_score", 0)),
        }
    for row in ev_v5_src or ():
        ip_s = str(row.get("src_ip") or row.get("ip") or "").strip()
        act = str(row.get("src_action") or row.get("action") or "").strip()
        if not ip_s or act not in _act_rank:
            continue
        score = float(row.get("loda_score", 0))
        prev = detections.get(ip_s)
        if prev is None:
            detections[ip_s] = {"ip": ip_s, "action": act, "loda_score": score}
        else:
            if _act_rank.get(act, 0) > _act_rank.get(prev["action"], 0):
                prev["action"] = act
            if score > prev["loda_score"]:
                prev["loda_score"] = score

    micro_labels: list[int] = []
    micro_preds: list[int] = []
    micro_scores: list[float] = []
    unknown_due_to_truncation = 0
    unattributed_sources: list[str] = []

    if cohort_roster is not None:
        roster = dict(cohort_roster)
        for fam in families:
            benign_ip = traffic.BENIGN_SOURCE.get(fam)
            if benign_ip and benign_ip not in roster:
                roster[benign_ip] = 0
        for ip_s, label in sorted(roster.items()):
            det = detections.get(ip_s)
            if det is None:
                if truncated:
                    unknown_due_to_truncation += 1
                    continue
                micro_labels.append(int(label))
                micro_preds.append(0)
                micro_scores.append(0.0)
            else:
                micro_labels.append(int(label))
                micro_preds.append(1 if det["action"] in {"block", "probation"} else 0)
                micro_scores.append(det["loda_score"] / 1000.0)
        unattributed_sources = sorted(ip_s for ip_s in detections if ip_s not in roster)
        eligible = len(roster)
        observed = len(micro_labels)
        return {
            "labels": micro_labels,
            "predictions": micro_preds,
            "scores": micro_scores,
            "truncated": bool(truncated),
            "eligible_sources": eligible,
            "observed_sources": observed,
            "coverage": (observed / eligible) if eligible > 0 else None,
            "unknown_due_to_truncation": unknown_due_to_truncation,
            "unattributed_sources": unattributed_sources,
        }

    flagged_ips: set[str] = set()
    for ip_s, det in detections.items():
        flagged_ips.add(ip_s)
        micro_labels.append(_source_ip_ground_truth(ip_s))
        micro_preds.append(1 if det["action"] in {"block", "probation"} else 0)
        micro_scores.append(det["loda_score"] / 1000.0)
    for fam in families:
        benign_ip = traffic.BENIGN_SOURCE.get(fam)
        if benign_ip and benign_ip not in flagged_ips:
            micro_labels.append(0)
            micro_preds.append(0)
            micro_scores.append(0.0)
    return {
        "labels": micro_labels,
        "predictions": micro_preds,
        "scores": micro_scores,
        "truncated": bool(truncated),
    }


def sync_node1_bundle(runner: Runner, cfg: dict, *, root: Path = manifest.ROOT) -> dict:
    """Synchronize campaign, benchmark helpers, protocol v2, node1/common scripts, and config.env to node1."""
    rel_paths = (
        "experiments/benchmarks/campaign",
        "experiments/benchmarks/__init__.py",
        "experiments/benchmarks/baselines.py",
        "experiments/benchmarks/engine_names.py",
        "experiments/benchmarks/eval_stats.py",
        "experiments/protocols/eval_protocol.json",
        "experiments/testbed/node1",
        "experiments/testbed/common",
    )
    stale_files = ("node1_gen.py", "attack_profiles.py")
    archived_files: list[str] = []

    def _filter(ti: tarfile.TarInfo):
        parts = Path(ti.name).parts
        if "__pycache__" in parts or ti.name.endswith((".pyc", ".pyo")):
            return None
        if len(parts) >= 4 and parts[:3] == ("experiments", "testbed", "node1") and parts[-1] in stale_files:
            return None
        return ti

    with tempfile.TemporaryDirectory(prefix="lapis_node1_sync_") as tmpdir:
        local_tar = Path(tmpdir) / "node1_bundle.tar.gz"
        with tarfile.open(local_tar, "w:gz") as tf:
            for rel in rel_paths:
                src = root / rel
                if not src.exists():
                    raise FileNotFoundError(f"missing required node1 sync path: {src}")
                tf.add(src, arcname=rel, filter=_filter)
                archived_files.append(rel)
            cfg_src = Path(cfg["config_path"]) if cfg.get("config_path") else (root / "experiments/testbed/config.env")
            if cfg_src.is_file():
                tf.add(cfg_src, arcname="experiments/testbed/config.env")
                archived_files.append("experiments/testbed/config.env")

        remote_tar = f"/tmp/lapis_node1_bundle_{os.getpid()}.tar.gz"
        put_res = runner.put(cfg["node1_ssh"], local_tar, remote_tar)
        if put_res.returncode != 0:
            raise RuntimeError(f"failed to upload node1 bundle (rc={put_res.returncode}): {(put_res.stderr or '').strip()}")
        remote_repo = shlex.quote(cfg["remote_repo"])
        remote_n1 = shlex.quote(cfg["remote_node1_dir"])
        stale_rm = " ".join(f"{remote_n1}/{name}" for name in stale_files)
        extract_cmd = (
            f"mkdir -p {remote_repo} && "
            f"tar -xzf {shlex.quote(remote_tar)} -C {remote_repo} && "
            f"rm -f {shlex.quote(remote_tar)} {stale_rm}"
        )
        ext_res = runner.ssh(cfg["node1_ssh"], ["bash", "-lc", extract_cmd], timeout=60)
        if ext_res.returncode != 0:
            raise RuntimeError(f"failed to extract node1 bundle (rc={ext_res.returncode}): {(ext_res.stderr or '').strip()}")
    return {"synced_paths": archived_files, "removed_stale": list(stale_files)}


def prepare_node1_known_hosts(runner: Runner, cfg: dict) -> None:
    """Pre-populate isolated benchmark known_hosts on node1 for VIP SSH port 2222."""
    kh = shlex.quote(str(cfg["known_hosts"]))
    v4 = shlex.quote(str(cfg["vip_v4"]))
    v6 = shlex.quote(str(cfg["vip_v6"]))
    cmd = (
        f"rm -f {kh} && "
        f"(ssh-keyscan -T 3 -p 2222 {v4} {v6} 2>/dev/null || true) > {kh} && "
        f"chmod 600 {kh}"
    )
    runner.ssh(cfg["node1_ssh"], ["bash", "-lc", cmd], timeout=20)


@dataclass
class EngineHandle:
    engine: str
    topology: str
    is_lapis: bool
    work_dir: Path
    log_path: Path | None = None
    proc: object = None
    command: list[str] = field(default_factory=list)
    capabilities: dict[str, bool] = field(default_factory=dict)
    xdp_attach_mode: dict[str, str | None] = field(default_factory=dict)
    unexpected_crash: bool = False

    def check_alive(self) -> bool:
        if self.proc is None:
            return True
        if self.proc.poll() is not None:
            self.unexpected_crash = True
            return False
        return True


_XDP_FILTER_DISJOINT_V4_SCENARIOS = frozenset({
    "S1.3", "S2.3", "S2.4", "S2.4b", "S3.1", "S3.2", "S3.3", "S9.2",
})


def _xdp_filter_attacker_ips(run: dict, cfg: dict, fallback=DEFAULT_ATTACKER_IPS) -> tuple[str, ...]:
    """Select the exact oracle attacker IP set matching a scenario's traffic generator pools."""
    scenario = run.get("scenario", "")
    variant = run.get("variant", "")
    if scenario in {"S1.1", "S1.2", "S4.1", "S4.4", "S6.1", "S6.2"} or (scenario == "S9.2" and variant == "H1"):
        return ()
    families = set(scenarios.supported_families(run))
    ips: list[str] = []
    if scenario in {"S2.5", "S2.6", "S3.1"}:
        # Include both configured /30 reflectors and full traffic.REFLECTOR_V4_POOL (16 IPs) used by traffic.py.
        ips.extend(cfg.get("reflector_ips") or ())
        ips.extend(traffic.REFLECTOR_V4_POOL)
        if scenario == "S3.1":
            if "ipv4" in families:
                ips.extend(_build_disjoint_attacker_pool(4096))
            if "ipv6" in families:
                ips.extend(traffic.BOTNET_V6_SAMPLE)
    elif scenario in {"S7.1", "S7.2"}:
        ips.extend(traffic.CGNAT_BOT_V4_POOL)
    else:
        if "ipv4" in families:
            if scenario in _XDP_FILTER_DISJOINT_V4_SCENARIOS:
                ips.extend(_build_disjoint_attacker_pool(4096))
            else:
                ips.extend(traffic.BOTNET_V4_SAMPLE)
        if "ipv6" in families:
            ips.extend(traffic.BOTNET_V6_SAMPLE)
    if not ips and fallback:
        ips.extend(fallback)
    return tuple(dict.fromkeys(str(ip) for ip in ips))


@contextmanager
def activate_engine(protocol: dict, run: dict, *, work_dir: Path, cfg: dict,
                    runner: Runner, attacker_source_ips=None):
    """Manage full lifecycle of any of the 22 active engine configurations."""
    engine = run["engine"]
    topology = run["topology"]
    work_dir.mkdir(parents=True, exist_ok=True)
    if topology == "offline":
        yield EngineHandle(engine=engine, topology=topology, is_lapis=is_lapis_engine(engine),
                           work_dir=work_dir)
        return

    if is_lapis_engine(engine):
        artifact_log = work_dir / "lapis_telemetry.jsonl"
        history_setting = os.environ.get("LAPIS_BENCHMARK_HISTORY_DIR", str(DEFAULT_BENCHMARK_HISTORY))
        history_dir = Path(history_setting)
        publish_history = (not isinstance(runner, DryRunner) and bool(history_setting)
                           and os.access(history_dir, os.W_OK | os.X_OK))
        log_path = artifact_log
        if publish_history:
            # A fresh pathname keeps previous attempts and their index cursors intact.
            with tempfile.NamedTemporaryFile(prefix=f"{run['run_id']}-", suffix=".jsonl",
                                             dir=history_dir, delete=False) as stream:
                log_path = Path(stream.name)
            log_path.chmod(0o640)
        lapisd_was_active = stop_system_lapisd(runner)
        cfg_file = work_dir / "lapis_cfg.bin"
        audit_path = work_dir / "lapis_audit.jsonl"
        cmd = build_lapis_command(
            engine,
            topology=topology,
            cfg=cfg,
            log_path=log_path,
            config_file=cfg_file,
            audit_path=audit_path,
            allow_supervised_engines=bool(run.get("allow_supervised_engines")),
            enforce=(run.get("scenario") != "S1.2"),
        )
        if publish_history:
            cmd[2:2] = ["-u", "root", "-g", "lapis-audit"]
            cmd[cmd.index("--replace-log")] = "--append-log"
            cmd.append("--console-logs")
            print(f"Benchmark History telemetry: {log_path}", flush=True)
        stderr_path = work_dir / "lapis_run_stderr.log"
        proc = None
        handle = EngineHandle(
            engine=engine,
            topology=topology,
            is_lapis=True,
            work_dir=work_dir,
            log_path=log_path,
            proc=None,
            command=cmd,
        )
        try:
            reset_bpf_pin_dir(runner, cfg)
            proc = runner.popen(cmd, stderr_path=stderr_path)
            handle.proc = proc
            ready = wait_for(
                lambda: (proc is None or proc.poll() is None)
                and run_lapisctl(runner, cfg, "inspect", "status", check=False).returncode == 0,
                timeout=15.0,
                runner=runner,
                step=0.2,
            )
            if not ready:
                handle.unexpected_crash = True
                err_tail = ""
                if stderr_path.is_file():
                    err_tail = stderr_path.read_text(encoding="utf-8", errors="replace").strip()[-400:]
                raise RuntimeError(f"lapis_run failed readiness check for {engine}" + (f": {err_tail}" if err_tail else ""))
            align_lapis_runtime(runner, cfg, topology)
            if not isinstance(runner, DryRunner):
                interfaces = [cfg["outside_if"]]
                if topology == "inline":
                    interfaces.append(cfg["inside_if"])
                for iface in interfaces:
                    handle.xdp_attach_mode[iface] = baselines.read_xdp_attach_mode(runner, iface)
                if cfg.get("require_native") and any(mode != "native" for mode in handle.xdp_attach_mode.values()):
                    raise RuntimeError(f"LAPIS requires native XDP: {handle.xdp_attach_mode}")
            yield handle
        finally:
            terminate_process(runner, handle.proc)
            _cleanup_orphan_lapis_run(runner, cfg)
            reset_bpf_pin_dir(runner, cfg)
            restore_system_lapisd(runner, lapisd_was_active)
            if publish_history:
                # Preserve the normal artifact path and retain the published
                # inode for the WebUI indexer. Copy rotations with original names.
                for suffix in ("", *(f".lapis-{i}" for i in range(1, 5))):
                    source = log_path.with_name(log_path.name + suffix)
                    if source.is_file():
                        target = artifact_log.with_name(artifact_log.name + suffix)
                        with tempfile.NamedTemporaryFile(dir=work_dir, delete=False) as output:
                            staged = Path(output.name)
                            try:
                                subprocess.run(["sudo", "-n", "cat", str(source)], stdout=output, check=True)
                                staged.replace(target)
                            finally:
                                staged.unlink(missing_ok=True)
        return

    caps = dict(baselines.BASELINE_CAPABILITIES[engine])
    if not caps.get(topology, False):
        raise ValueError(f"baseline {engine} does not support topology {topology}")
    active_families = scenarios.supported_families(run)
    if not active_families or all(not caps.get(f, False) for f in active_families):
        raise ValueError(f"baseline {engine} is unsupported for {run['scenario']} ({active_families})")

    hook = "input" if topology == "host" else "forward"
    vip6 = cfg["vip_v6"] if caps.get("ipv6") else None
    detach_stale_xdp(runner, cfg, topology=topology)
    handle = EngineHandle(
        engine=engine,
        topology=topology,
        is_lapis=False,
        work_dir=work_dir,
        capabilities=caps,
    )
    if engine in {"nftables", "nftables-tuned"} and run["scenario"] == "S6.2":
        with baselines.activate_nft_acl_scale(runner, cfg["outside_if"], int(run["variant"]), work_dir):
            yield handle
        return
    queue_count = None
    if engine in {"suricata", "suricata-tuned", "snort3", "snort3-tuned"}:
        queue_count = baselines.detect_nic_rx_queues(cfg["outside_if"])
    effective_xdp_filter_ips = ()
    if engine == "xdp-filter" and run.get("scenario") not in {"S1.1", "S1.2"}:
        effective_xdp_filter_ips = (
            tuple(attacker_source_ips)
            if attacker_source_ips is not None
            else _xdp_filter_attacker_ips(run, cfg)
        )
    with baselines.activate_baseline(
        engine,
        work_dir,
        cfg["outside_if"],
        cfg["inside_if"] if topology == "inline" else None,
        runner,
        protected_ip=cfg["vip_v4"],
        protected_ip6=vip6,
        hook=hook,
        ips_mode="nfq",
        fail_open=False,
        queue_count=queue_count,
        require_native=bool(cfg.get("require_native")),
        attacker_source_ips=effective_xdp_filter_ips,
    ) as baseline_files:
        if isinstance(baseline_files, dict) and baseline_files.get("_proc") is not None:
            handle.proc = baseline_files["_proc"]
        if engine in {"xdpfw", "ebpf-firewall", "xdp-filter"} and not isinstance(runner, DryRunner):
            iface = cfg["outside_if"]
            handle.xdp_attach_mode[iface] = baselines.read_xdp_attach_mode(runner, iface)
        yield handle


def run_preflight_check(runner: Runner, cfg: dict, topology: str) -> dict:
    if topology == "offline":
        return {"ok": True, "mode": "offline", "returncode": 0}
    expect_mode = "host-2vm" if topology == "host" else "inline-3vm"
    cmd = [
        "bash", str(cfg["setup_script"]),
        "--mode", "check",
        "--expect-mode", expect_mode,
        "--config", str(cfg["config_path"]),
    ]
    res = runner.run(cmd, timeout=60)
    return {
        "ok": res.returncode == 0,
        "mode": expect_mode,
        "returncode": res.returncode,
        "stdout": (res.stdout or "")[-2000:],
        "stderr": (res.stderr or "")[-2000:],
    }


def switch_testbed_topology(runner: Runner, cfg: dict, target_mode: str) -> subprocess.CompletedProcess:
    if target_mode not in {"inline-3vm", "host-2vm"}:
        raise ValueError(f"unsupported topology mode: {target_mode}")
    cmd = [
        "bash", str(cfg["setup_script"]),
        "--mode", target_mode,
        "--no-lapis-config",
        "--config", str(cfg["config_path"]),
    ]
    # Pass --skip-install only when required local target binaries are already installed for host-2vm.
    if target_mode != "host-2vm" or (
        Path("/usr/local/bin/coredns").is_file() and Path("/usr/local/bin/lapis-udp-echo-srv").is_file()
    ):
        cmd.append("--skip-install")
    return runner.run(cmd, timeout=180)


def capture_ethtool_k(runner: Runner, cfg: dict, topology: str) -> dict[str, str]:
    if topology == "offline":
        return {}
    snapshots = {}
    res_n1 = runner.ssh(cfg["node1_ssh"], ["ethtool", "-k", cfg["node1_if"]], timeout=15)
    snapshots[f"node1:{cfg['node1_if']}"] = (res_n1.stdout or "").strip()
    res_n2_out = runner.run(["ethtool", "-k", cfg["outside_if"]], timeout=15)
    snapshots[f"node2:{cfg['outside_if']}"] = (res_n2_out.stdout or "").strip()
    if topology == "inline":
        res_n2_in = runner.run(["ethtool", "-k", cfg["inside_if"]], timeout=15)
        snapshots[f"node2:{cfg['inside_if']}"] = (res_n2_in.stdout or "").strip()
        res_n3 = runner.ssh(cfg["node3_ssh"], ["ethtool", "-k", cfg["node3_if"]], timeout=15)
        snapshots[f"node3:{cfg['node3_if']}"] = (res_n3.stdout or "").strip()
    return snapshots


def _parse_int_lines_strict(text: str, keys: tuple[str, ...]) -> tuple[dict[str, int], list[str], list[str]]:
    values = [int(tok) for tok in re.findall(r"\d+", text or "")]
    parsed: dict[str, int] = {}
    present: list[str] = []
    errors: list[str] = []
    for i, k in enumerate(keys):
        if i < len(values):
            parsed[k] = values[i]
            present.append(k)
        else:
            errors.append(f"missing_field:{k}")
    return parsed, present, errors


def _parse_int_lines(text: str, keys: tuple[str, ...]) -> dict[str, int]:
    values = [int(tok) for tok in re.findall(r"\d+", text or "")]
    return {k: (values[i] if i < len(values) else 0) for i, k in enumerate(keys)}


def _parse_tc_qdisc_drops(text: str) -> int:
    return sum(int(m.group(1)) for m in _TC_DROP_RE.finditer(text or ""))


def read_node1_tx_snapshot(runner: Runner, cfg: dict) -> dict:
    iface = cfg["node1_if"]
    ts = time.monotonic()
    stat_res = runner.ssh(
        cfg["node1_ssh"],
        [
            "cat",
            f"/sys/class/net/{iface}/statistics/tx_packets",
            f"/sys/class/net/{iface}/statistics/tx_bytes",
            f"/sys/class/net/{iface}/statistics/tx_dropped",
        ],
        timeout=15,
    )
    errors: list[str] = []
    stats, present, parse_err = _parse_int_lines_strict(
        stat_res.stdout if stat_res.returncode == 0 else "",
        ("tx_packets", "tx_bytes", "tx_dropped"),
    )
    if stat_res.returncode != 0:
        errors.append(f"node1_sysfs_rc={stat_res.returncode}")
    errors.extend(f"node1:{e}" for e in parse_err)
    tc_res = runner.ssh(cfg["node1_ssh"], ["tc", "-s", "qdisc", "show", "dev", iface], timeout=15)
    eth_res = runner.ssh(cfg["node1_ssh"], ["ethtool", "-S", iface], timeout=15)
    proc_res = runner.ssh(cfg["node1_ssh"], ["cat", "/proc/stat"], timeout=15)
    if tc_res.returncode == 0:
        stats["qdisc_dropped"] = _parse_tc_qdisc_drops(tc_res.stdout)
        present.append("qdisc_dropped")
    else:
        errors.append(f"node1_qdisc_rc={tc_res.returncode}")
    stats["ethtool_s"] = (eth_res.stdout or "")[:2000]
    if proc_res.returncode == 0 and proc_res.stdout:
        stats["proc_stat"] = proc_res.stdout
    stats["_meta"] = {
        "ok": not errors,
        "errors": errors,
        "present_fields": present,
        "source_id": f"node1:{iface}",
        "monotonic_s": ts,
    }
    return stats


def _parse_driver_stats(output):
    out = {}
    q_rx_packets = 0
    q_xdp_drops = 0
    q_xdp_tx = 0
    saw_q_rx = saw_q_drop = saw_q_tx = False
    for name, value in re.findall(r"^\s*([A-Za-z0-9_.-]+):\s*(\d+)\s*$", output or "", re.M):
        v = int(value)
        if name in {"rx_packets", "rx_missed_errors", "xdp_drop", "rx_xdp_drop", "xdp_tx", "rx_xdp_tx"}:
            out[name] = v
        elif re.fullmatch(r"rx_queue_\d+_packets", name):
            q_rx_packets += v
            saw_q_rx = True
        elif re.fullmatch(r"rx_queue_\d+_xdp_drops?", name):
            q_xdp_drops += v
            saw_q_drop = True
        elif re.fullmatch(r"rx_queue_\d+_xdp_tx", name):
            q_xdp_tx += v
            saw_q_tx = True
    if "rx_packets" not in out and saw_q_rx:
        out["rx_packets"] = q_rx_packets
    if "xdp_drop" not in out:
        if "rx_xdp_drop" in out:
            out["xdp_drop"] = out["rx_xdp_drop"]
        elif saw_q_drop:
            out["xdp_drop"] = q_xdp_drops
    if "xdp_tx" not in out:
        if "rx_xdp_tx" in out:
            out["xdp_tx"] = out["rx_xdp_tx"]
        elif saw_q_tx:
            out["xdp_tx"] = q_xdp_tx
    return out


def _udp_queue_drops(output, ports):
    total = 0
    readable = False
    for line in (output or "").splitlines():
        if "local_address" in line:
            readable = True
            continue
        columns = line.split()
        if readable and len(columns) >= 13 and int(columns[1].rsplit(":", 1)[1], 16) in ports:
            total += int(columns[-1])
    return total if readable else None


def _parse_proc_snmp_ip(text: str) -> dict[str, int]:
    """Parse Linux /proc/net/snmp Ip counters (e.g. ReasmReqds, ReasmFails, ReasmTimeout)."""
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip().startswith("Ip:")]
    if len(lines) < 2:
        return {}
    keys = lines[0].split()[1:]
    vals = lines[1].split()[1:]
    out: dict[str, int] = {}
    for k, v in zip(keys, vals):
        try:
            out[k] = int(v)
        except ValueError:
            continue
    return out


def read_node2_snapshot(runner: Runner, cfg: dict, *, is_lapis: bool, topology: str) -> dict:
    out_if = cfg["outside_if"]
    in_if = cfg["inside_if"]
    ts = time.monotonic()
    errors: list[str] = []
    present: list[str] = []
    out_res = runner.run(
        [
            "cat",
            f"/sys/class/net/{out_if}/statistics/rx_packets",
            f"/sys/class/net/{out_if}/statistics/rx_bytes",
            f"/sys/class/net/{out_if}/statistics/rx_dropped",
        ],
        timeout=10,
    )
    out_vals, out_present, out_err = _parse_int_lines_strict(
        out_res.stdout if out_res.returncode == 0 else "",
        ("rx_packets", "rx_bytes", "rx_dropped"),
    )
    if out_res.returncode != 0:
        errors.append(f"node2_outside_rc={out_res.returncode}")
    errors.extend(f"node2_outside:{e}" for e in out_err)
    present.extend(f"outside.{k}" for k in out_present)
    snap: dict = {"outside": out_vals}
    eth = runner.run(["ethtool", "-S", out_if], timeout=10)
    snap["nic_stats"] = _parse_driver_stats(eth.stdout) if eth.returncode == 0 else {}
    if topology == "inline":
        in_res = runner.run(
            [
                "cat",
                f"/sys/class/net/{in_if}/statistics/tx_packets",
                f"/sys/class/net/{in_if}/statistics/tx_bytes",
            ],
            timeout=10,
        )
        in_vals, in_present, in_err = _parse_int_lines_strict(
            in_res.stdout if in_res.returncode == 0 else "",
            ("tx_packets", "tx_bytes"),
        )
        if in_res.returncode != 0:
            errors.append(f"node2_inside_rc={in_res.returncode}")
        errors.extend(f"node2_inside:{e}" for e in in_err)
        present.extend(f"inside.{k}" for k in in_present)
        snap["inside"] = in_vals
    else:
        snap["inside"] = {"tx_packets": 0, "tx_bytes": 0}
    proc_res = runner.run(["cat", "/proc/stat"], timeout=10)
    snap["proc_stat"] = proc_res.stdout or ""
    snmp_res = runner.run(["cat", "/proc/net/snmp"], timeout=10)
    if snmp_res.returncode == 0 and snmp_res.stdout:
        snap["ip_snmp"] = _parse_proc_snmp_ip(snmp_res.stdout)
    verdict_ok = True
    why_ok = True
    if is_lapis:
        v_res = runner.run(
            ["sudo", "-n", "bpftool", "-j", "map", "dump", "pinned", f"{cfg['pin_dir']}/maps/verdict_stats"],
            timeout=10,
        )
        try:
            if v_res.returncode == 0 and (v_res.stdout or "").strip():
                snap["verdict"] = bpf_metrics.parse_verdict_dump_directional(
                    json.loads(v_res.stdout), strict=True, topology=topology,
                )
                present.append("verdict")
            else:
                snap["verdict"] = {}
                verdict_ok = False
                errors.append(f"node2_verdict_rc={v_res.returncode}")
        except ValueError as exc:
            snap["verdict"] = {}
            verdict_ok = False
            errors.append(f"node2_verdict_parse:{exc}")
        w_res = runner.run(
            ["sudo", "-n", "bpftool", "-j", "map", "lookup", "pinned", f"{cfg['pin_dir']}/maps/why_cnt", "key", "0", "0", "0", "0"],
            timeout=10,
        )
        try:
            if w_res.returncode == 0 and (w_res.stdout or "").strip():
                snap["why"] = bpf_metrics.parse_why_lookup(json.loads(w_res.stdout))
                present.append("why")
            else:
                snap["why"] = {}
                why_ok = False
                errors.append(f"node2_why_rc={w_res.returncode}")
        except ValueError as exc:
            snap["why"] = {}
            why_ok = False
            errors.append(f"node2_why_parse:{exc}")
    snap["_meta"] = {
        "ok": not errors,
        "errors": errors,
        "present_fields": present,
        "source_id": f"node2:{out_if}:{in_if if topology == 'inline' else 'host'}",
        "monotonic_s": ts,
        "verdict_ok": verdict_ok,
        "why_ok": why_ok,
    }
    return snap


def read_node3_snapshot(runner: Runner, cfg: dict, topology: str) -> dict:
    oob_ip = cfg["mgmt_node2_ip"] if topology == "host" else cfg["mgmt_node3_ip"]
    ts = time.monotonic()
    errors: list[str] = []
    present: list[str] = []
    snap: dict = {"oob_ip": oob_ip}
    if topology == "inline":
        iface = cfg["node3_if"]
        rx_res = runner.ssh(
            cfg["node3_ssh"],
            [
                "cat",
                f"/sys/class/net/{iface}/statistics/rx_packets",
                f"/sys/class/net/{iface}/statistics/rx_bytes",
                f"/sys/class/net/{iface}/statistics/rx_dropped",
            ],
            timeout=15,
        )
        nic_vals, nic_present, nic_err = _parse_int_lines_strict(
            rx_res.stdout if rx_res.returncode == 0 else "",
            ("rx_packets", "rx_bytes", "rx_dropped"),
        )
        if rx_res.returncode != 0:
            errors.append(f"node3_nic_rc={rx_res.returncode}")
        errors.extend(f"node3_nic:{e}" for e in nic_err)
        present.extend(f"nic.{k}" for k in nic_present)
        snap["nic"] = nic_vals
        stat_res = runner.ssh(cfg["node3_ssh"], ["cat", "/proc/stat"], timeout=15)
        snap["proc_stat"] = stat_res.stdout or ""
        eth_res = runner.ssh(cfg["node3_ssh"], ["ethtool", "-S", iface], timeout=15)
        snap["nic_stats"] = _parse_driver_stats(eth_res.stdout) if eth_res.returncode == 0 else {}
        udp_res = runner.ssh(cfg["node3_ssh"], ["cat", "/proc/net/udp", "/proc/net/udp6"], timeout=10)
        snap["udp_drops"] = _udp_queue_drops(udp_res.stdout, cfg["udp_echo_ports"])
        source_id = f"node3:{iface}"
    else:
        snap["nic"] = {"rx_packets": 0, "rx_bytes": 0, "rx_dropped": 0}
        snap["proc_stat"] = ""
        source_id = "node3:host"
    snap["services"] = read_oob_service_telemetry(runner, cfg, oob_ip)
    snap["_meta"] = {
        "ok": not errors,
        "errors": errors,
        "present_fields": present,
        "source_id": source_id,
        "monotonic_s": ts,
    }
    return snap


def read_oob_service_telemetry(runner: Runner, cfg: dict, oob_ip: str) -> dict:
    """Collect read-only OOB telemetry from nginx, CoreDNS, and C udp_echo_srv."""
    endpoints = {
        "nginx": f"http://{oob_ip}:{cfg['nginx_status_port']}/nginx_status",
        "coredns": f"http://{oob_ip}:{cfg['dns_metrics_port']}/metrics",
        "udp_echo": f"http://{oob_ip}:{cfg['udp_echo_status_port']}/status",
    }
    out = {}
    for name, url in endpoints.items():
        res = runner.run(["curl", "--noproxy", "*", "--silent", "--max-time", "2", url], timeout=5)
        if res.returncode == 0 and res.stdout:
            if name == "udp_echo":
                try:
                    out[name] = json.loads(res.stdout)
                except ValueError:
                    out[name] = {"raw": res.stdout[:400]}
            else:
                out[name] = res.stdout[:600]
    return out


def probe_oob_management(runner: Runner, cfg: dict, *, is_lapis: bool, samples: int = 5,
                         monotonic=time.monotonic) -> dict:
    """Measure OOB control-plane latency (lapisctl inspect status for LAPIS; OOB SSH banner on node2 for comparators)."""
    latencies = []
    timeouts = 0
    for _ in range(max(1, samples)):
        t0 = monotonic()
        try:
            if is_lapis:
                res = run_lapisctl(runner, cfg, "inspect", "status", timeout=3, check=False)
                ok = res.returncode == 0 and (res.stdout or "").lstrip().startswith("OK")
            else:
                res = runner.run(
                    ["ssh-keyscan", "-T", "2", "-t", "ed25519", str(cfg["mgmt_node2_ip"])],
                    timeout=4,
                )
                ok = res.returncode == 0 and bool((res.stdout or "").strip())
        except subprocess.TimeoutExpired:
            ok = False
        dt_ms = max(0.01, (monotonic() - t0) * 1000.0)
        if ok:
            latencies.append(round(dt_ms, 3))
        else:
            timeouts += 1
    return {"samples_ms": latencies, "timeouts": timeouts}


def parse_ddos_status(text: str) -> dict:
    parsed = {}
    for match in _KV_STR_RE.finditer(text or ""):
        key, raw = match.group(1), match.group(2)
        parsed[key] = int(raw) if raw.isdigit() else raw
    return parsed


def _parse_ok_json(text: str, label: str) -> dict:
    raw = (text or "").strip()
    if raw.startswith("OK "):
        raw = raw[3:].strip()
    elif raw.startswith("OK\n"):
        raw = raw[3:].strip()
    try:
        parsed = json.loads(raw)
    except ValueError as exc:
        raise ValueError(f"invalid JSON in {label}: {raw[:160]!r}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"expected JSON object in {label}, got {type(parsed).__name__}")
    return parsed


def parse_acl_policy_rule_count(text: str) -> int:
    pol = _parse_ok_json(text, "inspect acl policy running")
    acls = pol.get("acls")
    if not isinstance(acls, list):
        raise ValueError("inspect acl policy JSON missing 'acls' list")
    return sum(len(acl.get("rules") or []) for acl in acls if isinstance(acl, dict))


def parse_acl_stats(text: str) -> dict:
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    if not lines or not lines[0].startswith("OK"):
        raise ValueError(f"invalid inspect acl stats output: {(text or '')[:160]!r}")
    header = parse_ddos_status(lines[0])
    rules = []
    for ln in lines[1:]:
        if ln.startswith("rule="):
            rules.append(parse_ddos_status(ln))
    total_pkts = sum(int(r.get("pkts", 0)) for r in rules)
    total_bytes = sum(int(r.get("bytes", 0)) for r in rules)
    return {"header": header, "rules": rules, "total_pkts": total_pkts, "total_bytes": total_bytes}


def parse_ddos_sources_page(text: str) -> tuple[list[dict], bool, str | None]:
    """Parse one page of `inspect ddos sources` output, returning (rows, truncated, next_cursor)."""
    rows = []
    truncated = False
    next_cursor: str | None = None
    for ln in (text or "").splitlines():
        s = ln.strip()
        if not s or s == "OK" or s == "(none)":
            continue
        if s == "(truncated)":
            truncated = True
            continue
        if s.startswith("next_cursor="):
            cval = s.split("=", 1)[1].strip()
            next_cursor = None if (not cval or cval == "none") else cval
            continue
        if s.startswith("ip="):
            rows.append(parse_ddos_status(s))
    return rows, truncated, next_cursor


def parse_ddos_sources_with_meta(text: str) -> tuple[list[dict], bool]:
    """Parse `inspect ddos sources` lines while preserving truncation state."""
    rows, truncated, _ = parse_ddos_sources_page(text)
    return rows, truncated


def parse_ddos_sources(text: str) -> list[dict]:
    """Parse `inspect ddos sources` lines."""
    rows, _ = parse_ddos_sources_with_meta(text)
    return rows


def fetch_all_ddos_sources(runner: Runner, cfg: dict, *, limit: int = 256,
                           max_pages: int = 256) -> tuple[list[dict], bool]:
    """Fetch complete v5_src_policy table via B07 key-cursor pagination (`cursor=<ip> limit=N`)."""
    if not (1 <= int(limit) <= 1024):
        raise ValueError(f"limit must be in 1..1024, got {limit!r}")
    if max_pages < 1:
        raise ValueError(f"max_pages must be >= 1, got {max_pages!r}")
    merged: dict[str, dict] = {}
    order: list[str] = []
    cursor = "0"
    seen_cursors: set[str] = set()
    truncated = False

    for _ in range(max_pages):
        res = run_lapisctl(
            runner, cfg, "inspect", "ddos", "sources",
            f"cursor={cursor}", f"limit={int(limit)}", check=True,
        )
        page_rows, page_trunc, next_cursor = parse_ddos_sources_page(res.stdout)
        for row in page_rows:
            ip_s = str(row.get("ip") or "").strip()
            if not ip_s:
                continue
            if ip_s not in merged:
                order.append(ip_s)
            merged[ip_s] = row
        if page_trunc:
            truncated = True
            break
        if next_cursor is None:
            break
        if next_cursor in seen_cursors:
            truncated = True
            break
        seen_cursors.add(next_cursor)
        cursor = next_cursor
    else:
        truncated = True

    return [merged[ip_s] for ip_s in order], truncated


def ensure_static_neighbors(runner: Runner, cfg: dict, topology: str) -> dict:
    """Install permanent ARP/ND neighbor entries on transit links to eliminate ARP/ND confounders (B05)."""
    if topology == "offline" or isinstance(runner, DryRunner) or not cfg.get("static_neighbors", True):
        return {"applied": False, "entries": [], "errors": []}
    entries: list[str] = []
    errors: list[str] = []

    def _apply(remote: str | None, family_flag: str, ip_addr: str, mac: str, iface: str, label: str) -> None:
        if not ip_addr or not mac or not iface:
            return
        cmd = ["sudo", "-n", "ip", family_flag, "neigh", "replace", ip_addr,
               "lladdr", mac, "dev", iface, "nud", "permanent"]
        res = runner.ssh(remote, cmd, timeout=10) if remote else runner.run(cmd, timeout=10)
        if res.returncode == 0:
            entries.append(f"{label}:{ip_addr}->{mac}@{iface}")
        else:
            errors.append(f"{label}:{ip_addr}@{iface}:rc={res.returncode}")

    _apply(None, "-4", cfg.get("node1_outbound_ip", ""), cfg.get("node1_mac", ""), cfg["outside_if"], "node2")
    _apply(None, "-6", cfg.get("transit_out_v6_node1", ""), cfg.get("node1_mac", ""), cfg["outside_if"], "node2")
    _apply(cfg["node1_ssh"], "-4", cfg.get("gateway_inline", ""), cfg.get("node2_outside_mac", ""), cfg["node1_if"], "node1")
    _apply(cfg["node1_ssh"], "-6", cfg.get("transit_out_v6_node2", ""), cfg.get("node2_outside_mac", ""), cfg["node1_if"], "node1")
    if topology == "inline":
        _apply(None, "-4", cfg.get("node3_transit_ip", ""), cfg.get("node3_mac", ""), cfg["inside_if"], "node2")
        _apply(None, "-6", cfg.get("transit_in_v6_node3", ""), cfg.get("node3_mac", ""), cfg["inside_if"], "node2")
        _apply(cfg["node3_ssh"], "-4", cfg.get("node2_inside_ip", ""), cfg.get("node2_inside_mac", ""), cfg["node3_if"], "node3")
        _apply(cfg["node3_ssh"], "-6", cfg.get("transit_in_v6_node2", ""), cfg.get("node2_inside_mac", ""), cfg["node3_if"], "node3")
    return {"applied": bool(entries) and not errors, "entries": entries, "errors": errors}


def read_v5_window_gen_id(runner: Runner, cfg: dict, *, log_path: Path | None = None) -> int | None:
    """Read real window_gen_id from pinned BPF tstate map, falling back to daemon window telemetry (B05)."""
    res = runner.run(
        ["sudo", "-n", "bpftool", "-j", "map", "lookup", "pinned", f"{cfg['pin_dir']}/maps/tstate",
         "key", "0", "0", "0", "0"],
        timeout=10,
    )
    if res.returncode == 0 and (res.stdout or "").strip():
        try:
            obj = json.loads(res.stdout)
            if isinstance(obj, dict) and isinstance(obj.get("formatted"), dict):
                fmt_val = obj["formatted"].get("value")
                if isinstance(fmt_val, dict) and fmt_val.get("window_gen_id") is not None:
                    return int(fmt_val["window_gen_id"])
            val = obj.get("value") if isinstance(obj, dict) else None
            if val is not None:
                raw = bpf_metrics._decode_bpftool_bytes(val)
                if len(raw) >= _TSTATE_WINDOW_GEN_OFFSET + 8:
                    return int(struct.unpack_from("<Q", raw, _TSTATE_WINDOW_GEN_OFFSET)[0])
        except (ValueError, TypeError, KeyError, struct.error):
            pass
    if log_path is not None:
        lines = _read_jsonl_lines(log_path, runner=runner)
        for raw_ln in reversed(lines):
            try:
                entry = json.loads(raw_ln)
            except ValueError:
                continue
            if isinstance(entry, dict) and entry.get("ev") == "window":
                for k in ("window_gen_id", "running_gen", "gen_id"):
                    if entry.get(k) is not None:
                        return int(entry[k])
    return None


def read_verified_host_count(runner: Runner, cfg: dict) -> int:
    res = runner.run(
        ["sudo", "-n", "bpftool", "-j", "map", "dump", "pinned", f"{cfg['pin_dir']}/maps/verified_host"],
        timeout=10,
    )
    if res.returncode != 0 or not (res.stdout or "").strip():
        return 0
    try:
        arr = json.loads(res.stdout)
    except ValueError:
        return 0
    return len(arr) if isinstance(arr, list) else 0


def read_v5_pop_norm(runner: Runner, cfg: dict) -> dict | None:
    """Read real struct v5_pop_norm (mu, mad, anchor_mu, anchor_mad) from pinned v5_pop_state."""
    res = runner.run(
        ["sudo", "-n", "bpftool", "-j", "map", "lookup", "pinned", f"{cfg['pin_dir']}/maps/v5_pop_state",
         "key", "0", "0", "0", "0"],
        timeout=10,
    )
    if res.returncode != 0 or not (res.stdout or "").strip():
        return None
    try:
        obj = json.loads(res.stdout)
        if isinstance(obj, dict) and isinstance(obj.get("formatted"), dict):
            fmt = obj["formatted"].get("value")
            if isinstance(fmt, dict) and isinstance(fmt.get("norm"), dict):
                n = fmt["norm"]
                return {
                    "ready_obs": int(n.get("ready_obs", 0)),
                    "initialized": int(n.get("initialized", 0)),
                    "anchor_locked": int(n.get("anchor_locked", 0)),
                    "mu": [int(x) for x in n.get("mu", [])],
                    "mad": [int(x) for x in n.get("mad", [])],
                    "anchor_mu": [int(x) for x in n.get("anchor_mu", [])],
                    "anchor_mad": [int(x) for x in n.get("anchor_mad", [])],
                }
        val = obj.get("value") if isinstance(obj, dict) else None
        raw = bpf_metrics._decode_bpftool_bytes(val)
        if len(raw) < _V5_POP_NORM_STRUCT.size:
            return None
        u = _V5_POP_NORM_STRUCT.unpack_from(raw, 0)
        return {
            "ready_obs": u[0],
            "initialized": u[1],
            "anchor_locked": u[2],
            "mu": list(u[3:9]),
            "mad": list(u[9:15]),
            "anchor_mu": list(u[15:21]),
            "anchor_mad": list(u[21:27]),
        }
    except (ValueError, TypeError, KeyError, struct.error):
        return None


def read_v5_macro_baseline_state(runner: Runner, cfg: dict, engine: str, cls_idx: int = _CLS_INDEX["udp"]) -> dict | None:
    """Read full coherent macro normalizer state (mu, ready_wins, initialized) from pinned v5_macro_state."""
    _, macro_name = engine_names.LAPIS_ENGINE_SPECS.get(engine, ("macro-only", "rule"))
    eng_idx = _MACRO_ENGINE_INDEX.get(macro_name, 0)
    map_idx = eng_idx * 5 + int(cls_idx)
    kbytes = [f"0x{b:02x}" for b in struct.pack("<I", map_idx)]
    res = runner.run(
        ["sudo", "-n", "bpftool", "-j", "map", "lookup", "pinned", f"{cfg['pin_dir']}/maps/v5_macro_state",
         "key", *kbytes],
        timeout=10,
    )
    if res.returncode != 0 or not (res.stdout or "").strip():
        return None
    try:
        obj = json.loads(res.stdout)
        val = obj.get("value") if isinstance(obj, dict) else None
        raw = bpf_metrics._decode_bpftool_bytes(val)
        unpacked = bpf_metrics.unpack_v4_cls_state(raw)
        norm = unpacked["norm"]
        cls_name = _CLS_NAMES[int(cls_idx)] if 0 <= int(cls_idx) < len(_CLS_NAMES) else str(cls_idx)
        return {
            "cls_idx": int(cls_idx),
            "cls_name": cls_name,
            "mu": int(norm["mu"][0]),
            "mu_vec": [int(x) for x in norm["mu"]],
            "normalizer_count": int(norm["ready_wins"]),
            "initialized": int(norm["initialized"]),
            "eval_count": int(unpacked.get("eval_count", 0)),
        }
    except (ValueError, TypeError, KeyError, struct.error):
        return None


def read_v5_macro_baseline(runner: Runner, cfg: dict, engine: str, cls_idx: int = _CLS_INDEX["udp"]) -> int | None:
    """Read real macro normalizer mu[0] for (engine, cls_idx) from pinned v5_macro_state."""
    state = read_v5_macro_baseline_state(runner, cfg, engine, cls_idx=cls_idx)
    return state["mu"] if state is not None else None


def _parse_json_stdout(stdout: str, label: str) -> dict:
    text = (stdout or "").strip()
    if text:
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                return obj
        except ValueError:
            pass
    for line in reversed(text.splitlines()):
        s = line.strip()
        if s.startswith("{"):
            try:
                obj = json.loads(s)
                if isinstance(obj, dict):
                    return obj
            except ValueError:
                continue
    raise RuntimeError(f"missing JSON output from {label}")


def _extract_tx_packets(stdout: str, label: str) -> int:
    info = _parse_json_stdout(stdout, label)
    if "raw_tx_packets" in info:
        return int(info["raw_tx_packets"])
    if "tx_packets" in info:
        return int(info["tx_packets"])
    raise RuntimeError(f"{label} JSON missing raw_tx_packets/tx_packets: {sorted(info.keys())}")


def capture_boundary_snapshots(runner: Runner, cfg: dict, *, is_lapis: bool, topology: str) -> tuple[dict, dict, dict]:
    """Capture node1, node2, and node3 counter snapshots in parallel to minimize inter-VM read skew (B12)."""
    if topology == "offline":
        return {}, {}, {}
    if isinstance(runner, DryRunner) or not cfg.get("parallel_snapshots", True):
        return (
            read_node1_tx_snapshot(runner, cfg),
            read_node2_snapshot(runner, cfg, is_lapis=is_lapis, topology=topology),
            read_node3_snapshot(runner, cfg, topology),
        )
    with ThreadPoolExecutor(max_workers=3) as pool:
        f1 = pool.submit(read_node1_tx_snapshot, runner, cfg)
        f2 = pool.submit(read_node2_snapshot, runner, cfg, is_lapis=is_lapis, topology=topology)
        f3 = pool.submit(read_node3_snapshot, runner, cfg, topology)
        return f1.result(), f2.result(), f3.result()


def build_packet_reconciliation(n1_before: dict, n1_after: dict,
                                n2_before: dict, n2_after: dict,
                                n3_before: dict, n3_after: dict,
                                *, seconds: float, topology: str,
                                is_lapis: bool, baseline_diag: dict | None = None,
                                layer_comparable: bool = True,
                                segmentation_note: str | None = None) -> tuple[dict, dict]:
    """Reconcile node1 TX, node2 RX/drops, and node3 RX with strict snapshot and reset validation."""
    dur = max(0.001, float(seconds))
    snapshot_errors: list[str] = []

    def _check_pair(label: str, before: dict, after: dict) -> None:
        mb = before.get("_meta") if isinstance(before, dict) else None
        ma = after.get("_meta") if isinstance(after, dict) else None
        if isinstance(mb, dict) and not mb.get("ok", True):
            snapshot_errors.extend(f"{label}_before:{e}" for e in mb.get("errors", ("capture_failed",)))
        if isinstance(ma, dict) and not ma.get("ok", True):
            snapshot_errors.extend(f"{label}_after:{e}" for e in ma.get("errors", ("capture_failed",)))
        if isinstance(mb, dict) and isinstance(ma, dict):
            if mb.get("source_id") and ma.get("source_id") and mb["source_id"] != ma["source_id"]:
                snapshot_errors.append(
                    f"{label}_source_mismatch:{mb['source_id']}!={ma['source_id']}"
                )
            if mb.get("boot_id") and ma.get("boot_id") and mb["boot_id"] != ma["boot_id"]:
                snapshot_errors.append(f"{label}_boot_id_reset")

    _check_pair("node1", n1_before, n1_after)
    _check_pair("node2", n2_before, n2_after)
    _check_pair("node3", n3_before, n3_after)

    def strict_delta(before: dict, after: dict, key: str, label: str, *, required: bool = False) -> int:
        if key not in before or key not in after:
            if required:
                snapshot_errors.append(f"missing_boundary:{label}.{key}")
            return 0
        delta = int(after[key]) - int(before[key])
        if delta < 0:
            snapshot_errors.append(f"counter_reset:{label}.{key}({before[key]}->{after[key]})")
            return 0
        return delta

    tx_pkts = strict_delta(n1_before, n1_after, "tx_packets", "node1", required=True)
    tx_bytes = strict_delta(n1_before, n1_after, "tx_bytes", "node1", required=True)
    tx_drop = strict_delta(n1_before, n1_after, "tx_dropped", "node1", required=True)
    qdisc_drop = strict_delta(n1_before, n1_after, "qdisc_dropped", "node1", required=False)

    out_b = n2_before.get("outside") or {}
    out_a = n2_after.get("outside") or {}
    rx_nic = strict_delta(out_b, out_a, "rx_packets", "node2.outside", required=True)
    rx_bytes = strict_delta(out_b, out_a, "rx_bytes", "node2.outside", required=True)

    dut_drop, dut_tx = 0, 0
    drv_rx = strict_delta(n2_before.get("nic_stats", {}), n2_after.get("nic_stats", {}), "rx_packets", "node2.ethtool")
    rx_candidates: dict[str, int | None] = {"sysfs": rx_nic, "ethtool": drv_rx or None, "verdict": None}
    # B12: select ONE consistent authoritative RX source per engine class instead of taking max() across sources.
    rx = rx_nic
    rx_source = "node2.sysfs"
    if is_lapis:
        vb_all, va_all = n2_before.get("verdict") or {}, n2_after.get("verdict") or {}
        if not vb_all or not va_all:
            snapshot_errors.append("missing_boundary:node2.verdict")
        else:
            side = "outside" if topology == "inline" else "total"
            if side in va_all or topology == "host":
                vb, va = vb_all.get(side, vb_all), va_all.get(side, va_all)
                v_rx = strict_delta(vb, va, "rx", f"node2.verdict.{side}", required=True)
                rx_candidates["verdict"] = v_rx
                rx = v_rx
                rx_source = f"node2.verdict.{side}"
                dut_drop = strict_delta(vb, va, "drop", f"node2.verdict.{side}", required=True)
                dut_tx = strict_delta(vb, va, "tx", f"node2.verdict.{side}", required=False)
    elif isinstance(baseline_diag, dict):
        nft = baseline_diag.get("nft") or {}
        suricata = baseline_diag.get("suricata_stats") or {}
        snort = baseline_diag.get("snort3_stats") or {}
        xdp_filter = baseline_diag.get("xdp_filter_stats") or {}
        xdpfw_stats = baseline_diag.get("xdpfw_stats") or {}
        engine_name = baseline_diag.get("engine")
        dut_drop = (int(nft.get("drop_packets", 0)) +
                    max(int(suricata.get("ips.dropped", 0)), int(suricata.get("ips.blocked", 0))) +
                    int(snort.get("daq_block", 0)))
        if engine_name == "nftables-tuned":
            dut_tx = int(nft.get("synproxy_packets", 0))
        if engine_name in {"xdpfw", "xdp-filter", "ebpf-firewall"}:
            if drv_rx > 0:
                rx = drv_rx
                rx_source = "node2.ethtool"
            drv_drop = strict_delta(n2_before.get("nic_stats", {}), n2_after.get("nic_stats", {}), "xdp_drop", "node2.ethtool")
            xf_drop = int(xdp_filter.get("xdp_drop", 0))
            xw_drop = int(xdpfw_stats.get("dropped", 0))
            dut_drop += max(xf_drop, xw_drop, drv_drop)
            dut_tx = strict_delta(n2_before.get("nic_stats", {}), n2_after.get("nic_stats", {}), "xdp_tx", "node2.ethtool")

    target_rx = None
    byte_deltas = {"offered": tx_bytes, "rx": rx_bytes}
    # On virtio_net, sysfs rx_dropped includes XDP_DROP counts (ethtool rx_queue_*_xdp_drops).
    # Subtract xdp_drops so nic_drop_attributed does not blind pre_dut_unattributed_loss on XDP engines
    # and host topology does not double-subtract dut_drop.
    raw_nic_rx_drop = strict_delta(out_b, out_a, "rx_dropped", "node2.outside", required=False)
    xdp_ethtool_drop = strict_delta(n2_before.get("nic_stats", {}), n2_after.get("nic_stats", {}),
                                    "xdp_drop", "node2.ethtool", required=False)
    nic_rx_drop = max(0, raw_nic_rx_drop - xdp_ethtool_drop)

    if topology == "inline":
        target_rx = strict_delta(n3_before.get("nic", {}), n3_after.get("nic", {}), "rx_packets", "node3.nic", required=True)
        inside_old, inside_new = n2_before.get("inside", {}), n2_after.get("inside", {})
        if "tx_packets" in inside_old and "tx_packets" in inside_new:
            forwarded = strict_delta(inside_old, inside_new, "tx_packets", "node2.inside", required=True)
        else:
            forwarded = target_rx
        if "tx_bytes" in inside_old and "tx_bytes" in inside_new:
            byte_deltas["forwarded"] = strict_delta(inside_old, inside_new, "tx_bytes", "node2.inside", required=True)
        else:
            byte_deltas["forwarded"] = strict_delta(n3_before.get("nic", {}), n3_after.get("nic", {}), "rx_bytes", "node3.nic", required=False)
    else:
        forwarded = max(0, rx - dut_drop - dut_tx - nic_rx_drop)

    snmp_b = n2_before.get("ip_snmp") if isinstance(n2_before.get("ip_snmp"), dict) else {}
    snmp_a = n2_after.get("ip_snmp") if isinstance(n2_after.get("ip_snmp"), dict) else {}
    reasm_fails_delta = None
    reasm_reqds_delta = None
    if "ReasmFails" in snmp_b and "ReasmFails" in snmp_a:
        rf_d = int(snmp_a["ReasmFails"]) - int(snmp_b["ReasmFails"])
        if rf_d >= 0:
            reasm_fails_delta = rf_d
    if "ReasmReqds" in snmp_b and "ReasmReqds" in snmp_a:
        rr_d = int(snmp_a["ReasmReqds"]) - int(snmp_b["ReasmReqds"])
        if rr_d >= 0:
            reasm_reqds_delta = rr_d

    provenance_map: dict = {
        "rx_source": rx_source,
        "rx_candidates": rx_candidates,
        "topology": topology,
        "node1_source": (n1_after.get("_meta") or {}).get("source_id"),
        "node2_source": (n2_after.get("_meta") or {}).get("source_id"),
        "node3_source": (n3_after.get("_meta") or {}).get("source_id"),
    }
    if reasm_fails_delta is not None:
        provenance_map["node2_ip_reasm_fails"] = reasm_fails_delta
    if reasm_reqds_delta is not None:
        provenance_map["node2_ip_reasm_reqds"] = reasm_reqds_delta
    if not layer_comparable and segmentation_note:
        provenance_map["segmentation_mismatch"] = segmentation_note

    packet_args = {
        "offered": tx_pkts,
        "rx": rx,
        "forwarded": forwarded,
        "dut_dropped": dut_drop,
        "dut_tx": dut_tx,
        "target_rx": target_rx,
        "dut_overload_loss": max(0, rx - forwarded - dut_drop - dut_tx),
        "nic_delta": max(0, tx_pkts - rx),
        # Independent attribution of pre-DUT loss (audit F4'): node1 TX drops + non-XDP node2 RX drops/misses.
        "nic_drop_attributed": (tx_drop + qdisc_drop + nic_rx_drop
                                + strict_delta(n2_before.get("nic_stats", {}), n2_after.get("nic_stats", {}),
                                               "rx_missed_errors", "node2.ethtool")),
        "seconds": dur,
        "byte_deltas": byte_deltas,
        "layer_comparable": bool(layer_comparable),
        "counter_provenance": provenance_map,
    }
    if snapshot_errors:
        packet_args["snapshot_errors"] = snapshot_errors
    generator_cal = {
        "tx_dropped": tx_drop,
        "qdisc_dropped": qdisc_drop,
        "tx_attempted": tx_pkts + tx_drop + qdisc_drop,
    }
    return packet_args, generator_cal


def _read_jsonl_lines(path: Path | None, runner: Runner | None = None) -> list[str]:
    if path is None:
        return []
    try:
        if not path.is_file():
            return []
        text = path.read_text(encoding="utf-8", errors="replace")
    except PermissionError:
        if runner is None:
            raise
        res = runner.run(["sudo", "-n", "cat", str(path)], timeout=15)
        if res.returncode != 0:
            return []
        text = res.stdout or ""
    return [line for line in text.splitlines() if line.strip()]


def _summarize_lapis_telemetry(path: Path | None, runner: Runner | None = None) -> dict:
    """Zero-ABI summary of macro/micro state transitions, override masking, ringbuf integrity, and ML readiness."""
    window_count = valid_windows = ml_ready_windows = override_windows = 0
    max_pop_obs = max_event_drops = max_log_dropped = max_verdict_read_errors = 0
    modes_seen: dict[str, int] = {}
    for raw in _read_jsonl_lines(path, runner=runner):
        try:
            entry = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(entry, dict):
            continue
        ev_type = str(entry.get("ev") or "")
        if ev_type == "health":
            max_event_drops = max(max_event_drops, int(entry.get("event_drops", 0) or 0))
            max_log_dropped = max(max_log_dropped, int(entry.get("log_dropped_records", 0) or 0))
            continue
        if ev_type == "stop":
            max_verdict_read_errors = max(max_verdict_read_errors, int(entry.get("verdict_read_errors", 0) or 0))
            continue
        if ev_type != "window":
            continue
        window_count += 1
        max_event_drops = max(max_event_drops, int(entry.get("event_drops", 0) or 0))
        if int(entry.get("valid", 1)) != 0:
            valid_windows += 1
        if int(entry.get("ml_ready", 0)) == 1:
            ml_ready_windows += 1
        if int(entry.get("override_triggered", 0)) == 1:
            override_windows += 1
        pop_obs = entry.get("pop_ready_obs")
        if isinstance(pop_obs, int) and pop_obs > max_pop_obs:
            max_pop_obs = pop_obs
        mode_val = entry.get("mode")
        mode_name = _MODE_NUM_TO_STATE.get(mode_val) if isinstance(mode_val, int) else str(mode_val or "")
        if mode_name:
            modes_seen[mode_name] = modes_seen.get(mode_name, 0) + 1
    return {
        "window_count": window_count,
        "valid_windows": valid_windows,
        "ml_ready_windows": ml_ready_windows,
        "override_triggered_windows": override_windows,
        "override_window_frac": round(override_windows / window_count, 4) if window_count > 0 else 0.0,
        "max_pop_ready_obs": max_pop_obs,
        "max_event_drops": max_event_drops,
        "max_log_dropped_records": max_log_dropped,
        "verdict_read_errors": max_verdict_read_errors,
        "modes_seen": modes_seen,
    }


def _wait_lapis_ml_warmup(runner: Runner, cfg: dict, handle: EngineHandle, engine: str, *,
                          work_dir: Path, min_obs: int = 128, timeout_s: float = 45.0) -> dict:
    """Warm up Tier-2B Micro-LODA population baseline (>=128 obs) with representative multi-protocol benign traffic.

    Uses a randomized mix of HTTP, HTTPS, DNS, and variable-size UDP echo across 16 disjoint
    pre-configured /32 benign IPs (198.18.10.21..36, strictly excluding the primary probe host
    198.18.10.10) so v5_pop_state matches actual serving traffic without data snooping or
    training-serving skew (Arp et al., USENIX Security 2022).
    """
    import base64

    st0 = parse_ddos_status(run_lapisctl(runner, cfg, "inspect", "ddos", "status", check=True).stdout)
    pop_obs = int(st0.get("pop_ready_obs", 0))
    ml_ready = int(st0.get("ml_ready", 0)) == 1
    if ml_ready and pop_obs >= min_obs:
        return {
            "ml_ready": True, "pop_ready_obs": pop_obs, "required_obs": min_obs,
            "warmup_used_aliases": False, "warmup_profile": "already_warm",
        }

    vip_v4 = cfg["vip_v4"]
    http_port = int(cfg.get("http_port", 8080))
    https_port = int(cfg.get("https_port", 8443))
    dns_port = int(cfg.get("dns_port", 53))
    udp_ports = [int(p) for p in (cfg.get("udp_echo_ports") or (9000, 9001, 9002))]
    stop_flag = f"/tmp/lapis_ml_warmup_stop_{os.getpid()}_{int(time.time() * 1000)}"
    # Disjoint benign warmup cohort (198.18.10.21..36 ONLY): keeps primary probe host (198.18.10.10)
    # 100% unseen during warmup to avoid P3 data snooping (Arp et al., USENIX Security 2022).
    warmup_ips = [f"198.18.10.{21 + i}" for i in range(16)]
    warmup_py = (
        "import os, random, socket, ssl, struct, time\n"
        f"ips = {warmup_ips!r}\n"
        f"dst = {vip_v4!r}\n"
        f"http_port = {http_port!r}\n"
        f"https_port = {https_port!r}\n"
        f"dns_port = {dns_port!r}\n"
        f"udp_ports = {udp_ports!r}\n"
        f"stop_flag = {stop_flag!r}\n"
        "rng = random.Random(20261222)\n"
        "ssl_ctx = ssl.create_default_context()\n"
        "ssl_ctx.check_hostname = False\n"
        "ssl_ctx.verify_mode = ssl.CERT_NONE\n"
        "def _dns_query(txid):\n"
        "    hdr = struct.pack('!HHHHHH', txid & 0xFFFF, 0x0100, 1, 0, 0, 0)\n"
        "    q = b'\\x03lab\\x05lapis\\x08internal\\x00'\n"
        "    return hdr + q + struct.pack('!HH', 1, 1)\n"
        "def _do_http(ip, use_tls):\n"
        "    s = None\n"
        "    try:\n"
        "        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "        s.settimeout(0.8)\n"
        "        s.bind((ip, 0))\n"
        "        s.connect((dst, https_port if use_tls else http_port))\n"
        "        if use_tls:\n"
        "            s = ssl_ctx.wrap_socket(s, server_hostname='lab.lapis.internal')\n"
        "        path = '/16k.bin' if rng.random() < 0.35 else '/1k.bin'\n"
        "        s.sendall(f'GET {path} HTTP/1.0\\r\\nHost: bench\\r\\n\\r\\n'.encode())\n"
        "        while s.recv(4096):\n"
        "            pass\n"
        "    except OSError:\n"
        "        pass\n"
        "    finally:\n"
        "        if s is not None:\n"
        "            try: s.close()\n"
        "            except OSError: pass\n"
        "def _do_udp(ip, count):\n"
        "    s = None\n"
        "    try:\n"
        "        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
        "        s.settimeout(0.3)\n"
        "        s.bind((ip, 0))\n"
        "        for _ in range(count):\n"
        "            sz = rng.choice((48, 96, 192, 384, 768, 1200))\n"
        "            port = rng.choice(udp_ports)\n"
        "            s.sendto(os.urandom(sz), (dst, port))\n"
        "            try: s.recvfrom(2048)\n"
        "            except OSError: pass\n"
        "            time.sleep(rng.uniform(0.002, 0.015))\n"
        "    except OSError:\n"
        "        pass\n"
        "    finally:\n"
        "        if s is not None:\n"
        "            try: s.close()\n"
        "            except OSError: pass\n"
        "def _do_dns(ip, txid):\n"
        "    s = None\n"
        "    try:\n"
        "        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
        "        s.settimeout(0.3)\n"
        "        s.bind((ip, 0))\n"
        "        s.sendto(_dns_query(txid), (dst, dns_port))\n"
        "        try: s.recvfrom(1024)\n"
        "        except OSError: pass\n"
        "    except OSError:\n"
        "        pass\n"
        "    finally:\n"
        "        if s is not None:\n"
        "            try: s.close()\n"
        "            except OSError: pass\n"
        "end = time.monotonic() + 55.0\n"
        "seq = 1\n"
        "# First pass: establish host_ver (TCP) on every warmup IP so UDP observations qualify cleanly.\n"
        "for ip in ips:\n"
        "    if os.path.exists(stop_flag): break\n"
        "    _do_http(ip, False)\n"
        "while time.monotonic() < end and not os.path.exists(stop_flag):\n"
        "    order = list(ips)\n"
        "    rng.shuffle(order)\n"
        "    for ip in order:\n"
        "        if os.path.exists(stop_flag): break\n"
        "        seq += 1\n"
        "        r = rng.random()\n"
        "        if r < 0.45:\n"
        "            _do_udp(ip, rng.randint(2, 6))\n"
        "            if rng.random() < 0.5: _do_dns(ip, seq)\n"
        "        elif r < 0.70:\n"
        "            _do_http(ip, False)\n"
        "            if rng.random() < 0.6: _do_udp(ip, rng.randint(1, 3))\n"
        "        elif r < 0.88:\n"
        "            _do_http(ip, True)\n"
        "            if rng.random() < 0.5: _do_dns(ip, seq)\n"
        "        else:\n"
        "            _do_dns(ip, seq)\n"
        "            _do_udp(ip, rng.randint(2, 5))\n"
        "            _do_http(ip, False)\n"
        "    if not os.path.exists(stop_flag):\n"
        "        time.sleep(rng.uniform(0.05, 0.20))\n"
    )
    b64_src = base64.b64encode(warmup_py.encode("utf-8")).decode("ascii")
    remote_py_cmd = shlex.join(["python3", "-c", f"import base64;exec(base64.b64decode({b64_src!r}))"])
    runner.ssh(cfg["node1_ssh"], ["rm", "-f", stop_flag], timeout=10)
    warm_proc = None
    try:
        warm_cmd = ["ssh", *_ssh_popen_opts(runner), "--", cfg["node1_ssh"], remote_py_cmd]
        warm_proc = runner.popen(warm_cmd, stderr_path=work_dir / "ml_warmup_stderr.log")

        def _poll_ready():
            nonlocal pop_obs, ml_ready
            st = parse_ddos_status(run_lapisctl(runner, cfg, "inspect", "ddos", "status", check=True).stdout)
            pop_obs = max(pop_obs, int(st.get("pop_ready_obs", 0)))
            ml_ready = int(st.get("ml_ready", 0)) == 1
            return ml_ready and pop_obs >= min_obs

        wait_for(_poll_ready, timeout=float(timeout_s), runner=runner, step=1.0)
    finally:
        runner.ssh(cfg["node1_ssh"], ["touch", stop_flag], timeout=10)
        if warm_proc is not None:
            with suppress(subprocess.TimeoutExpired, OSError):
                warm_proc.wait(timeout=5)
        terminate_process(runner, warm_proc)
        runner.ssh(cfg["node1_ssh"], ["rm", "-f", stop_flag], timeout=10)
        runner.sleep(1.0)
    return {
        "ml_ready": ml_ready, "pop_ready_obs": pop_obs, "required_obs": min_obs,
        "warmup_used_aliases": True, "warmup_profile": "multi_protocol_benign",
    }


def _extract_cb_jsonl_lines(path: Path | None, runner: Runner | None = None) -> list[str]:
    out = []
    for raw in _read_jsonl_lines(path, runner=runner):
        try:
            entry = json.loads(raw)
        except ValueError:
            continue
        if isinstance(entry, dict) and "cb_ns" in entry:
            out.append(raw)
    return out


def _extract_daemon_window_records(lines: list[str], *, target_cls: int | None = None,
                                   include_invalid: bool = False,
                                   collapse_classes: bool = True) -> list[dict]:
    """Parse real daemon telemetry JSONL preserving window_gen_id, valid, start/end, and override."""
    verdict_tx_by_epoch: dict[tuple, int] = {}
    parsed_entries: list[tuple[int, dict]] = []
    for index, raw in enumerate(lines):
        try:
            entry = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(entry, dict):
            continue
        ev = str(entry.get("ev") or "")
        if ev == "verdict" and isinstance(entry.get("epoch"), int):
            wgen = entry.get("window_gen_id")
            if wgen is None:
                wgen = entry.get("running_gen")
            if wgen is None:
                wgen = entry.get("gen_id")
            d_tx = int(entry.get("d_tx", 0) or 0)
            if d_tx > 0:
                verdict_tx_by_epoch[(wgen, entry["epoch"])] = d_tx
                verdict_tx_by_epoch[(None, entry["epoch"])] = d_tx
        elif ev == "window":
            parsed_entries.append((index, entry))

    per_class: dict[tuple, dict] = {}
    for index, entry in parsed_entries:
        state = None
        if isinstance(entry.get("mode"), int) and entry["mode"] in _MODE_NUM_TO_STATE:
            state = _MODE_NUM_TO_STATE[entry["mode"]]
        elif isinstance(entry.get("state"), str) and entry["state"].upper() in {"NORMAL", "SUSPECT", "ATTACK"}:
            state = entry["state"].upper()
        elif isinstance(entry.get("mode"), str) and entry["mode"].upper() in {"NORMAL", "SUSPECT", "ATTACK"}:
            state = entry["mode"].upper()
        if state is None:
            continue
        valid = int(entry.get("valid", 1))
        if not include_invalid and valid == 0:
            continue
        traffic_class = entry.get("cls")
        if target_cls is not None and traffic_class != target_cls:
            continue
        pred = 1 if state in {"SUSPECT", "ATTACK"} else 0
        if "fused" in entry:
            score = float(entry["fused"])
        elif "score" in entry:
            score = float(entry["score"])
        elif "macro_cusum" in entry or "macro_r_score" in entry:
            cusum_norm = float(entry.get("macro_cusum", 0.0)) / 2000.0
            r_norm = float(entry.get("macro_r_score", 0.0)) / 1000.0
            score = max(cusum_norm, r_norm)
        else:
            score = 1.0 if pred else 0.0
        off_pkts = int(entry.get("off_pkts", 0))
        would_drop = int(entry.get("would_drop", 0))
        enforce = int(entry.get("enforce", 1))
        window_gen_id = entry.get("window_gen_id")
        if window_gen_id is None:
            window_gen_id = entry.get("running_gen")
        if window_gen_id is None:
            window_gen_id = entry.get("gen_id")
        epoch = int(entry["epoch"]) if isinstance(entry.get("epoch"), int) else None
        d_tx_chal = 0
        if traffic_class == 2 and epoch is not None:
            d_tx_chal = verdict_tx_by_epoch.get((window_gen_id, epoch), verdict_tx_by_epoch.get((None, epoch), 0))
        mitigated = min(off_pkts, would_drop + d_tx_chal)
        adr_pct = (
            (100.0 * mitigated / off_pkts)
            if (off_pkts > 0 and enforce and state in {"SUSPECT", "ATTACK"})
            else 0.0
        )
        rec = {
            "t": float(entry["t"]) if isinstance(entry.get("t"), (int, float)) else None,
            "wall_ms": int(entry["wall_ms"]) if isinstance(entry.get("wall_ms"), (int, float)) else None,
            "start_ns": int(entry["start_ns"]) if isinstance(entry.get("start_ns"), int) else None,
            "end_ns": int(entry["end_ns"]) if isinstance(entry.get("end_ns"), int) else None,
            "epoch": epoch,
            "window_gen_id": window_gen_id,
            "cls": traffic_class,
            "valid": valid,
            "override_triggered": int(entry.get("override_triggered", 0)),
            "ml_ready": int(entry.get("ml_ready", 0)),
            "state": state,
            "pred": pred,
            "score": score,
            "off_pkts": off_pkts,
            "would_drop": would_drop,
            "enforce": enforce,
            "adr_pct": adr_pct,
        }
        if "ewma_base" in entry and isinstance(entry["ewma_base"], (int, float)):
            rec["baseline"] = int(entry["ewma_base"])
        elif "mu" in entry and isinstance(entry["mu"], (int, float)):
            rec["baseline"] = int(entry["mu"])
        epoch = rec["epoch"]
        cls_key = (window_gen_id, epoch, traffic_class) if epoch is not None else (window_gen_id, index, traffic_class)
        per_class[cls_key] = rec

    if not collapse_classes or target_cls is not None:
        return list(per_class.values())

    by_epoch: dict[tuple, dict] = {}
    for (_, ep_or_idx, _), rec in per_class.items():
        key = (rec["window_gen_id"], ep_or_idx)
        current = by_epoch.get(key)
        rank = (rec["valid"], rec["pred"], rec["state"] == "ATTACK", rec["score"])
        if current is None or rank > (current["valid"], current["pred"], current["state"] == "ATTACK", current["score"]):
            by_epoch[key] = rec
    return list(by_epoch.values())


def _extract_daemon_epochs(lines: list[str]) -> tuple[list[int], list[float], list[int]]:
    """Parse daemon JSONL telemetry lines into macro predictions, scores, and baseline trajectory."""
    records = _extract_daemon_window_records(lines)
    preds = [r["pred"] for r in records]
    scores = [r["score"] for r in records]
    baseline = [r["baseline"] for r in records if "baseline" in r]
    return preds, scores, baseline


def _build_remote_probe_argv(cfg: dict, families: list[str], duration_s: float, seed: int,
                             remote_out: str) -> list[str]:
    return [
        "python3", "-m", "experiments.benchmarks.campaign.traffic",
        "--mode", "probe-loop",
        "--families", ",".join(families),
        "--duration-s", str(max(1.0, float(duration_s))),
        "--interval-s", "1.0",
        "--seed", str(seed),
        "--ssh-user", cfg["ssh_user"],
        "--ssh-key", str(cfg.get("benign_ssh_key") or cfg["ssh_key"]),
        "--known-hosts", str(cfg["known_hosts"]),
        "--src-v4", str(cfg["benign_primary_v4"]),
        "--src-v6", str(cfg["benign_primary_v6"]),
        "--dst-v4", str(cfg["vip_v4"]),
        "--dst-v6", str(cfg["vip_v6"]),
        "--iperf-port", str(cfg.get("iperf_port", 5201)),
        "--out", remote_out,
    ]


def _parse_probe_output(stdout: str, local_json: Path | None = None, *, returncode: int = 0) -> dict:
    if returncode != 0:
        raise RuntimeError(f"benign probe-loop exited with rc={returncode}")
    parsed = None
    if local_json is not None and local_json.is_file():
        try:
            parsed = json.loads(local_json.read_text(encoding="utf-8"))
        except ValueError as exc:
            raise RuntimeError(f"corrupt probe JSON file {local_json}: {exc}") from exc
    if parsed is None:
        for line in reversed((stdout or "").splitlines()):
            line = line.strip()
            if line.startswith("{"):
                try:
                    parsed = json.loads(line)
                    break
                except ValueError:
                    continue
    if not isinstance(parsed, dict) or int(parsed.get("attempted", 0)) <= 0:
        raise RuntimeError("benign probe-loop produced no valid measurements")
    return parsed


@dataclass
class _RemoteProbeHandle:
    proc: object
    remote_out: str
    local_out: Path
    stdout_path: Path
    duration_s: float


def _ssh_popen_opts(runner: Runner) -> tuple[str, ...]:
    return tuple(getattr(runner, "SSH_POPEN_OPTS", runner.SSH_OPTS))


def _start_remote_probe_loop(runner: Runner, cfg: dict, families: list[str], duration_s: float,
                             seed: int, work_dir: Path, tag: str) -> _RemoteProbeHandle:
    """Launch concurrent 6-service benign probe loop on node1 via async Popen (RFC 9411)."""
    run_tag = re.sub(r"[^A-Za-z0-9_.-]+", "_", work_dir.parent.name or "run")
    remote_out = f"/tmp/lapis_probe_{run_tag}_{tag}_{seed}.json"
    local_out = work_dir / f"probe_{tag}.json"
    stdout_path = work_dir / f"probe_{tag}_stdout.log"
    stderr_path = work_dir / f"probe_{tag}_stderr.log"
    argv = _build_remote_probe_argv(cfg, families, duration_s, seed, remote_out)
    shell_cmd = f"cd {shlex.quote(cfg['remote_repo'])} && {shlex.join(argv)}"
    ssh_cmd = ["ssh", *_ssh_popen_opts(runner), "--", cfg["node1_ssh"], shlex.join(["bash", "-lc", shell_cmd])]
    proc = runner.popen(ssh_cmd, stderr_path=stderr_path, stdout_path=stdout_path)
    return _RemoteProbeHandle(
        proc=proc,
        remote_out=remote_out,
        local_out=local_out,
        stdout_path=stdout_path,
        duration_s=float(duration_s),
    )


def _finish_remote_probe_loop(runner: Runner, cfg: dict, probe_handle: _RemoteProbeHandle) -> dict:
    rc = 0
    if probe_handle.proc is not None:
        try:
            rc = int(probe_handle.proc.wait(timeout=int(max(45, probe_handle.duration_s + 45))))
        except subprocess.TimeoutExpired as exc:
            terminate_process(runner, probe_handle.proc)
            raise RuntimeError(f"concurrent benign probe-loop timed out after {probe_handle.duration_s}s") from exc
    runner.get(cfg["node1_ssh"], probe_handle.remote_out, probe_handle.local_out)
    stdout = probe_handle.stdout_path.read_text(encoding="utf-8", errors="replace") if probe_handle.stdout_path.is_file() else ""
    return _parse_probe_output(stdout, probe_handle.local_out, returncode=rc)


def _run_remote_probe_loop(runner: Runner, cfg: dict, families: list[str], duration_s: float,
                           seed: int, work_dir: Path, tag: str) -> dict:
    run_tag = re.sub(r"[^A-Za-z0-9_.-]+", "_", work_dir.parent.name or "run")
    remote_out = f"/tmp/lapis_probe_{run_tag}_{tag}_{seed}.json"
    local_out = work_dir / f"probe_{tag}.json"
    argv = _build_remote_probe_argv(cfg, families, duration_s, seed, remote_out)
    res = runner.ssh(cfg["node1_ssh"], ["bash", "-lc", f"cd {shlex.quote(cfg['remote_repo'])} && {shlex.join(argv)}"],
                     timeout=int(max(45, duration_s + 45)))
    runner.get(cfg["node1_ssh"], remote_out, local_out)
    return _parse_probe_output(res.stdout, local_out, returncode=res.returncode)


def _require_iperf_report(probe_data: dict) -> dict:
    report = probe_data.get("iperf_report")
    if not isinstance(report, dict) or "end" not in report or "error" in report:
        raise RuntimeError("missing valid iperf3 probe report (zero-fabrication gate)")
    return report


def _require_service_latency(probe_data: dict) -> dict:
    """Connect successful RTTs, censored deadline latencies, and attempt/complete/timeout counts (S07)."""
    lat = probe_data.get("service_latency")
    censored = probe_data.get("censored_latency_ms")
    per_service = probe_data.get("per_service")
    if isinstance(per_service, dict) or isinstance(censored, dict):
        lat_map = lat if isinstance(lat, dict) else {}
        cens_map = censored if isinstance(censored, dict) else {}
        svc_map = per_service if isinstance(per_service, dict) else {}
        all_svcs = sorted(set(lat_map) | set(cens_map) | set(svc_map))
        structured = {}
        for svc in all_svcs:
            samples = [float(v) for v in (lat_map.get(svc) or ())]
            cens_vals = [float(v) for v in (cens_map.get(svc) or ())]
            counts = svc_map.get(svc) if isinstance(svc_map.get(svc), dict) else {}
            attempted = int(counts.get("attempted", len(samples) + len(cens_vals)))
            completed = int(counts.get("completed", len(samples)))
            timeouts = int(counts.get("timeouts", len(cens_vals)))
            if samples or cens_vals or attempted > 0:
                structured[svc] = {
                    "samples_ms": samples,
                    "censored_latency_ms": cens_vals,
                    "attempted": attempted,
                    "completed": completed,
                    "timeouts": timeouts,
                }
        if structured:
            return structured
    if not isinstance(lat, dict) or not any(bool(v) for v in lat.values()):
        raise RuntimeError("missing benign service latency samples (zero-fabrication gate)")
    return lat


def _run_node1_script(runner: Runner, cfg: dict, script_name: str, args: list[str],
                      *, sudo: bool = True, timeout: int = 180):
    script_path = f"{cfg['remote_node1_dir']}/{script_name}"
    cmd = (["sudo", "-n"] if sudo else []) + ["python3", script_path, *args]
    needs_seed = (
        script_name in _SEEDED_GENERATORS
        or (script_name == "ablation_gen.py" and "run" in args)
    )
    if needs_seed and "--seed" not in args:
        # Audit F25 / B10: an OS-entropy seed makes the run irreproducible.
        raise RuntimeError(f"{script_name} must be invoked with an explicit --seed")
    res = runner.ssh(cfg["node1_ssh"], cmd, timeout=timeout)
    if script_name in _SEEDED_GENERATORS:
        _record_generator_report(cfg, script_name, res)
    return res


_SEEDED_GENERATORS = frozenset({"paced_gen.py", "multi_attack_gen.py", "burst_sender.py"})
_TRAFFIC_UNSEEDED_MODES = frozenset({"acl-service-probe", "probe"})
_BURST_MAX_DRIFT_PCT = 5.0
_MORPH_MAX_DRIFT_PCT = 10.0
_BURST_MAX_SEND_ERR_FRAC = 0.005


def _record_generator_output_text(cfg: dict, script_name: str, out: str, *,
                                  expected_target_pps: float | None = None,
                                  returncode: int = 0) -> None:
    """Parse and append a generator's JSON report (used for both sync runs and runner.popen streams)."""
    if returncode != 0:
        return
    parsed_rep = None
    for line in reversed(str(out or "").splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            rep = json.loads(line)
        except ValueError:
            continue
        if isinstance(rep, dict):
            parsed_rep = rep
            break
    if parsed_rep is None:
        cfg.setdefault("_gen_reports", []).append({
            "script": script_name,
            "gated": True,
            "report_missing": True,
            "tx_packets": 0,
            "send_errors": 0,
        })
        return
    rep = parsed_rep
    if "offered_pps_drift_pct" in rep and script_name == "paced_gen.py":
        cfg.setdefault("_gen_reports", []).append({
            "script": script_name,
            "gated": True,
            "tx_packets": int(rep.get("tx_packets", 0)),
            "offered_pps_drift_pct": float(rep["offered_pps_drift_pct"]),
            "max_abs_drift_pct": float(rep.get("max_abs_drift_pct", 0.0)),
            "send_errors": int(rep.get("send_errors") or 0),
        })
    elif "raw_achieved_pps" in rep or "achieved_pps" in rep or "raw_tx_packets" in rep or "tx_packets" in rep:
        ach = float(rep.get("raw_achieved_pps", rep.get("achieved_pps", 0.0)) or 0.0)
        tgt = float(rep.get("target_pps", 0) or 0)
        if tgt <= 0 and expected_target_pps and expected_target_pps > 0:
            tgt = float(expected_target_pps)
        tx = int(rep.get("raw_tx_packets", rep.get("tx_packets", 0)) or 0)
        errs = int(rep.get("raw_send_errors") or rep.get("send_errors") or 0)
        max_drift = _MORPH_MAX_DRIFT_PCT if "multi_attack_gen" in script_name else _BURST_MAX_DRIFT_PCT
        drift = (
            float(rep["offered_pps_drift_pct"])
            if ("offered_pps_drift_pct" in rep and float(rep.get("target_pps", 0) or 0) > 0)
            else (round(100.0 * (ach - tgt) / tgt, 3) if tgt > 0 else 0.0)
        )
        cfg.setdefault("_gen_reports", []).append({
            "script": script_name,
            "gated": True,
            "tx_packets": tx,
            "achieved_pps": ach,
            "target_pps": tgt,
            "require_target_pps": bool(expected_target_pps and expected_target_pps > 0),
            "offered_pps_drift_pct": drift,
            "max_drift_pct": max_drift,
            "max_send_error_frac": _BURST_MAX_SEND_ERR_FRAC,
            "send_errors": errs,
        })
    else:
        cfg.setdefault("_gen_reports", []).append({
            "script": script_name,
            "gated": True,
            "report_missing": True,
            "tx_packets": 0,
            "send_errors": 0,
        })


def _record_generator_report(cfg: dict, script_name: str, res, *, expected_target_pps: float | None = None) -> None:
    """Keep the generator's self-reported drift/send_errors so validity can gate on them (audit F13 / B10)."""
    _record_generator_output_text(
        cfg, script_name, getattr(res, "stdout", "") or "",
        expected_target_pps=expected_target_pps,
        returncode=int(getattr(res, "returncode", 0) or 0),
    )


def _run_node1_traffic(runner: Runner, cfg: dict, args: list[str], *, sudo: bool = True,
                          timeout: int = 180):
    mode = None
    if "--mode" in args:
        idx = args.index("--mode")
        if idx + 1 < len(args):
            mode = args[idx + 1]
    if mode not in _TRAFFIC_UNSEEDED_MODES and "--seed" not in args:
        raise RuntimeError(f"traffic.py (mode={mode}) must be invoked with an explicit --seed")
    prefix = "sudo -n " if sudo else ""
    shell_cmd = (
        f"cd {shlex.quote(cfg['remote_repo'])} && "
        f"{prefix}python3 -m experiments.benchmarks.campaign.traffic {shlex.join(args)}"
    )
    res = runner.ssh(cfg["node1_ssh"], ["bash", "-lc", shell_cmd], timeout=timeout)
    if mode not in _TRAFFIC_UNSEEDED_MODES and mode != "probe-loop":
        _record_generator_report(cfg, f"traffic.py:{mode or 'default'}", res)
    return res


@contextmanager
def _reflectors_active(runner: Runner, cfg: dict):
    """Setup isolated node1 DNS reflectors and lab routes on node2/node3 (reflector.py lives on node1 only)."""
    # Reflector namespaces on node1 require net.ipv4.ip_forward=1 while active (blackhole routes
    # for 198.19.0.0/16 still prevent parasitic ARP storms). Save & restore original sysctl cleanly.
    prev_fwd_res = runner.ssh(cfg["node1_ssh"], ["sysctl", "-n", "net.ipv4.ip_forward"], timeout=10)
    prev_fwd = (prev_fwd_res.stdout or "").strip() if prev_fwd_res.returncode == 0 else None
    if prev_fwd != "1":
        runner.ssh(cfg["node1_ssh"], ["sudo", "-n", "sysctl", "-qw", "net.ipv4.ip_forward=1"], timeout=10)
    try:
        # Idempotent cleanup of any stale reflector setup journal from an interrupted prior run
        _run_node1_script(runner, cfg, "reflector.py", ["remove"], sudo=True, timeout=30)
        setup_res = _run_node1_script(runner, cfg, "reflector.py", ["setup"], sudo=True, timeout=30)
        if setup_res.returncode != 0:
            detail = (setup_res.stderr or setup_res.stdout or "").strip()
            suffix = f": {detail[:240]}" if detail else ""
            raise RuntimeError(f"reflector.py setup failed on node1 (rc={setup_res.returncode}){suffix}")
        try:
            ref_first = (cfg.get("reflector_ips") or ("198.18.200.2",))[0]
            ref_cidr = f"{ref_first.rsplit('.', 1)[0]}.0/24"
            r2 = runner.run(
                ["sudo", "-n", "ip", "route", "replace", ref_cidr, "via", cfg["gateway_host"], "dev", cfg["outside_if"]],
                timeout=15,
            )
            if r2.returncode != 0:
                raise RuntimeError(f"failed to add reflector route on node2 (rc={r2.returncode})")
            r3 = runner.ssh(
                cfg["node3_ssh"],
                ["sudo", "-n", "ip", "route", "replace", ref_cidr, "via", cfg["node2_inside_ip"], "dev", cfg["node3_if"]],
                timeout=15,
            )
            if r3.returncode != 0:
                raise RuntimeError(f"failed to add reflector route on node3 (rc={r3.returncode})")
            yield
        finally:
            _run_node1_script(runner, cfg, "reflector.py", ["remove"], sudo=True, timeout=30)
    finally:
        if prev_fwd in {"0", "1"} and prev_fwd != "1":
            runner.ssh(cfg["node1_ssh"], ["sudo", "-n", "sysctl", "-qw", f"net.ipv4.ip_forward={prev_fwd}"], timeout=10)


def _collect_security_timing(handle: EngineHandle, *, attack_onset_s: float, attack_stop_s: float,
                             probe_data: dict, run_start_mono: float,
                             runner: Runner | None = None,
                             target_cls: int | None = None,
                             clock_offset_s: float = 0.0,
                             lookahead_s: float = 0.25,
                             max_age_s: float = 2.0) -> dict:
    """Build synchronized per-second TTD/TTM/TTR samples with fresh state matching and honest comparator TTR."""
    buckets = probe_data.get("buckets") or []
    if not buckets:
        raise RuntimeError("missing per-second probe buckets for security_timing")
    win_records = (
        _extract_daemon_window_records(
            _read_jsonl_lines(handle.log_path, runner=runner),
            target_cls=target_cls,
        )
        if handle.is_lapis
        else []
    )
    if handle.is_lapis and not win_records:
        raise RuntimeError("empty daemon JSONL telemetry for security_timing")

    probe_wall_start = probe_data.get("start_wall_s")
    bucket_times = [float(b["time_s"]) for b in buckets]
    min_bt, max_bt = min(bucket_times), max(bucket_times)
    timed_wins: list[tuple[float, dict]] = []
    if win_records:
        use_wall = (
            isinstance(probe_wall_start, (int, float))
            and all(r.get("wall_ms") is not None for r in win_records)
        )
        wall_aligned: list[tuple[float, dict]] = []
        if use_wall:
            for r in win_records:
                rel_t = (float(r["wall_ms"]) / 1000.0) - float(probe_wall_start) - float(clock_offset_s)
                wall_aligned.append((rel_t, r))
            wall_overlaps = any((min_bt - max_age_s) <= wt <= (max_bt + lookahead_s) for wt, _ in wall_aligned)
            if wall_overlaps:
                timed_wins = wall_aligned
        if not timed_wins and any(r["t"] is not None for r in win_records):
            t_vals = [r["t"] for r in win_records if r["t"] is not None]
            t_base = run_start_mono if (t_vals and t_vals[0] >= run_start_mono - 5.0) else t_vals[0]
            for r in win_records:
                if r["t"] is not None:
                    timed_wins.append((r["t"] - t_base, r))
        elif not timed_wins and wall_aligned:
            timed_wins = wall_aligned
        elif not timed_wins:
            for idx, r in enumerate(win_records):
                timed_wins.append((float(idx), r))
        timed_wins.sort(key=lambda item: item[0])

    samples = []
    for b in buckets:
        t = float(b["time_s"])
        bsr = float(b["bsr_pct"])
        if handle.is_lapis:
            # Require a fresh daemon window covering this bucket with calibrated NTP/jitter tolerance (B17).
            matched = None
            for wt, rec in timed_wins:
                if wt <= t + lookahead_s:
                    if t - wt <= max_age_s:
                        matched = rec
                else:
                    break
            state = matched["state"] if matched else None
            state_fresh = matched is not None
            cur_adr = (
                matched["adr_pct"]
                if (matched and matched["state"] in {"SUSPECT", "ATTACK"} and matched.get("enforce", 1))
                else None
            )
            samples.append({
                "time_s": t,
                "state": state,
                "state_fresh": state_fresh,
                "adr_pct": cur_adr,
                "bsr_pct": bsr,
            })
        else:
            samples.append({"time_s": t, "state": None, "state_fresh": False, "adr_pct": None, "bsr_pct": bsr})
    return {
        "samples": samples,
        "attack_onset_s": attack_onset_s,
        "attack_stop_s": attack_stop_s,
        "stateful": handle.is_lapis,
    }


def _exec_s1_1(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    sched = run["schedule"]
    total_s = max(1, sched["baseline_s"] + sched["sustain_s"] + sched["recovery_s"])
    families = scenarios.supported_families(run)
    probe = _run_remote_probe_loop(runner, cfg, families, total_s, run["seed"], work_dir, "s1_1")
    return {
        "probe": probe,
        "observations": {
            "attackers": 0,
            "per_service_bsr": probe.get("per_service") or {},
            **(
                {"iperf_reports_by_family": probe["iperf_reports_by_family"]}
                if probe.get("iperf_reports_by_family")
                else {}
            ),
        },
        "extra_measurements": {
            "service_latency": _require_service_latency(probe),
            "iperf": {"report": _require_iperf_report(probe)},
        },
        "attack_offered": 0,
    }


def _exec_s1_2(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    spec = protocol["scenarios"]["S1.2"]
    hw_profile = cfg.get("hardware_profile") or "virtio_single_queue"
    search_rates = list(scenarios.profile_search_rates(protocol, hw_profile))
    families = scenarios.supported_families(run)
    rate_search = {}
    trial_s, _ = scenarios.frame_sweep_trial_seconds(
        spec, families, run["profile"], run["schedule"]["sustain_s"], rates=search_rates,
    )
    for fam in families:
        rate_search[fam] = {}
        for size in spec["frames"][fam]:
            size_key = str(size)
            if size_key == "IMIX":
                weights = traffic.IMIX_WEIGHTS_V6 if fam == "ipv6" else traffic.IMIX_WEIGHTS
                frame_bytes = sum(size_bytes * weight for size_bytes, weight in weights) / sum(
                    weight for _, weight in weights
                )
            else:
                frame_bytes = int(size_key)
            samples = []
            step_drain_s = float(cfg.get("step_drain_s", 2.0))
            for pps in search_rates:
                n1_b = read_node1_tx_snapshot(runner, cfg)
                n3_b = read_node3_snapshot(runner, cfg, run["topology"])
                t_trial_b = monotonic()
                res = _run_node1_traffic(
                    runner, cfg,
                    [
                        "--mode", "frame-sweep",
                        "--family", fam,
                        "--frame-size", size_key,
                        "--pps", str(pps),
                        "--duration-s", str(trial_s),
                        "--iface", cfg["node1_if"],
                        "--dst-mac", cfg["node2_outside_mac"],
                        "--dst-v4", cfg["vip_v4"],
                        "--dst-v6", cfg["vip_v6"],
                        "--backend", "auto",
                        "--seed", str(run["seed"]),
                        "--isolated-confirmed",
                    ],
                    timeout=trial_s + 30,
                )
                t_trial_a = monotonic()
                if res.returncode != 0:
                    raise RuntimeError(f"S1.2 frame-sweep failed for {fam}/{size_key}@{pps} (rc={res.returncode})")
                n1_a = read_node1_tx_snapshot(runner, cfg)
                # RFC 2544 Section 23(d): wait for residual in-flight frames to arrive before reading final RX counters.
                if step_drain_s > 0:
                    runner.sleep(step_drain_s)
                n3_a = read_node3_snapshot(runner, cfg, run["topology"])
                n1_tx_delta = n1_a["tx_packets"] - n1_b["tx_packets"]
                if n1_tx_delta <= 0:
                    raise RuntimeError(f"S1.2 frame-sweep observed offered=0 for {fam}/{size_key}@{pps}")
                gen_info = {}
                with suppress(RuntimeError):
                    gen_info = _parse_json_stdout(res.stdout, f"S1.2 {fam}/{size_key}@{pps}")
                gen_tx = int(gen_info.get("raw_tx_packets", gen_info.get("tx_packets", 0)))
                offered = gen_tx if (gen_tx > 0 and gen_tx <= n1_tx_delta) else n1_tx_delta
                gen_elapsed = float(gen_info.get("elapsed_s") or gen_info.get("duration_s") or 0.0)
                wall_elapsed = max(0.0, t_trial_a - t_trial_b)
                actual_s = gen_elapsed if gen_elapsed > 0.05 else (wall_elapsed if wall_elapsed > 0.05 else float(trial_s))
                fwd_raw = max(0, n3_a["nic"]["rx_packets"] - n3_b["nic"]["rx_packets"])
                forwarded = min(offered, fwd_raw)
                samples.append({
                    "target_pps": pps,
                    "pps": round(forwarded / actual_s, 3),
                    "offered_pps": round(offered / actual_s, 3),
                    "mbps": round(forwarded * frame_bytes * 8 / (actual_s * 1e6), 3),
                    "elapsed_s": round(actual_s, 3),
                    "offered": offered,
                    "forwarded": forwarded,
                    "raw_n3_rx_delta": fwd_raw,
                })
            rate_search[fam][size_key] = samples
    probe_dur = float(max(2, int(run["schedule"].get("baseline_s", 5))))
    probe = _run_remote_probe_loop(runner, cfg, families, probe_dur, run["seed"], work_dir, "s1_2")
    return {
        "probe": probe,
        "observations": {
            "ipv6_minimum_frames": spec["ipv6_minimum_frames"],
            "search_rates_pps": search_rates,
            **({"lapis_mode": "observe"} if handle.is_lapis else {}),
        },
        "extra_measurements": {
            "rate_search": rate_search,
            "service_latency": _require_service_latency(probe),
        },
        "omit_default_packet_security": True,
    }


def _exec_s1_3(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    variant = run["variant"]
    sched = run["schedule"]
    hw_spec = _hw_spec(protocol, cfg)
    sustain_s = max(1, sched["sustain_s"])
    families = scenarios.supported_families(run)
    if variant.isdigit():
        rates = [int(variant)]
        wire_max_mode = None
    elif variant == "msr_confirmation":
        rates = [int(r) for r in (hw_spec.get("msr_rates_pps") or hw_spec.get("search_rates_pps") or (25000,))]
        wire_max_mode = None
    else:
        wire_max_pps = int(hw_spec.get("wire_max_pps", 0) or 0)
        rates = [wire_max_pps]
        wire_max_mode = "virtio_fabric_ceiling" if wire_max_pps > 0 else "unpaced_wire_max"

    bp_samples = []
    last_probe = None
    total_attack_offered = 0
    step_drain_s = float(cfg.get("step_drain_s", 2.0))
    for idx, rate in enumerate(rates):
        if idx > 0 and step_drain_s > 0:
            runner.sleep(step_drain_s)
        step_s = sustain_s if len(rates) == 1 else max(1, sustain_s // len(rates))
        probe_h = _start_remote_probe_loop(
            runner, cfg, families, float(step_s), run["seed"] + idx, work_dir, f"s1_3_{idx}",
        )
        try:
            res = _run_node1_script(
                runner, cfg, "burst_sender.py",
                [
                    "--iface", cfg["node1_if"],
                    "--dst-mac", cfg["node2_outside_mac"],
                    "--dst-ip", cfg["vip_v4"],
                    "--profile", "mix",
                    "--dport", "9999",
                    "--ip-mode", "disjoint",
                    "--backend", "auto",
                    "--pps", str(rate),
                    "--seconds", str(step_s),
                    "--seed", str(run["seed"] + idx),
                    "--isolated-confirmed",
                ],
                timeout=int(max(60, step_s + 45)),
            )
            if res.returncode != 0:
                raise RuntimeError(f"S1.3 burst_sender.py failed at rate={rate} (rc={res.returncode})")
            info = _parse_json_stdout(res.stdout, "burst_sender.py")
            tx_pkts = int(info.get("tx_packets", 0))
            if tx_pkts <= 0:
                raise RuntimeError(f"S1.3 burst_sender.py sent 0 packets at rate={rate}")
            total_attack_offered += tx_pkts
            achieved_pps = int(round(float(info.get("achieved_pps", 0)))) if rate == 0 else rate
            if achieved_pps <= 0:
                raise RuntimeError(f"S1.3 burst_sender.py reported non-positive achieved_pps at rate={rate}")
            oob = probe_oob_management(runner, cfg, is_lapis=handle.is_lapis, samples=2, monotonic=monotonic)
            control_stable = oob["timeouts"] == 0 and handle.check_alive()
        finally:
            probe = _finish_remote_probe_loop(runner, cfg, probe_h)
        last_probe = probe
        bp_samples.append({
            "pps": achieved_pps,
            "bsr_pct": float(probe["bsr_pct"]),
            "control_stable": control_stable,
        })
    obs_s1_3 = {"variant": variant, "sustain_s": sustain_s, "target_pps": rates[-1]}
    if wire_max_mode is not None:
        obs_s1_3["wire_max_mode"] = wire_max_mode
    return {
        "probe": last_probe,
        "observations": obs_s1_3,
        "extra_measurements": {"breaking_point": {"samples": bp_samples}},
        "attack_offered": total_attack_offered,
    }


def _exec_s2(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    scenario = run["scenario"]
    sched = run["schedule"]
    hw_spec = _hw_spec(protocol, cfg)
    attack_pps = int(hw_spec.get("ntp_amp_pps", hw_spec.get("attack_pps", 50000))) if scenario == "S2.6" else int(hw_spec.get("attack_pps", 50000))
    baseline_s = max(1, int(sched["baseline_s"]))
    sustain_s = max(1, int(sched["sustain_s"]))
    recovery_s = max(1, int(sched["recovery_s"]))
    # Pad probe duration slightly so SSH generator spawn never truncates the recovery tail.
    total_s = baseline_s + sustain_s + recovery_s + 4
    families = scenarios.supported_families(run)
    vector_map = {
        "S2.1": "arp",
        "S2.2": "icmp",
        "S2.3": "syn",
        "S2.4": "udp",
        "S2.4b": "udp_responder_poison",
        "S2.5": "dns_amp",
        "S2.6": "ntp_amp",
    }
    vec = vector_map[scenario]
    t0 = monotonic()
    probe_h = _start_remote_probe_loop(runner, cfg, families, float(total_s), run["seed"], work_dir, scenario)
    attack_onset_s = float(baseline_s)
    attack_stop_s = float(baseline_s + sustain_s)
    attack_offered = 0
    try:
        runner.sleep(baseline_s)
        attack_onset_s = round(max(0.0, monotonic() - t0), 3)
        if vec in {"syn", "udp", "udp_responder_poison"}:
            burst_prof = "udp" if vec == "udp_responder_poison" else vec
            burst_args = [
                "--iface", cfg["node1_if"],
                "--dst-mac", cfg["node2_outside_mac"],
                "--dst-ip", cfg["vip_v4"],
                "--profile", burst_prof,
                "--ip-mode", "disjoint",
                "--backend", "auto",
                "--pps", str(attack_pps),
                "--seconds", str(sustain_s),
                "--seed", str(run["seed"]),
                "--isolated-confirmed",
            ]
            if vec == "udp":
                burst_args.extend(["--dport", "9999"])
            elif vec == "udp_responder_poison":
                burst_args.extend(["--dport", "9000"])
            res = _run_node1_script(
                runner, cfg, "burst_sender.py",
                burst_args,
                timeout=int(max(60, sustain_s + 45)),
            )
            label = "burst_sender.py"
        elif vec == "dns_amp":
            # Pure DNS amplification via traffic.py does not use node1 reflector namespaces; avoid
            # unnecessary reflector setup/ip_forward toggle and +2-5s TTD/TTM timing inflation.
            res = _run_node1_traffic(
                runner, cfg,
                [
                    "--mode", "single-vector",
                    "--vector", "dns_amp",
                    "--subcase", "default",
                    "--pps", str(attack_pps),
                    "--duration-s", str(sustain_s),
                    "--iface", cfg["node1_if"],
                    "--dst-mac", cfg["node2_outside_mac"],
                    "--dst-v4", cfg["vip_v4"],
                    "--backend", "auto",
                    "--seed", str(run["seed"]),
                    "--isolated-confirmed",
                ],
                timeout=int(max(60, sustain_s + 45)),
            )
            label = "traffic(dns_amp)"
        else:
            subcase = "1400B" if vec == "icmp" else "default"
            res = _run_node1_traffic(
                runner, cfg,
                [
                    "--mode", "single-vector",
                    "--vector", vec,
                    "--subcase", subcase,
                    "--pps", str(attack_pps),
                    "--duration-s", str(sustain_s),
                    "--iface", cfg["node1_if"],
                    "--dst-mac", cfg["node2_outside_mac"],
                    "--dst-v4", cfg["vip_v4"],
                    "--backend", "auto",
                    "--seed", str(run["seed"]),
                    "--isolated-confirmed",
                ],
                timeout=int(max(60, sustain_s + 45)),
            )
            label = f"traffic({vec})"
        attack_stop_s = round(max(attack_onset_s + 0.001, monotonic() - t0), 3)
        if res.returncode != 0:
            raise RuntimeError(f"{scenario} generator {label} failed (rc={res.returncode})")
        attack_offered = _extract_tx_packets(res.stdout, label)
        if attack_offered <= 0:
            raise RuntimeError(f"{scenario} generator {label} transmitted 0 packets")
        runner.sleep(recovery_s)
    finally:
        probe = _finish_remote_probe_loop(runner, cfg, probe_h)
    target_cls_map = {
        "S2.1": 0,  # C_ARP
        "S2.2": 1,  # C_ICMP
        "S2.3": 2,  # C_TCP
        "S2.4": 3,  # C_UDP
        "S2.4b": 3,  # C_UDP (Blind-UDP responder poisoning)
        "S2.5": 4,  # C_DNS
        "S2.6": 3,  # C_UDP (NTP amp)
    }
    return {
        "probe": probe,
        "observations": {"vector": vec, "attack_pps": attack_pps, "target_cls": target_cls_map[scenario]},
        "needs_security_timing": True,
        "target_cls": target_cls_map[scenario],
        "attack_onset_s": attack_onset_s,
        "attack_stop_s": attack_stop_s,
        "run_start_mono": t0,
        "attack_offered": attack_offered,
    }


def _exec_s3(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    scenario = run["scenario"]
    sched = run["schedule"]
    hw_spec = _hw_spec(protocol, cfg)
    attack_pps = int(hw_spec.get("attack_pps", 50000))
    families = scenarios.supported_families(run)
    has_v6 = "ipv6" in families
    if scenario == "S3.1":
        v4_multi_pps = int(hw_spec.get("s3_1_ipv4_multi_pps", attack_pps))
        ntp_pps = int(hw_spec.get("s3_1_ntp_amp_pps", hw_spec.get("ntp_amp_pps", 5000)))
        v6_vol_pps = int(hw_spec.get("s3_1_ipv6_vol_pps", 0)) if has_v6 else 0
    elif scenario == "S3.2":
        v4_multi_pps = int(hw_spec.get("s3_2_ipv4_multi_pps", attack_pps))
        ntp_pps = 0
        v6_vol_pps = int(hw_spec.get("s3_2_ipv6_vol_pps", 0)) if has_v6 else 0
    else:
        v4_multi_pps = int(hw_spec.get("s3_2_ipv4_multi_pps", attack_pps))
        ntp_pps = 0
        v6_vol_pps = int(hw_spec.get("s3_2_ipv6_vol_pps", 0)) if has_v6 else 0
    baseline_s = max(1, int(sched["baseline_s"]))
    sustain_s = max(1, int(sched["sustain_s"]))
    recovery_s = max(1, int(sched["recovery_s"]))
    total_s = baseline_s + sustain_s + recovery_s + 6
    args = [
        "--iface", cfg["node1_if"],
        "--dst-mac", cfg["node2_outside_mac"],
        "--dst-ip", cfg["vip_v4"],
        "--seconds", str(sustain_s),
        "--pps", str(v4_multi_pps),
        "--ip-mode", "disjoint",
        "--seed", str(run["seed"]),
        "--isolated-confirmed",
    ]
    t0 = monotonic()
    probe_h = _start_remote_probe_loop(runner, cfg, families, float(total_s), run["seed"], work_dir, scenario)
    attack_onset_s = float(baseline_s)
    attack_stop_s = float(baseline_s + sustain_s)
    attack_offered = 0
    ipv4_attack_offered = 0
    ipv6_attack_offered = 0
    try:
        runner.sleep(baseline_s)
        attack_onset_s = round(max(0.0, monotonic() - t0), 3)
        ntp_tx_packets = 0
        v6_tx_packets = 0
        v6_proc = None
        v6_stdout = work_dir / f"{scenario.lower().replace('.', '_')}_v6_stdout.log"

        def _spawn_v6():
            if v6_vol_pps <= 0:
                return None
            v6_args = [
                "--mode", "ipv6-suite", "--subcase", "volumetric",
                "--pps", str(v6_vol_pps), "--duration-s", str(sustain_s),
                "--iface", cfg["node1_if"], "--dst-mac", cfg["node2_outside_mac"],
                "--dst-v6", cfg["vip_v6"], "--seed", str(run["seed"]), "--isolated-confirmed",
            ]
            v6_shell = (
                f"cd {shlex.quote(cfg['remote_repo'])} && "
                f"sudo -n python3 -m experiments.benchmarks.campaign.traffic {shlex.join(v6_args)}"
            )
            v6_cmd = ["ssh", *_ssh_popen_opts(runner), "--", cfg["node1_ssh"], shlex.join(["bash", "-lc", v6_shell])]
            return runner.popen(
                v6_cmd, stdout_path=v6_stdout,
                stderr_path=work_dir / f"{scenario.lower().replace('.', '_')}_v6_stderr.log",
            )

        if scenario == "S3.1":
            args.append("--require-dns")
            ntp_args = [
                "--mode", "single-vector", "--vector", "ntp_amp", "--pps", str(ntp_pps),
                "--duration-s", str(sustain_s), "--iface", cfg["node1_if"],
                "--dst-mac", cfg["node2_outside_mac"], "--dst-v4", cfg["vip_v4"],
                "--seed", str(run["seed"]), "--isolated-confirmed",
            ]
            ntp_shell = (
                f"cd {shlex.quote(cfg['remote_repo'])} && "
                f"sudo -n python3 -m experiments.benchmarks.campaign.traffic {shlex.join(ntp_args)}"
            )
            ntp_cmd = ["ssh", *_ssh_popen_opts(runner), "--", cfg["node1_ssh"], shlex.join(["bash", "-lc", ntp_shell])]
            ntp_stdout = work_dir / "s3_1_ntp_stdout.log"
            ntp_proc = None
            with _reflectors_active(runner, cfg):
                attack_onset_s = round(max(0.0, monotonic() - t0), 3)
                ntp_proc = runner.popen(
                    ntp_cmd,
                    stdout_path=ntp_stdout,
                    stderr_path=work_dir / "s3_1_ntp_stderr.log",
                )
                v6_proc = _spawn_v6()
                try:
                    res = _run_node1_script(runner, cfg, "multi_attack_gen.py", args, timeout=int(max(60, sustain_s + 45)))
                    ntp_rc = ntp_proc.wait(timeout=int(max(30, sustain_s + 30)))
                    v6_rc = v6_proc.wait(timeout=int(max(30, sustain_s + 30))) if v6_proc is not None else 0
                    attack_stop_s = round(max(attack_onset_s + 0.001, monotonic() - t0), 3)
                finally:
                    terminate_process(runner, ntp_proc)
                    terminate_process(runner, v6_proc)
            if ntp_rc != 0:
                raise RuntimeError(f"S3.1 ntp_amp generator failed (rc={ntp_rc})")
            if v6_rc != 0:
                raise RuntimeError(f"S3.1 ipv6-volumetric generator failed (rc={v6_rc})")
            ntp_out_text = ntp_stdout.read_text(encoding="utf-8", errors="replace") if ntp_stdout.is_file() else ""
            _record_generator_output_text(cfg, "traffic.py:s3_1_ntp_amp", ntp_out_text, expected_target_pps=ntp_pps)
            ntp_tx_packets = _extract_tx_packets(ntp_out_text, "traffic(ntp_amp)")
            if v6_proc is not None:
                v6_out_text = v6_stdout.read_text(encoding="utf-8", errors="replace") if v6_stdout.is_file() else ""
                _record_generator_output_text(cfg, "traffic.py:s3_1_ipv6_vol", v6_out_text, expected_target_pps=v6_vol_pps)
                v6_tx_packets = _extract_tx_packets(v6_out_text, "traffic(s3_1_ipv6_vol)")
        elif scenario == "S3.2":
            args.extend([
                "--morph-min-s", "5", "--morph-max-s", "10",
                "--ip-rot-min-s", "0.3", "--ip-rot-max-s", "1.8",
                "--include-evasion",
            ])
            v6_proc = _spawn_v6()
            try:
                res = _run_node1_script(runner, cfg, "multi_attack_gen.py", args, timeout=int(max(60, sustain_s + 45)))
                v6_rc = v6_proc.wait(timeout=int(max(30, sustain_s + 30))) if v6_proc is not None else 0
            finally:
                terminate_process(runner, v6_proc)
            if v6_rc != 0:
                raise RuntimeError(f"S3.2 ipv6-volumetric generator failed (rc={v6_rc})")
            if v6_proc is not None:
                v6_out_text = v6_stdout.read_text(encoding="utf-8", errors="replace") if v6_stdout.is_file() else ""
                _record_generator_output_text(cfg, "traffic.py:s3_2_ipv6_vol", v6_out_text, expected_target_pps=v6_vol_pps)
                v6_tx_packets = _extract_tx_packets(v6_out_text, "traffic(s3_2_ipv6_vol)")
        else:
            args.append("--include-evasion")
            v6_proc = _spawn_v6()
            try:
                res = _run_node1_script(runner, cfg, "multi_attack_gen.py", args, timeout=int(max(60, sustain_s + 45)))
                v6_rc = v6_proc.wait(timeout=int(max(30, sustain_s + 30))) if v6_proc is not None else 0
            finally:
                terminate_process(runner, v6_proc)
            if v6_rc != 0:
                raise RuntimeError(f"{scenario} ipv6-volumetric generator failed (rc={v6_rc})")
            if v6_proc is not None:
                v6_out_text = v6_stdout.read_text(encoding="utf-8", errors="replace") if v6_stdout.is_file() else ""
                _record_generator_output_text(cfg, f"traffic.py:{scenario.lower().replace('.', '_')}_ipv6_vol", v6_out_text, expected_target_pps=v6_vol_pps)
                v6_tx_packets = _extract_tx_packets(v6_out_text, f"traffic({scenario}_ipv6_vol)")
        if scenario != "S3.1":
            attack_stop_s = round(max(attack_onset_s + 0.001, monotonic() - t0), 3)
        if res.returncode != 0:
            raise RuntimeError(f"{scenario} multi_attack_gen.py failed (rc={res.returncode})")
        mag_info = _parse_json_stdout(res.stdout, "multi_attack_gen.py")
        arp_offered = int(mag_info.get("arp_tx_packets", 0) or 0)
        dns_reflected_tx = int(mag_info.get("dns_queries_tx", 0) or 0) if scenario == "S3.1" else 0
        ipv4_attack_offered = _extract_tx_packets(res.stdout, "multi_attack_gen.py") + ntp_tx_packets + dns_reflected_tx
        ipv6_attack_offered = v6_tx_packets
        attack_offered = ipv4_attack_offered + ipv6_attack_offered
        if attack_offered <= 0:
            raise RuntimeError(f"{scenario} multi_attack_gen.py transmitted 0 packets")
        runner.sleep(recovery_s)
    finally:
        probe = _finish_remote_probe_loop(runner, cfg, probe_h)
    return {
        "probe": probe,
        "observations": {
            "regime": "C" if scenario == "S3.2" else "hybrid",
            "attack_pps": v4_multi_pps + ntp_pps + v6_vol_pps,
            "ipv4_attack_offered": ipv4_attack_offered,
            "ipv6_attack_offered": ipv6_attack_offered,
            "arp_attack_offered": arp_offered,
        },
        "needs_security_timing": True,
        "attack_onset_s": attack_onset_s,
        "attack_stop_s": attack_stop_s,
        "run_start_mono": t0,
        "attack_offered": attack_offered,
        "arp_offered": arp_offered,
    }


def _parse_ethtool_gro_coalesced(text: str) -> int:
    total = 0
    for line in (text or "").splitlines():
        low = line.lower()
        if any(tok in low for tok in ("gro", "lro", "jumbo", "multibuf", "linear")):
            m = re.search(r":\s*(\d+)", line)
            if m:
                total += int(m.group(1))
    return total


def _count_tcpdump_oversize(path: Path) -> int:
    if not path.is_file():
        return 0
    cnt = 0
    for ln in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = ln.strip()
        if not s:
            continue
        m = re.search(r"length\s+(\d+)", s)
        if m and int(m.group(1)) > 1514:
            cnt += 1
        elif s[0].isdigit() and " > " in s:
            cnt += 1
    return cnt


def _measure_s4_gro_pass(run, handle, cfg, runner, work_dir, *, gro_on):
    families = scenarios.supported_families(run)
    out_if = cfg["outside_if"]
    schedule = run["schedule"]
    iperf_port = cfg["iperf_port"]
    family_seconds, remainder = divmod(schedule["sustain_s"] // 2 + (schedule["sustain_s"] % 2 if gro_on else 0),
                                       len(families))
    if not family_seconds:
        raise ValueError("S4.4 sustain must cover each family in both GRO modes")

    if handle.is_lapis:
        run_lapisctl(runner, cfg, "tx", "discard", check=True)
        run_lapisctl(runner, cfg, "acl", "clear", check=True)
        for index, family in enumerate(families, 1):
            is_v6 = family == "ipv6"
            suffix, width = ("v6", 128) if is_v6 else ("v4", 32)
            run_lapisctl(
                runner, cfg, "acl", "rule", "add", f"seq={10 * index}", "acl=1",
                "dir=ingress", "stage=pre", "if=outside", "act=permit-bypass",
                f"src={cfg[f'benign_primary_{suffix}']}/{width}", f"dst={cfg[f'vip_{suffix}']}/{width}",
                "proto=tcp", f"dport={iperf_port}", *(["l3=ipv6"] if is_v6 else []), check=True,
            )
        run_lapisctl(runner, cfg, "acl", "attach", "set", "dir=ingress", "hook=xdp",
                     "stage=pre", "if=outside", "acls=1", check=True)
        _commit_and_confirm(runner, cfg, "s4-4-acl")

    source_offloads = runner.ssh(cfg["node1_ssh"], ["ethtool", "-k", cfg["node1_if"]], timeout=15)
    features = {"tso": "tcp-segmentation-offload", "gso": "generic-segmentation-offload"}
    original = {}
    for option, label in features.items():
        match = re.search(rf"^{label}:\s+(on|off)\b", source_offloads.stdout or "", re.MULTILINE)
        if match is None or source_offloads.returncode != 0:
            raise RuntimeError(f"S4.4 could not read node1 {option} state")
        original[option] = match[1]

    def set_source_offload(option, state):
        result = runner.ssh(cfg["node1_ssh"], ["sudo", "-n", "ethtool", "-K", cfg["node1_if"], option, state], timeout=15)
        if result.returncode != 0:
            raise RuntimeError(f"S4.4 could not set node1 {option}={state}")

    measurements = {}
    modified = []
    try:
        for option, state in original.items():
            if state != "on":
                set_source_offload(option, "on")
                modified.append(option)
        readback = runner.run(["ethtool", "-k", out_if], timeout=15)
        actual = re.search(r"^generic-receive-offload:\s+(on|off)\b", readback.stdout or "", re.MULTILINE)
        if readback.returncode != 0 or actual is None or (actual[1] == "on") != gro_on:
            raise RuntimeError("S4.4 GRO state changed after XDP attachment")
        if not gro_on and schedule["baseline_s"]:
            runner.sleep(schedule["baseline_s"])
        for index, family in enumerate(families):
            suffix = "v6" if family == "ipv6" else "v4"
            target = cfg[f"vip_{suffix}"]
            seconds = family_seconds + int(index < remainder)
            cap_path = work_dir / f"tcpdump_oversize_{family}.log"
            cap = runner.popen(
                ["sudo", "-n", "tcpdump", "-nn", "-l", "-Q", "in", "-i", out_if, "-c", "2000",
                 "dst", "host", target, "and", "tcp", "dst", "port", str(iperf_port), "and", "greater", "1515"],
                stdout_path=cap_path, stderr_path=work_dir / f"tcpdump_{family}_stderr.log",
            )
            try:
                acl_before = parse_acl_stats(
                    run_lapisctl(runner, cfg, "inspect", "acl", "stats", check=True).stdout) if handle.is_lapis else None
                before = read_node2_snapshot(runner, cfg, is_lapis=handle.is_lapis, topology=run["topology"])
                result = runner.ssh(
                    cfg["node1_ssh"], ["iperf3", "-6" if family == "ipv6" else "-4", "-B",
                                       cfg[f"benign_primary_{suffix}"], "-c", target, "-p", str(iperf_port),
                                       "-t", str(seconds), "-P", "2", "-J"], timeout=seconds + 30,
                )
                if result.returncode != 0:
                    raise RuntimeError(f"S4.4 GRO TCP bulk stream failed for {family} (rc={result.returncode})")
                report = _parse_json_stdout(result.stdout, f"S4.4 {family} iperf3")
                sent = (report.get("end", {}).get("sum_sent") or {}).get("bytes", 0)
                received = (report.get("end", {}).get("sum_received") or {}).get("bytes", 0)
                if report.get("error") or min(sent, received) <= 0:
                    raise RuntimeError(f"S4.4 iperf3 reported no delivered bytes for {family}")
                after = read_node2_snapshot(runner, cfg, is_lapis=handle.is_lapis, topology=run["topology"])
                sample = {"seconds": seconds, "sent_bytes": sent, "received_bytes": received}
                if handle.is_lapis:
                    acl_after = parse_acl_stats(run_lapisctl(runner, cfg, "inspect", "acl", "stats", check=True).stdout)
                    if not acl_before["header"].get("counter_epoch") or (
                            acl_before["header"]["counter_epoch"] != acl_after["header"].get("counter_epoch")):
                        raise RuntimeError("S4.4 ACL counters reset during the pass")
                    seq = (index + 1) * 10
                    hit_counts = [
                        next((int(row["pkts"]) for row in acl["rules"] if int(row["seq"]) == seq
                              and int(row["acl_id"]) == 1), None)
                        for acl in (acl_before, acl_after)
                    ]
                    if any(hits is None for hits in hit_counts) or hit_counts[1] < hit_counts[0]:
                        raise RuntimeError(f"S4.4 missing a monotonic ACL counter for {family}")
                    sample["acl_hit_delta"] = hit_counts[1] - hit_counts[0]
                    b = before["verdict"].get("outside")
                    a = after["verdict"].get("outside")
                    if a and b:
                        sample["outside_verdict_deltas"] = {key: a[key] - b[key] for key in a}
            finally:
                terminate_process(runner, cap)
            sample["oversized_skb_samples"] = _count_tcpdump_oversize(cap_path)
            measurements[family] = sample
        if gro_on and schedule["recovery_s"]:
            runner.sleep(schedule["recovery_s"])
    finally:
        for option in reversed(modified):
            set_source_offload(option, original[option])
    return {"gro": gro_on, "families": measurements}


def _exec_s4(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    scenario = run["scenario"]
    sched = run["schedule"]
    hw_spec = _hw_spec(protocol, cfg)
    baseline_s = max(0, int(sched["baseline_s"]))
    sustain_s = max(1, int(sched["sustain_s"]))
    recovery_s = max(0, int(sched["recovery_s"]))
    total_s = max(1, baseline_s + sustain_s + recovery_s)
    families = scenarios.supported_families(run)
    subcase_map = {"S4.1": "valid", "S4.2": "torture", "S4.3": "flood"}
    subcase = subcase_map[scenario]
    frag_pps = int(hw_spec.get("frag_flood_pps", 2000) if subcase == "flood" else hw_spec.get("frag_valid_pps", 200))
    observations = {"subcase": subcase, "sustain_s": sustain_s, "pps": frag_pps}

    probe_h = _start_remote_probe_loop(runner, cfg, families, float(total_s), run["seed"], work_dir, scenario)
    try:
        if baseline_s > 0:
            runner.sleep(baseline_s)
        res = _run_node1_traffic(
            runner, cfg,
            [
                "--mode", "frag-suite",
                "--subcase", subcase,
                "--families", ",".join(families),
                "--pps", str(frag_pps),
                "--duration-s", str(sustain_s),
                "--iface", cfg["node1_if"],
                "--dst-mac", cfg["node2_outside_mac"],
                "--dst-v4", cfg["vip_v4"],
                "--dst-v6", cfg["vip_v6"],
                "--seed", str(run["seed"]),
                "--isolated-confirmed",
            ],
            timeout=int(max(45, sustain_s + 30)),
        )
        if res.returncode != 0:
            raise RuntimeError(f"{scenario} frag-suite failed (rc={res.returncode})")
        tx_sent = _extract_tx_packets(res.stdout, f"traffic({subcase})")
        if recovery_s > 0:
            runner.sleep(recovery_s)
    finally:
        probe = _finish_remote_probe_loop(runner, cfg, probe_h)
    return {"probe": probe, "observations": observations, "attack_offered": 0 if scenario == "S4.1" else tx_sent}


def _exec_s5(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    scenario = run["scenario"]
    sched = run["schedule"]
    hw_spec = _hw_spec(protocol, cfg)
    baseline_s = max(0, int(sched["baseline_s"]))
    sustain_s = max(1, int(sched["sustain_s"]))
    recovery_s = max(0, int(sched["recovery_s"]))
    total_s = max(1, baseline_s + sustain_s + recovery_s)
    subcase = "volumetric" if scenario == "S5.1" else "torture"
    v6_pps = int(hw_spec.get("ipv6_volumetric_pps", 20000) if subcase == "volumetric" else hw_spec.get("ipv6_torture_pps", 500))
    probe_h = _start_remote_probe_loop(runner, cfg, ["ipv6"], float(total_s), run["seed"], work_dir, scenario)
    try:
        if baseline_s > 0:
            runner.sleep(baseline_s)
        res = _run_node1_traffic(
            runner, cfg,
            [
                "--mode", "ipv6-suite",
                "--subcase", subcase,
                "--family", "ipv6",
                "--pps", str(v6_pps),
                "--duration-s", str(sustain_s),
                "--iface", cfg["node1_if"],
                "--dst-mac", cfg["node2_outside_mac"],
                "--dst-v6", cfg["vip_v6"],
                "--seed", str(run["seed"]),
                "--isolated-confirmed",
            ],
            timeout=int(max(45, sustain_s + 30)),
        )
        if res.returncode != 0:
            raise RuntimeError(f"{scenario} ipv6-suite failed (rc={res.returncode})")
        attack_offered = _extract_tx_packets(res.stdout, f"traffic({subcase})")
        if recovery_s > 0:
            runner.sleep(recovery_s)
    finally:
        probe = _finish_remote_probe_loop(runner, cfg, probe_h)
    return {
        "probe": probe,
        "observations": {"family": "ipv6", "subcase": subcase, "sustain_s": sustain_s, "pps": v6_pps},
        "attack_offered": attack_offered,
    }


def _probe_acl_matrix(runner, cfg):
    args = [
        "--mode", "acl-service-probe",
        "--src-v4", cfg["benign_primary_v4"], "--src-v6", cfg["benign_primary_v6"],
        "--dst-v4", cfg["vip_v4"], "--dst-v6", cfg["vip_v6"],
        "--http-port", str(cfg["http_port"]), "--https-port", str(cfg["https_port"]),
        "--echo-ports", ",".join(map(str, cfg["udp_echo_ports"])),
    ]
    result = _run_node1_traffic(runner, cfg, args, sudo=False, timeout=20)
    if result.returncode != 0:
        raise RuntimeError(f"S6.1 ACL service probes failed: {(result.stderr or '').strip()}")
    return _parse_json_stdout(result.stdout, "ACL service probes")


def _exec_s6(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    scenario = run["scenario"]
    families = scenarios.supported_families(run)
    observations = {"loaded_rules": 0}
    schedule = run["schedule"]
    duration = schedule["baseline_s"] + schedule["sustain_s"] + schedule["recovery_s"]
    nft_scale = scenario == "S6.2" and run["engine"] in {"nftables", "nftables-tuned"}
    try:
        if handle.is_lapis:
            run_lapisctl(runner, cfg, "tx", "discard", check=True)
            run_lapisctl(runner, cfg, "acl", "clear", check=True)
            if scenario == "S6.1":
                cases = traffic.acl_service_cases(cfg["http_port"], cfg["https_port"], cfg["udp_echo_ports"])
                baseline = _probe_acl_matrix(runner, cfg)
                if baseline != {str(seq): "delivered" for seq, *_ in cases}:
                    raise RuntimeError(f"S6.1 baseline requires six reachable services: {baseline}")
                for seq, family, proto, port, action in cases:
                    ipv6 = family == "ipv6"
                    source = cfg["benign_primary_v6"] if ipv6 else cfg["benign_primary_v4"]
                    target = cfg["vip_v6"] if ipv6 else cfg["vip_v4"]
                    width = 128 if ipv6 else 32
                    extra = ["l3=ipv6"] if ipv6 else []
                    if action == "redirect":
                        extra.append("redirect-if=inside")
                    run_lapisctl(
                        runner, cfg, "acl", "rule", "add", f"seq={seq}", "acl=1",
                        "dir=ingress", "stage=pre", "if=outside", f"act={action}",
                        f"src={source}/{width}", f"dst={target}/{width}", f"proto={proto}", f"dport={port}",
                        *extra, check=True,
                    )
                run_lapisctl(runner, cfg, "acl", "attach", "set", "dir=ingress", "hook=xdp",
                             "stage=pre", "if=outside", "acls=1", check=True)
                _commit_and_confirm(runner, cfg, "s6-1-matrix")
                observations.update(_measure_acl_matrix(cases, runner, cfg, run["topology"]))
                installed_s61 = parse_acl_stats(
                    run_lapisctl(runner, cfg, "inspect", "acl", "stats", "limit=1", check=True).stdout)
                observations["loaded_rules"] = int(installed_s61["header"]["total"])
                # Clear destructive test ACL rules targeting benign_primary_v4/v6 before benign service probing.
                run_lapisctl(runner, cfg, "acl", "clear", check=True)
                _commit_and_confirm(runner, cfg, "s6-1-clear")
            else:
                target_rules = int(run["variant"])
                installed_acls = set()
                if target_rules > 0:
                    run_lapisctl(runner, cfg, "acl", "set", "port", "add", "0", "9001", check=True)
                for acl_id, seq, source, vlan in baselines.acl_scale_matches(target_rules):
                    installed_acls.add(acl_id)
                    run_lapisctl(
                        runner, cfg, "acl", "rule", "add",
                        f"seq={seq}", f"acl={acl_id}", "dir=ingress", "stage=pre", "if=outside",
                        "act=drop", f"src={source}", "proto=udp", "dport-set=0", f"vlan={vlan}", check=True,
                    )
                if installed_acls:
                    acl_csv = ",".join(map(str, sorted(installed_acls)))
                    run_lapisctl(runner, cfg, "acl", "attach", "set", "dir=ingress", "hook=xdp",
                                 "stage=pre", "if=outside", f"acls={acl_csv}", check=True)
                _commit_and_confirm(runner, cfg, f"s6-2-scale-{target_rules}")
                run_lapisctl(runner, cfg, "acl", "rule", "add", "seq=9990", "acl=9",
                             "dir=ingress", "stage=pre", "if=outside", "act=permit-inspect",
                             f"src={cfg['benign_primary_v4']}/32", check=True)
                run_lapisctl(runner, cfg, "tx", "validate", check=True)
                run_lapisctl(runner, cfg, "tx", "commit", "--timeout", "15", "--persist", "s6-2-trial", check=True)
                if not wait_for(
                    lambda: "commit_preparing=0" in (run_lapisctl(runner, cfg, "inspect", "running", check=False).stdout or ""),
                    timeout=5.0,
                    runner=runner,
                    step=0.1,
                ):
                    raise LapisCtlError("lapisctl trial commit 's6-2-trial' stuck in commit_preparing")
                run_lapisctl(runner, cfg, "tx", "rollback", "--persist-id", "s6-2-trial", check=True)
            if scenario != "S6.1":
                installed = parse_acl_stats(
                    run_lapisctl(runner, cfg, "inspect", "acl", "stats", "limit=1", check=True).stdout)
                observations["loaded_rules"] = int(installed["header"]["total"])
        if nft_scale:
            observations["loaded_rules"], _ = baselines.read_nft_acl_scale(runner, int(run["variant"]))
        probe = _run_remote_probe_loop(runner, cfg, families, duration, run["seed"], work_dir, scenario)
        if scenario == "S6.2" and int(run["variant"]) > 0:
            # Measure worst-case hit-path lookup (last installed rule: VLAN-tagged UDP/9001) alongside miss-path probes.
            scale_rules = list(baselines.acl_scale_matches(int(run["variant"])))
            last_acl, last_seq, last_src_cidr, last_vlan = scale_rules[-1]
            hit_src_v4 = last_src_cidr.replace(".0/24", ".10")
            hw_spec = _hw_spec(protocol, cfg)
            hit_pps = int(hw_spec.get("acl_hit_probe_pps", 1000))
            hit_dur = max(1, int(schedule["sustain_s"]))
            hit_res = _run_node1_traffic(
                runner, cfg,
                [
                    "--mode", "acl-hit-probe",
                    "--families", "ipv4",
                    "--src-v4", hit_src_v4,
                    "--dst-v4", cfg["vip_v4"],
                    "--vlan", str(last_vlan),
                    "--pps", str(hit_pps),
                    "--duration-s", str(hit_dur),
                    "--iface", cfg["node1_if"],
                    "--dst-mac", cfg["node2_outside_mac"],
                    "--seed", str(run["seed"]),
                    "--isolated-confirmed",
                ],
                timeout=int(max(30, hit_dur + 20)),
            )
            if hit_res.returncode != 0:
                raise RuntimeError(f"S6.2 hit-path probe failed (rc={hit_res.returncode})")
            hit_tx = _extract_tx_packets(hit_res.stdout, "traffic(acl-hit-probe)")
            observations["hit_path_probe"] = {
                "acl_id": last_acl,
                "seq": last_seq,
                "src_v4": hit_src_v4,
                "vlan": last_vlan,
                "tx_packets": hit_tx,
            }
        if nft_scale:
            _, counters = baselines.read_nft_acl_scale(runner, int(run["variant"]))
            manifest.write_json(work_dir / "nft-stats.json", counters)
    finally:
        if handle.is_lapis:
            with suppress(LapisCtlError):
                run_lapisctl(runner, cfg, "acl", "clear", check=True)
                _commit_and_confirm(runner, cfg, "s6-cleanup")
    observations["per_service_bsr"] = probe.get("per_service") or {}
    return {
        "probe": probe,
        "observations": observations,
        "extra_measurements": {"service_latency": _require_service_latency(probe)},
        "omit_default_security": True,
    }


def _measure_acl_matrix(cases, runner, cfg, topology):
    def snapshot():
        acl = parse_acl_stats(run_lapisctl(runner, cfg, "inspect", "acl", "stats", check=True).stdout)
        verdict = read_node2_snapshot(runner, cfg, is_lapis=True, topology=topology)["verdict"]
        counts = {int(row["seq"]): int(row["pkts"]) for row in acl["rules"] if int(row["acl_id"]) == 1}
        return acl["header"].get("counter_epoch"), counts, verdict.get("outside", {}).get("redirect", 0)

    before_epoch, before_hits, before_redirects = snapshot()
    outcomes = _probe_acl_matrix(runner, cfg)
    after_epoch, after_hits, after_redirects = snapshot()
    if before_epoch is None or before_epoch != after_epoch:
        raise RuntimeError("S6.1 ACL counters reset during measurement")
    redirects = after_redirects - before_redirects
    actions, hits = set(), {}
    expected = {"permit-inspect": "delivered", "permit-bypass": "delivered",
                "drop": "timeout", "reject": "refused"}
    for seq, _, _, _, action in cases:
        if seq not in before_hits or seq not in after_hits:
            continue
        count = after_hits[seq] - before_hits[seq]
        hits[str(seq)] = count
        outcome = outcomes.get(str(seq))
        matches = (redirects >= count > 0 and outcome in {"timeout", "delivered"} if action == "redirect"
                   else outcome == expected[action])
        if count > 0 and matches:
            actions.add(action)
    return {"actions": sorted(actions), "rule_hit_deltas": hits, "service_probe_outcomes": outcomes,
            "redirect_verdict_delta": redirects}


def _exec_s7(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    scenario = run["scenario"]
    spec = protocol["scenarios"][scenario]
    ablation_scenario = "s2_shared24_mixed" if scenario == "S7.1" else "s1_lowrate_pulsing"
    sched = run["schedule"]
    trigger_path = f"/tmp/lapis_s7_trigger_{run['run_id']}"
    remote_out = f"/tmp/lapis_s7_out_{run['run_id']}.json"
    local_out = work_dir / "ablation_out.json"
    verified_sources = 0
    pop_obs = 0
    ml_ready = False

    up_res = _run_node1_script(
        runner, cfg, "ablation_gen.py",
        ["setup-ips", "--iface", cfg["node1_if"], "--isolated-confirmed"],
        timeout=30,
    )
    if up_res.returncode != 0:
        raise RuntimeError(f"{scenario} ablation_gen setup-ips failed (rc={up_res.returncode})")
    warmup_limit_s = max(45, int(sched["baseline_s"])) if run["engine"].startswith("lapis-two-tier-") else max(10, int(sched["baseline_s"]))
    total_probe_s = float(warmup_limit_s + max(10, sched["sustain_s"]) + max(5, sched["recovery_s"]))
    gen_proc = None
    ddos_sources_sustain: list[dict] = []
    ddos_sources_truncated = False
    is_macro_only = _is_macro_only_engine(run["engine"])
    try:
        runner.ssh(cfg["node1_ssh"], ["rm", "-f", trigger_path], timeout=10)
        gen_cmd = [
            "ssh", *_ssh_popen_opts(runner), "--", cfg["node1_ssh"],
            shlex.join([
                "sudo", "-n", "python3", f"{cfg['remote_node1_dir']}/ablation_gen.py", "run",
                "--scenario", ablation_scenario,
                "--iface", cfg["node1_if"],
                "--dst-ip", cfg["vip_v4"],
                "--seed", str(run["seed"]),
                "--max-warmup-s", str(warmup_limit_s),
                "--sustain-s", str(max(10, sched["sustain_s"])),
                "--recovery-s", str(max(5, sched["recovery_s"])),
                "--trigger-file", trigger_path,
                "--out", remote_out,
                "--isolated-confirmed",
            ]),
        ]
        gen_proc = runner.popen(gen_cmd, stderr_path=work_dir / "ablation_stderr.log")
        min_obs = int(spec["micro_readiness"]["observations"])
        if handle.is_lapis:
            def _check_ready():
                nonlocal verified_sources, pop_obs, ml_ready
                st_res = run_lapisctl(runner, cfg, "inspect", "ddos", "status", check=True)
                st = parse_ddos_status(st_res.stdout)
                pop_obs = max(pop_obs, int(st.get("pop_ready_obs", 0)))
                ml_ready = int(st.get("ml_ready", 0)) == 1
                v_cnt = read_verified_host_count(runner, cfg)
                verified_sources = max(verified_sources, v_cnt)
                if run["engine"].startswith("lapis-two-tier-"):
                    return ml_ready and pop_obs >= min_obs
                return verified_sources > 0

            wait_for(_check_ready, timeout=float(warmup_limit_s), runner=runner, step=0.5)
        else:
            runner.sleep(min(10.0, float(warmup_limit_s)))
        trigger = runner.ssh(cfg["node1_ssh"], ["touch", trigger_path], timeout=10)
        if trigger.returncode != 0:
            raise RuntimeError(f"{scenario} could not mark the sustain start")
        t_sustain_start = monotonic()
        t_sustain_end = t_sustain_start + sched["sustain_s"]
        if handle.is_lapis:
            snapshot_time = t_sustain_start + 0.8 * sched["sustain_s"]
            runner.sleep(max(0.0, snapshot_time - monotonic()))
            if monotonic() < t_sustain_end:
                if not is_macro_only:
                    ddos_sources_sustain, ddos_sources_truncated = fetch_all_ddos_sources(runner, cfg)
                verified_sources = max(verified_sources, read_verified_host_count(runner, cfg))
        if gen_proc is not None:
            rc = gen_proc.wait(timeout=max(60, sched["sustain_s"] + sched["recovery_s"] + 60))
            if rc != 0:
                raise RuntimeError(f"{scenario} ablation_gen.py exited with rc={rc}")
        runner.get(cfg["node1_ssh"], remote_out, local_out)
    finally:
        if gen_proc is not None:
            terminate_process(runner, gen_proc)
        _run_node1_script(
            runner, cfg, "ablation_gen.py",
            ["cleanup-ips", "--iface", cfg["node1_if"], "--isolated-confirmed"],
            timeout=30,
        )

    if not local_out.is_file():
        raise RuntimeError(f"{scenario} missing ablation_out.json from node1")
    try:
        ablation_data = json.loads(local_out.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise RuntimeError(f"{scenario} corrupt ablation_out.json: {exc}") from exc

    pure = ablation_data.get("pure_benign") or ablation_data.get("benign") or {}
    cfg.setdefault("_gen_reports", []).append({  # audit F26: client-side failures are not DUT effects
        "script": "ablation_gen.py",
        "tx_packets": int((ablation_data.get("pure_benign") or {}).get("attempted", 0))
                      + int((ablation_data.get("cgnat_benign") or {}).get("attempted", 0)),
        "offered_pps_drift_pct": 0.0, "max_abs_drift_pct": 0.0,
        "send_errors": int(ablation_data.get("client_errors", 0)),
    })
    cgnat = ablation_data.get("cgnat_benign") or {}
    bots = ablation_data.get("bots") or {}
    benign_ok = int(pure.get("succeeded", 0))
    benign_att = int(pure.get("attempted", 0))
    cgnat_ok = int(cgnat.get("succeeded", 0))
    cgnat_att = int(cgnat.get("attempted", 0))
    bot_att = int(bots.get("tx_packets", bots.get("offered_packets", bots.get("total_tx_pkts", 0))))
    bot_drop = int(bots.get("blocked_packets", 0))
    if benign_att <= 0 or cgnat_att <= 0 or bot_att <= 0:
        raise RuntimeError(
            f"{scenario} incomplete ablation_gen measurements: "
            f"pure={benign_att}, cgnat={cgnat_att}, bots={bot_att}"
        )
    verified_sources = max(verified_sources, int(bots.get("verified_handshake_count", 0)))

    # Build real per-source classification from actual per-IP telemetry + inspect ddos sources
    # Merge full sustain-window EV_V5_SRC transitions so sources flagged earlier in sustain are
    # not missed by a single late `inspect ddos sources` snapshot.
    raw_tel_lines = _read_jsonl_lines(handle.log_path, runner=runner) if handle.is_lapis else []
    flagged_by_ip = {row["ip"]: dict(row) for row in ddos_sources_sustain if "ip" in row}
    _act_rank = {"pass": 0, "probation": 1, "block": 2}
    for raw in raw_tel_lines:
        try:
            entry = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(entry, dict) or entry.get("ev") != "v5_src":
            continue
        ts = entry.get("t")
        if isinstance(ts, (int, float)) and not (t_sustain_start <= float(ts) <= t_sustain_end):
            continue
        ip = str(entry.get("src_ip") or "").strip()
        act = str(entry.get("src_action") or "").strip()
        if not ip or act not in {"probation", "block"}:
            continue
        score_raw = int(entry.get("loda_score", 0))
        prev = flagged_by_ip.get(ip)
        if prev is None:
            flagged_by_ip[ip] = {"ip": ip, "action": act, "loda_score": score_raw}
        else:
            if _act_rank.get(act, 0) > _act_rank.get(str(prev.get("action", "")), 0):
                prev["action"] = act
            if score_raw > int(prev.get("loda_score", 0)):
                prev["loda_score"] = score_raw
    cgnat_per_ip = cgnat.get("per_ip") or {}
    bot_per_ip = bots.get("per_ip") or {}
    src_labels: list[int] = []
    src_preds: list[int] = []
    src_scores: list[float] = []
    collateral_blocked = 0
    collateral_probation = 0
    cgnat_degraded = 0
    enforced_bot_blocked = 0
    enforced_bot_probation = 0
    for ip, st in sorted(cgnat_per_ip.items()):
        src_labels.append(0)
        flagged = flagged_by_ip.get(ip)
        att_i = int(st.get("attempted", 0))
        ok_i = int(st.get("succeeded", 0))
        if att_i > 0 and (ok_i / att_i) < 0.5:
            cgnat_degraded += 1
        act = str(flagged.get("action") or "pass") if flagged else "pass"
        if act == "block":
            collateral_blocked += 1
        elif act == "probation":
            collateral_probation += 1
        # Micro prediction reflects actual detector output only (never client service failure).
        is_flagged = act in {"block", "probation"}
        src_preds.append(1 if is_flagged else 0)
        src_scores.append(float(flagged["loda_score"]) / 1000.0 if flagged and "loda_score" in flagged else 0.0)
    for ip, st in sorted(bot_per_ip.items()):
        src_labels.append(1)
        flagged = flagged_by_ip.get(ip)
        act = str(flagged.get("action") or "pass") if flagged else "pass"
        if act == "block":
            enforced_bot_blocked += 1
        elif act == "probation":
            enforced_bot_probation += 1
        # Micro prediction reflects actual detector output only (never client TX-RX loss).
        is_flagged = act in {"block", "probation"}
        src_preds.append(1 if is_flagged else 0)
        src_scores.append(float(flagged["loda_score"]) / 1000.0 if flagged and "loda_score" in flagged else 0.0)
    collateral_total = int(cgnat.get("total_ips", len(cgnat_per_ip)))
    if not cgnat_per_ip:
        cgnat_degraded = int(cgnat.get("degraded_ips", cgnat.get("blocked_ips", 0)))
        collateral_blocked = int(cgnat.get("blocked_ips", 0)) if handle.is_lapis else 0
    # PLAN Butir 3 (B06): cgnat_degraded_ips_pct (delivery <50%) is the primary symmetric collateral
    # metric across ALL engines; enforced_disposition remains a LAPIS diagnostic.
    measurements = {"security": {
        "pure_benign": [benign_ok, benign_att],
        "cgnat_benign": [cgnat_ok, cgnat_att],
        "attack": [bot_drop, bot_att],
        "collateral": [cgnat_degraded, collateral_total],
        "cgnat_degraded": [cgnat_degraded, collateral_total],
        "attack_attribution": "end_to_end_loss",
        "cohort_delivery": {
            "pure_benign": {"succeeded": benign_ok, "attempted": benign_att},
            "cgnat_benign": {
                "succeeded": cgnat_ok,
                "attempted": cgnat_att,
                "degraded_ips": cgnat_degraded,
                "total_ips": collateral_total,
            },
            "bots_client_loss": {"unreplied_packets": bot_drop, "tx_packets": bot_att},
        },
        "enforced_disposition": {
            "cgnat_blocked_ips": collateral_blocked,
            "cgnat_probation_ips": collateral_probation,
            "bot_blocked_ips": enforced_bot_blocked,
            "bot_probation_ips": enforced_bot_probation,
            "bot_total_ips": len(bot_per_ip),
        },
    }}
    if handle.is_lapis:
        if not cgnat_per_ip or not bot_per_ip:
            raise RuntimeError(f"{scenario} missing per-IP CGNAT/bot measurements")
        records = _extract_daemon_window_records(raw_tel_lines)
        timed = [rec for rec in records if rec["t"] is not None]
        if not timed:
            raise RuntimeError(f"{scenario} missing timestamped daemon telemetry for macro classification")
        micro_entry = (
            {"status": "N/A", "applicable": False, "reason": "macro_only_engine"}
            if is_macro_only
            else {
                "labels": src_labels,
                "predictions": src_preds,
                "scores": src_scores,
                "truncated": bool(ddos_sources_truncated),
                "eligible_sources": len(src_labels),
                "observed_sources": len(src_labels),
                "coverage": 1.0 if src_labels else None,
            }
        )
        measurements["classification"] = {
            "macro_epoch": {
                "labels": [int(t_sustain_start <= rec["t"] < t_sustain_end) for rec in timed],
                "predictions": [rec["pred"] for rec in timed],
                "scores": [rec["score"] for rec in timed],
            },
            "micro_source": micro_entry,
        }

    return {
        "observations": {
            "ablation_scenario": ablation_scenario,
            "verified_sources": verified_sources,
            "population_observations": pop_obs,
            "ml_ready": ml_ready,
            "sustain_start_monotonic_s": t_sustain_start,
            "sustain_end_monotonic_s": t_sustain_end,
        },
        "extra_measurements": measurements,
        "omit_default_packet_security": True,
    }


def _audit_spoofed_attack_micro_na(ddos_srcs: list[dict], ev_v5_src: list[dict],
                                   benign_roster: set[str], *, truncated: bool,
                                   attacker_roster_size: int) -> dict:
    """Report Tier-2B micro_source as N/A for unverified/spoofed attacks while auditing benign FPs.

    By LAPIS architectural invariant (Wang et al. 2022 zero-spoofed-LRU-allocation), spoofed IPs are
    mitigated at Tier-1/Tier-2A and never enter Tier-2B v5_src_state; evaluating Tier-2B recall against
    spoofed IPs is structurally invalid, whereas benign false-block/probation auditing remains meaningful.
    """
    _act_rank = {"pass": 0, "probation": 1, "block": 2}
    detections: dict[str, str] = {}
    for row in ddos_srcs:
        ip_s = str(row.get("ip") or "").strip()
        act = str(row.get("action") or "pass").strip()
        if ip_s and act in _act_rank:
            if _act_rank[act] > _act_rank.get(detections.get(ip_s, "pass"), 0) or ip_s not in detections:
                detections[ip_s] = act
    for row in ev_v5_src:
        ip_s = str(row.get("src_ip") or row.get("ip") or "").strip()
        act = str(row.get("src_action") or row.get("action") or "").strip()
        if ip_s and act in _act_rank:
            if _act_rank[act] > _act_rank.get(detections.get(ip_s, "pass"), 0) or ip_s not in detections:
                detections[ip_s] = act
    benign_false_blocks = sum(1 for ip_s in benign_roster if detections.get(ip_s) == "block")
    benign_false_probations = sum(1 for ip_s in benign_roster if detections.get(ip_s) == "probation")
    unattributed = sorted(ip_s for ip_s in detections if ip_s not in benign_roster)
    return {
        "status": "N/A",
        "applicable": False,
        "reason": "unverified_spoofed_attack_tier2a_only",
        "attacker_roster_size": int(attacker_roster_size),
        "benign_sources_evaluated": len(benign_roster),
        "benign_false_blocks": benign_false_blocks,
        "benign_false_probations": benign_false_probations,
        "unattributed_sources": unattributed,
        "truncated": bool(truncated),
    }


def _s8_benign_roster(families: list[str]) -> set[str]:
    """Complete benign source IP roster active across S8.1/S8.3 (probes + ablation warmup + domain_b)."""
    roster = {traffic.BENIGN_SOURCE[f] for f in families if f in traffic.BENIGN_SOURCE}
    if "ipv4" in families:
        # Phase 1 ablation_gen pure benign (198.18.10.10..17), CGNAT benign (100.64.24.10..25),
        # and Phase 2 flash_crowd / domain_b benign pool (198.18.10.20..51).
        roster.update(f"198.18.10.{i}" for i in range(10, 52))
        roster.update(f"100.64.24.{i}" for i in range(10, 26))
    return roster


def _classification_from_layer1_summary(summary: dict) -> dict:
    """Reconstruct exact binary observation vectors from measured eval_layer1 TP/TN/FP/FN counts."""
    tp = int(summary.get("tp", 0))
    tn = int(summary.get("tn", 0))
    fp = int(summary.get("fp", 0))
    fn = int(summary.get("fn", 0))
    if tp + tn + fp + fn <= 0:
        raise ValueError("eval_layer1 summary has zero observations")
    labels = [1] * (tp + fn) + [0] * (tn + fp)
    preds = [1] * tp + [0] * fn + [0] * tn + [1] * fp
    return {"labels": labels, "predictions": preds}


def _exec_s8(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    scenario = run["scenario"]
    if scenario == "S8.1b":
        dataset = cfg.get("in_domain_manifest")
        if dataset is None:
            raise ValueError("S8.1b requires --in-domain-manifest with disjoint labeled captures")
        report_path = work_dir / "in_domain_retrain.json"
        proc = runner.run([
            "python3", str(manifest.ROOT / "ml/pipelines/macro/train_supervised.py"),
            "--in-domain-manifest", str(dataset), "--in-domain-report", str(report_path),
        ], timeout=3600)
        if proc.returncode != 0:
            raise RuntimeError(f"S8.1b retraining failed: {(proc.stderr or '')[-2000:]}")
        report = manifest.read_json(report_path)
        model = engine_names.LAPIS_ENGINE_SPECS[run["engine"]][1]
        return {
            "observations": {"model_evaluation": report["evaluation"],
                             "model_bundle_sha256": report["model_bundle_sha256"],
                             "manifest_sha256": report["manifest_sha256"]},
            "extra_measurements": {"classification": {
                "macro_epoch": report["test"][model],
                "micro_source": {"labels": [], "predictions": []},
            }},
            "omit_default_packet_security": True,
        }
    if scenario == "S8.2":
        parity_json = work_dir / "parity.json"
        layer1_dir = work_dir / "layer1"
        p_res = runner.run(
            [
                "python3", str(manifest.ROOT / "ml/pipelines/macro/verify_parity.py"),
                "--kernel",
                "--out-json", str(parity_json),
            ],
            timeout=300,
        )
        l_res = runner.run(
            [
                "python3", str(manifest.ROOT / "ml/pipelines/macro/eval_layer1.py"),
                "--out-dir", str(layer1_dir),
            ],
            timeout=300,
        )
        if p_res.returncode != 0 or l_res.returncode != 0:
            raise RuntimeError(f"S8.2 offline parity/layer1 failed (parity_rc={p_res.returncode}, layer1_rc={l_res.returncode})")
        if not parity_json.is_file():
            raise RuntimeError("S8.2 verify_parity.py did not produce parity.json")
        p_obj = json.loads(parity_json.read_text(encoding="utf-8"))
        track_a = p_obj["track_a"]
        kernel = track_a.get("kernel_bpf") or {}
        kernel_ok = (track_a["python_vs_host_c_mismatches"] == 0 and kernel.get("mismatches") == 0
                     and kernel.get("v4_parity_steps", 0) == track_a["total_steps"] > 0)
        metrics_json = layer1_dir / "metrics.json"
        if not metrics_json.is_file():
            raise RuntimeError("S8.2 eval_layer1.py did not produce metrics.json")
        l_obj = json.loads(metrics_json.read_text(encoding="utf-8"))
        _, macro_name = engine_names.LAPIS_ENGINE_SPECS.get(run["engine"], ("macro-only", "rule"))
        eng_key = _MACRO_REPORT_NAMES[_MACRO_ENGINE_INDEX[macro_name]]
        ood_manifest = cfg.get("ood_pcap_manifest")
        if ood_manifest is not None:
            ood_path = Path(ood_manifest)
            if not ood_path.is_file():
                raise RuntimeError(f"S8.2 external OOD PCAP manifest not found: {ood_path}")
            suite_ood = l_obj.get("suite_1d_real_pcaps") or {}
            eng_summary = suite_ood.get(eng_key)
            if not isinstance(eng_summary, dict) or not {"tp", "tn", "fp", "fn"} <= eng_summary.keys():
                raise RuntimeError(f"S8.2 missing external OOD PCAP confusion counts for {eng_key} (no synthetic fallback)")
            evaluation_scope = "cross_dataset_ood_pcap"
            ood_sha256 = labutil.sha256_file(ood_path)
            fixed_corpus_warning = False
        else:
            suite_ood = l_obj.get("suite_1b_unseen_attacks")
            if not isinstance(suite_ood, dict):
                raise RuntimeError("S8.2 metrics.json missing suite_1b_unseen_attacks (no silent fallback to suite_1a_in_dist)")
            eng_summary = suite_ood.get(eng_key)
            if not isinstance(eng_summary, dict):
                raise RuntimeError(f"S8.2 metrics.json missing suite_1b_unseen_attacks summary for {eng_key}")
            evaluation_scope = "synthetic_unseen_attacks"
            ood_sha256 = None
            fixed_corpus_warning = True
        macro_cls = _classification_from_layer1_summary(eng_summary)
        micro_cls = (
            {"status": "N/A", "applicable": False, "reason": "macro_only_engine"}
            if _is_macro_only_engine(run["engine"])
            else {"labels": [], "predictions": []}
        )
        return {
            "observations": {
                "kernel_evidence": kernel_ok,
                "evaluation_scope": evaluation_scope,
                "ood_manifest_sha256": ood_sha256,
                "fixed_corpus_warning": fixed_corpus_warning,
                "metrics_json_sha256": labutil.sha256_file(metrics_json),
                "parity_rc": p_res.returncode,
                "layer1_rc": l_res.returncode,
                "layer1_engine": eng_key,
            },
            "extra_measurements": {
                "classification": {
                    "macro_epoch": macro_cls,
                    "micro_source": micro_cls,
                },
            },
            "omit_default_packet_security": True,
        }

    families = scenarios.supported_families(run)
    sched = run["schedule"]
    baseline_s = max(1, int(sched["baseline_s"]))
    sustain_s = max(1, int(sched["sustain_s"]))
    recovery_s = max(1, int(sched["recovery_s"]))
    total_s = baseline_s + sustain_s + recovery_s

    if scenario == "S8.1":
        spec_s81 = protocol["scenarios"].get("S8.1") or {}
        spec_s71 = protocol["scenarios"].get("S7.1") or {}
        min_obs = int(
            (spec_s81.get("micro_readiness") or spec_s71.get("micro_readiness") or {}).get("observations", 128)
        )
        warmup_limit_s = (
            max(45, baseline_s)
            if run["engine"].startswith("lapis-two-tier-")
            else max(10, baseline_s // 5)
        )
        s81_probe_s = float(warmup_limit_s + sustain_s + recovery_s)
        trigger_path = f"/tmp/lapis_s81_warmup_trigger_{run['run_id']}"
        remote_warmup_out = f"/tmp/lapis_s81_warmup_out_{run['run_id']}.json"
        warmup_pop_obs = 0
        warmup_ml_ready = False

        up_res = _run_node1_script(
            runner, cfg, "ablation_gen.py",
            ["setup-ips", "--iface", cfg["node1_if"], "--isolated-confirmed"],
            timeout=30,
        )
        if up_res.returncode != 0:
            raise RuntimeError(f"{scenario} ablation_gen setup-ips failed (rc={up_res.returncode})")

        probe_h = _start_remote_probe_loop(runner, cfg, families, s81_probe_s, run["seed"], work_dir, "s8_1")
        warmup_proc = None
        t_atk_start = 0.0
        t_atk_end = 0.0
        try:
            # Phase 1: Domain A benign warmup (fulfill micro_readiness >= 128 diverse benign obs
            # before Phase 2 flash_crowd so v5_pop_state never locks onto the domain shift itself).
            runner.ssh(cfg["node1_ssh"], ["rm", "-f", trigger_path], timeout=10)
            warmup_cmd = [
                "ssh", *_ssh_popen_opts(runner), "--", cfg["node1_ssh"],
                shlex.join([
                    "sudo", "-n", "python3", f"{cfg['remote_node1_dir']}/ablation_gen.py", "run",
                    "--scenario", "s3_benign_stress",
                    "--iface", cfg["node1_if"],
                    "--dst-ip", cfg["vip_v4"],
                    "--seed", str(run["seed"]),
                    "--max-warmup-s", str(warmup_limit_s),
                    "--sustain-s", "1",
                    "--recovery-s", "0",
                    "--trigger-file", trigger_path,
                    "--out", remote_warmup_out,
                    "--isolated-confirmed",
                ]),
            ]
            warmup_proc = runner.popen(warmup_cmd, stderr_path=work_dir / "s81_warmup_stderr.log")
            if handle.is_lapis and run["engine"].startswith("lapis-two-tier-"):
                def _check_s81_ready():
                    nonlocal warmup_pop_obs, warmup_ml_ready
                    st_res = run_lapisctl(runner, cfg, "inspect", "ddos", "status", check=True)
                    st = parse_ddos_status(st_res.stdout)
                    warmup_pop_obs = max(warmup_pop_obs, int(st.get("pop_ready_obs", 0)))
                    warmup_ml_ready = int(st.get("ml_ready", 0)) == 1
                    return warmup_ml_ready and warmup_pop_obs >= min_obs

                wait_for(_check_s81_ready, timeout=float(warmup_limit_s), runner=runner, step=0.5)
            else:
                runner.sleep(max(1.0, baseline_s / 5.0))
            trig = runner.ssh(cfg["node1_ssh"], ["touch", trigger_path], timeout=10)
            if trig.returncode != 0:
                raise RuntimeError(f"{scenario} could not finish Domain A warmup trigger")
            wrc = warmup_proc.wait(timeout=30)
            warmup_proc = None
            if wrc != 0:
                raise RuntimeError(f"{scenario} Domain A warmup ablation_gen.py failed (rc={wrc})")

            # Phase 2: Sudden Benign Domain Shift / Flash Crowd (0 attackers)
            hw_spec = _hw_spec(protocol, cfg)
            flash_pps = int(hw_spec.get("flash_crowd_pps", 1000))
            shift_pps = int(hw_spec.get("domain_shift_pps", 5000))
            attack_pps = int(hw_spec.get("attack_pps", 50000))
            phase_s = max(2, sustain_s // 3)
            p2 = _run_node1_script(
                runner, cfg, "paced_gen.py",
                [
                    "--regime", "flash_crowd",
                    "--pps", str(flash_pps),
                    "--warmup-s", "1",
                    "--sustain-s", str(phase_s),
                    "--recovery-s", "1",
                    "--iface", cfg["node1_if"],
                    "--dst-mac", cfg["node2_outside_mac"],
                    "--dst-ip", cfg["vip_v4"],
                    "--seed", str(run["seed"]),
                    "--isolated-confirmed",
                ],
                timeout=int(max(60, sustain_s + 30)),
            )
            if p2.returncode != 0:
                raise RuntimeError(f"{scenario} flash_crowd paced_gen.py failed (rc={p2.returncode})")
            p2b = _run_node1_traffic(
                runner, cfg,
                [
                    "--mode", "domain-shift", "--subcase", "domain_b",
                    "--families", ",".join(families), "--pps", str(shift_pps), "--duration-s", str(phase_s),
                    "--iface", cfg["node1_if"], "--dst-mac", cfg["node2_outside_mac"],
                    "--dst-v4", cfg["vip_v4"], "--dst-v6", cfg["vip_v6"],
                    "--seed", str(run["seed"]), "--isolated-confirmed",
                ],
                timeout=int(max(30, phase_s + 25)),
            )
            if p2b.returncode != 0:
                raise RuntimeError(f"{scenario} domain_b traffic failed (rc={p2b.returncode})")
            # Phase 3: Post-shift attack on top of Domain B
            t_atk_start = monotonic()
            p3 = _run_node1_script(
                runner, cfg, "multi_attack_gen.py",
                [
                    "--iface", cfg["node1_if"],
                    "--dst-mac", cfg["node2_outside_mac"],
                    "--dst-ip", cfg["vip_v4"],
                    "--seconds", str(max(2, sustain_s // 3)),
                    "--pps", str(attack_pps),
                    "--ip-mode", "disjoint",
                    "--seed", str(run["seed"]),
                    "--isolated-confirmed",
                ],
                timeout=int(max(60, sustain_s + 30)),
            )
            t_atk_end = monotonic()
            if p3.returncode != 0:
                raise RuntimeError(f"{scenario} post-shift multi_attack_gen.py failed (rc={p3.returncode})")
            if _extract_tx_packets(p3.stdout, "multi_attack_gen.py") <= 0:
                raise RuntimeError(f"{scenario} post-shift multi_attack_gen.py sent 0 packets")
        finally:
            if warmup_proc is not None:
                terminate_process(runner, warmup_proc)
            probe = _finish_remote_probe_loop(runner, cfg, probe_h)
            _run_node1_script(
                runner, cfg, "ablation_gen.py",
                ["cleanup-ips", "--iface", cfg["node1_if"], "--isolated-confirmed"],
                timeout=30,
            )

        raw_tel_lines = _read_jsonl_lines(handle.log_path, runner=runner)
        win_records = _extract_daemon_window_records(raw_tel_lines)
        if not win_records:
            raise RuntimeError(f"{scenario} empty daemon JSONL telemetry (zero-fabrication gate)")
        timed_records = [rec for rec in win_records if rec["t"] is not None]
        if not timed_records:
            raise RuntimeError(f"{scenario} missing timestamped daemon windows (no ordinal 50/50 fallback)")
        labels = [1 if (t_atk_start <= rec["t"] <= t_atk_end) else 0 for rec in timed_records]
        preds = [rec["pred"] for rec in timed_records]
        scores = [rec["score"] for rec in timed_records]
        ev_v5_src = []
        for raw_ln in raw_tel_lines:
            try:
                e = json.loads(raw_ln)
            except ValueError:
                continue
            if isinstance(e, dict) and e.get("ev") == "v5_src":
                ev_v5_src.append(e)
        actual_attacker_ips = _extract_generator_attacker_ips(
            p3.stdout, fallback_ips=_build_disjoint_attacker_pool(4096)
        )
        if _is_macro_only_engine(run["engine"]):
            micro_cls = {"status": "N/A", "applicable": False, "reason": "macro_only_engine"}
        else:
            ddos_srcs, srcs_truncated = (
                fetch_all_ddos_sources(runner, cfg)
                if handle.is_lapis
                else ([], False)
            )
            micro_cls = _audit_spoofed_attack_micro_na(
                ddos_srcs, ev_v5_src, _s8_benign_roster(families),
                truncated=srcs_truncated,
                attacker_roster_size=len(actual_attacker_ips),
            )
        return {
            "probe": probe,
            "observations": {
                "phases": ["domain_a", "flash_crowd_domain_b", "post_shift_attack"],
                "attack_start_monotonic_s": t_atk_start,
                "attack_end_monotonic_s": t_atk_end,
                "attacker_roster_size": len(actual_attacker_ips),
                "warmup_population_observations": warmup_pop_obs,
                "warmup_ml_ready": warmup_ml_ready,
            },
            "extra_measurements": {
                "classification": {
                    "macro_epoch": {"labels": labels, "predictions": preds, "scores": scores},
                    "micro_source": micro_cls,
                },
            },
            "omit_default_packet_security": True,
        }

    if scenario != "S8.3":
        raise ValueError(f"unsupported live S8 scenario {scenario!r} (S8.4 is covered_by S3.2/S11)")

    # S8.3 Boiling-Frog gradual drift (PLAN Butir 2 / B05)
    static_neigh = ensure_static_neighbors(runner, cfg, run["topology"])
    baseline_samples: list[dict] = []
    per_class_samples: dict[str, list[dict]] = {name: [] for name in _CLS_NAMES}
    micro_samples: list[dict] = []
    stop_sampling = threading.Event()

    def _capture_drift_point():
        if not handle.is_lapis:
            return
        sampled_at = monotonic()
        win_gen = read_v5_window_gen_id(runner, cfg, log_path=handle.log_path)
        for cls_name in _CLS_NAMES:
            cls_idx = _CLS_INDEX[cls_name]
            cls_st = read_v5_macro_baseline_state(runner, cfg, run["engine"], cls_idx=cls_idx)
            if cls_st is None:
                continue
            sample = {
                "monotonic_s": sampled_at,
                "window_gen_id": win_gen,
                "cls": cls_name,
                "mu": cls_st["mu"],
                "normalizer_count": cls_st["normalizer_count"],
                "initialized": cls_st["initialized"],
                "eval_count": cls_st["eval_count"],
            }
            per_class_samples[cls_name].append(sample)
            if cls_idx == _CLS_INDEX["udp"]:
                baseline_samples.append(sample)
        if run["engine"].startswith("lapis-two-tier-"):
            pop = read_v5_pop_norm(runner, cfg)
            if pop and pop.get("mu") and pop.get("anchor_mu") and pop.get("mad") and pop.get("anchor_mad"):
                locked = int(pop.get("anchor_locked", 0))
                initialized = int(pop.get("initialized", 0))
                ready_obs = int(pop.get("ready_obs", 0))
                for feature, values in enumerate(zip(pop["mu"], pop["anchor_mu"], pop["mad"], pop["anchor_mad"])):
                    mu_v, amu_v, mad_v, amad_v = values
                    micro_samples.append({
                        "monotonic_s": sampled_at,
                        "feature": feature,
                        "anchor_locked": locked,
                        "initialized": initialized,
                        "ready_obs": ready_obs,
                        "mu": int(mu_v),
                        "anchor_mu": int(amu_v),
                        "mad": int(mad_v),
                        "anchor_mad": int(amad_v),
                    })

    def _sample_drift_until_stopped():
        next_tick = time.monotonic() + 1.0
        while not stop_sampling.wait(max(0.0, next_tick - time.monotonic())):
            _capture_drift_point()
            now = time.monotonic()
            next_tick += 1 + max(0, int(now - next_tick))

    probe_h = _start_remote_probe_loop(runner, cfg, families, float(total_s), run["seed"], work_dir, "s8_3")
    t_ramp_start = monotonic()
    t_post_ramp_start = t_ramp_start
    t_ramp_end = t_ramp_start
    r1_stdout = ""
    r2_stdout = ""
    sampler = threading.Thread(target=_sample_drift_until_stopped) if handle.is_lapis else None
    try:
        _capture_drift_point()
        if sampler is not None:
            sampler.start()
        if baseline_s > 0:
            runner.sleep(min(15, baseline_s))
        t_ramp_start = monotonic()
        hw_spec = _hw_spec(protocol, cfg)
        low_slow_pps = int(hw_spec.get("low_slow_ramp_pps", 600))
        bf_pps = int(hw_spec.get("boiling_frog_pps", 1500))
        half_s = max(2, sustain_s // 2)
        r1 = _run_node1_script(
            runner, cfg, "paced_gen.py",
            [
                "--regime", "low_and_slow_ramp",
                "--pps", str(low_slow_pps),
                "--warmup-s", "1",
                "--sustain-s", str(half_s),
                "--recovery-s", "1",
                "--iface", cfg["node1_if"],
                "--dst-mac", cfg["node2_outside_mac"],
                "--dst-ip", cfg["vip_v4"],
                "--seed", str(run["seed"]),
                "--isolated-confirmed",
            ],
            timeout=int(max(60, sustain_s + 30)),
        )
        if r1.returncode != 0:
            raise RuntimeError(f"S8.3 paced_gen.py failed (rc={r1.returncode})")
        r1_stdout = r1.stdout or ""
        t_post_ramp_start = monotonic()
        r2 = _run_node1_traffic(
            runner, cfg,
            [
                "--mode", "domain-shift", "--subcase", "boiling_frog",
                "--families", ",".join(families), "--pps", str(bf_pps), "--duration-s", str(half_s),
                "--iface", cfg["node1_if"], "--dst-mac", cfg["node2_outside_mac"],
                "--dst-v4", cfg["vip_v4"], "--dst-v6", cfg["vip_v6"],
                "--seed", str(run["seed"]), "--isolated-confirmed",
            ],
            timeout=int(max(30, half_s + 25)),
        )
        t_ramp_end = monotonic()
        if r2.returncode != 0:
            raise RuntimeError(f"S8.3 boiling_frog traffic failed (rc={r2.returncode})")
        r2_stdout = r2.stdout or ""
    finally:
        stop_sampling.set()
        if sampler is not None and sampler.ident is not None:
            sampler.join()
        probe = _finish_remote_probe_loop(runner, cfg, probe_h)
    _capture_drift_point()

    raw_tel_lines = _read_jsonl_lines(handle.log_path, runner=runner)
    win_records = _extract_daemon_window_records(raw_tel_lines)
    if not win_records:
        raise RuntimeError("S8.3 empty daemon JSONL telemetry (zero-fabrication gate)")
    timed_records = [rec for rec in win_records if rec["t"] is not None]
    if not timed_records:
        raise RuntimeError("S8.3 missing timestamped daemon windows (no ordinal 50/50 fallback)")
    baseline = [sample["mu"] for sample in baseline_samples]
    if len(baseline_samples) < 2:
        raise RuntimeError("S8.3 insufficient real macro baseline samples (zero-fabrication gate)")

    # B05: report ramp_tpr (low_and_slow_ramp) separately from post_ramp_tpr (boiling_frog),
    # and label both gradual attack phases as positive instead of marking the ramp phase as benign (0).
    ramp_records = [rec for rec in timed_records if t_ramp_start <= rec["t"] < t_post_ramp_start]
    post_ramp_records = [rec for rec in timed_records if t_post_ramp_start <= rec["t"] <= t_ramp_end]
    ramp_tpr = (
        sum(1 for rec in ramp_records if rec["pred"] == 1) / len(ramp_records)
        if ramp_records else None
    )
    post_ramp_tpr = (
        sum(1 for rec in post_ramp_records if rec["pred"] == 1) / len(post_ramp_records)
        if post_ramp_records else None
    )
    labels = [1 if (t_ramp_start <= rec["t"] <= t_ramp_end) else 0 for rec in timed_records]
    preds = [rec["pred"] for rec in timed_records]
    scores = [rec["score"] for rec in timed_records]

    ev_v5_src = []
    for raw_ln in raw_tel_lines:
        try:
            e = json.loads(raw_ln)
        except ValueError:
            continue
        if isinstance(e, dict) and e.get("ev") == "v5_src":
            ev_v5_src.append(e)
    r1_fallback_ips = tuple(f"198.19.1.{i}" for i in range(1, 25))
    r2_fallback_ips = tuple(
        ip_s
        for fam in families
        for ip_s in (traffic.BOTNET_V6_SAMPLE[:32] if fam == "ipv6" else traffic.BOTNET_V4_SAMPLE[:32])
    )
    r1_ips = _extract_generator_attacker_ips(r1_stdout, fallback_ips=r1_fallback_ips)
    r2_ips = _extract_generator_attacker_ips(r2_stdout, fallback_ips=r2_fallback_ips)
    actual_attacker_ips = tuple(dict.fromkeys((*r1_ips, *r2_ips)))
    if _is_macro_only_engine(run["engine"]):
        micro_cls = {"status": "N/A", "applicable": False, "reason": "macro_only_engine"}
    else:
        ddos_srcs, srcs_truncated = (
            fetch_all_ddos_sources(runner, cfg)
            if handle.is_lapis
            else ([], False)
        )
        micro_cls = _audit_spoofed_attack_micro_na(
            ddos_srcs, ev_v5_src, _s8_benign_roster(families),
            truncated=srcs_truncated,
            attacker_roster_size=len(actual_attacker_ips),
        )

    extra = {
        "classification": {
            "macro_epoch": {"labels": labels, "predictions": preds, "scores": scores},
            "micro_source": micro_cls,
        },
        "macro_drift": {
            "baseline": baseline,
            "samples": baseline_samples,
            "ramp_tpr": ramp_tpr,
            "post_ramp_tpr": post_ramp_tpr,
            "in_domain_recall": None,
            "ood_recall": None,
            "target_class": "udp",
            "per_class_samples": per_class_samples,
        },
    }
    if run["engine"].startswith("lapis-two-tier-"):
        if not micro_samples:
            raise RuntimeError("S8.3 missing real v5_pop_state micro_drift samples (zero-fabrication gate)")
        extra["micro_drift"] = {
            "samples": micro_samples,
            "max_mad": _V5_MAX_MAD,
        }
    return {
        "probe": probe,
        "observations": {
            "drift_pattern": "boiling_frog",
            "macro_drift_target_class": "udp",
            "macro_baseline_samples": baseline_samples,
            "ramp_start_monotonic_s": t_ramp_start,
            "post_ramp_start_monotonic_s": t_post_ramp_start,
            "ramp_end_monotonic_s": t_ramp_end,
            "ramp_windows": len(ramp_records),
            "post_ramp_windows": len(post_ramp_records),
            "attacker_roster_size": len(actual_attacker_ips),
            "static_neighbors": static_neigh,
        },
        "extra_measurements": extra,
        "omit_default_packet_security": True,
    }


def _parse_sock_ops_established(status_text: str) -> int | None:
    m = re.search(r"\bsk_established_cnt=(\d+)\b", status_text or "")
    return int(m.group(1)) if m else None


def _exec_s9_2(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    variant = run["variant"]
    families = scenarios.supported_families(run)
    sched = run["schedule"]
    obs = {"topology": "host-2vm", "variant": variant}
    sockops_before_cnt: int | None = None
    if handle.is_lapis:
        kern_json = _parse_ok_json(run_lapisctl(runner, cfg, "inspect", "kernel", check=True).stdout, "inspect kernel")
        sockops_before = (run_lapisctl(runner, cfg, "inspect", "tcp-observer", check=True).stdout or "").strip()
        obs["tcx_egress_present"] = bool((kern_json.get("hook_capabilities") or {}).get("tc_egress", False))
        obs["sock_ops_before"] = sockops_before[:200]
        sockops_before_cnt = _parse_sock_ops_established(sockops_before)
        obs["sock_ops_status"] = sockops_before[:200]
    attack_offered = 0
    attack_pps = int(_hw_spec(protocol, cfg).get("attack_pps", 50000))
    sustain_s = max(2, int(sched["sustain_s"]))
    probe_dur = float(sustain_s) if variant == "H2_H3" else 3.0
    probe_h = _start_remote_probe_loop(runner, cfg, families, probe_dur, run["seed"], work_dir, f"s9_2_{variant}")
    oob_box: dict = {}
    try:
        if variant == "H2_H3":
            def _probe_oob_under_attack():
                runner.sleep(min(5.0, sustain_s / 2.0))
                oob_box["oob"] = probe_oob_management(runner, cfg, is_lapis=handle.is_lapis, samples=5, monotonic=monotonic)

            oob_thread = threading.Thread(target=_probe_oob_under_attack)
            oob_thread.start()
            try:
                res = _run_node1_script(
                    runner, cfg, "multi_attack_gen.py",
                    [
                        "--iface", cfg["node1_if"],
                        "--dst-mac", cfg["node2_outside_mac"],
                        "--dst-ip", cfg["vip_v4"],
                        "--seconds", str(sustain_s),
                        "--pps", str(attack_pps),
                        "--ip-mode", "disjoint",
                        "--seed", str(run["seed"]),
                        "--isolated-confirmed",
                    ],
                    timeout=int(max(60, sustain_s + 45)),
                )
            finally:
                oob_thread.join(timeout=30.0)
            if res.returncode != 0:
                raise RuntimeError(f"S9.2 H2_H3 multi_attack_gen.py failed (rc={res.returncode})")
            attack_offered = _extract_tx_packets(res.stdout, "multi_attack_gen.py")
            if attack_offered <= 0:
                raise RuntimeError("S9.2 H2_H3 multi_attack_gen.py transmitted 0 packets")
        oob = oob_box.get("oob") or probe_oob_management(runner, cfg, is_lapis=handle.is_lapis, samples=5, monotonic=monotonic)
    finally:
        probe = _finish_remote_probe_loop(runner, cfg, probe_h)
    if handle.is_lapis:
        sockops_after = (run_lapisctl(runner, cfg, "inspect", "tcp-observer", check=True).stdout or "").strip()
        obs["sock_ops_status"] = sockops_after[:200]
        after_cnt = _parse_sock_ops_established(sockops_after)
        if sockops_before_cnt is not None and after_cnt is not None:
            obs["sk_established_cnt_before"] = sockops_before_cnt
            obs["sk_established_cnt_after"] = after_cnt
            obs["sk_established_cnt_delta"] = after_cnt - sockops_before_cnt
    return {
        "probe": probe,
        "observations": obs,
        "extra_measurements": {"oob": oob},
        "attack_offered": attack_offered,
    }


def _exec_s10(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    spec = protocol["scenarios"]["S10"]
    hw_spec = _hw_spec(protocol, cfg)
    load_pps = int(hw_spec.get("s10_evaluation_load_pps", spec["evaluation_load_pps"]))
    families = scenarios.supported_families(run)
    sched = run["schedule"]
    sustain_s = max(5, int(sched["sustain_s"]))

    # Stage an active 1-based ACL rule prior to injected crash to prove zero lost active rules
    rules_before = 0
    if handle.is_lapis:
        run_lapisctl(runner, cfg, "tx", "discard", check=True)
        run_lapisctl(runner, cfg, "acl", "rule", "add", "seq=10", "acl=1",
                     "dir=ingress", "stage=pre", "if=outside", "act=drop",
                     "src=198.19.99.0/24", "proto=udp", "dport=9001", check=True)
        run_lapisctl(runner, cfg, "acl", "attach", "set", "dir=ingress", "hook=xdp",
                     "stage=pre", "if=outside", "acls=1", check=True)
        _commit_and_confirm(runner, cfg, "s10-pre-chaos")
        pol_before = run_lapisctl(runner, cfg, "inspect", "acl", "policy", "running", check=True).stdout
        rules_before = parse_acl_policy_rule_count(pol_before)
        if rules_before < 1:
            raise RuntimeError("S10 pre-chaos ACL rule failed to appear in running policy JSON")

    # Bound S10 chaos window so burst_sender exits naturally and emits valid JSON (0 orphans, no dilution).
    atk_dur = min(sustain_s, 30)
    pre_kill_s = min(6.0, max(2.0, atk_dur / 5.0))
    atk_cmd = [
        "ssh", *_ssh_popen_opts(runner), "--", cfg["node1_ssh"],
        shlex.join([
            "sudo", "-n", "python3", f"{cfg['remote_node1_dir']}/burst_sender.py",
            "--iface", cfg["node1_if"],
            "--dst-mac", cfg["node2_outside_mac"],
            "--dst-ip", cfg["vip_v4"],
            "--profile", "mix",
            "--dport", "9999",
            "--ip-mode", "disjoint",
            "--backend", "auto",
            "--pps", str(load_pps),
            "--seconds", str(atk_dur),
            "--seed", str(run["seed"]),
            "--isolated-confirmed",
        ]),
    ]
    atk_stdout = work_dir / "s10_atk_stdout.log"
    atk_proc = runner.popen(atk_cmd, stderr_path=work_dir / "s10_atk_stderr.log", stdout_path=atk_stdout)
    t_probe_start = monotonic()
    probe_h = _start_remote_probe_loop(runner, cfg, families, float(max(6, atk_dur + 2)), run["seed"], work_dir, "s10")
    recovery_s = 0.0
    lost_rules = 0
    t_kill_rel = pre_kill_s
    killed_pids: list[int] = []
    try:
        runner.sleep(pre_kill_s)
        if handle.is_lapis:
            # Exercise live candidate transaction (stage + validate + discard) under attack load,
            # then inject SIGKILL to real child lapis_run and verify bpffs link adoption.
            run_lapisctl(runner, cfg, "tx", "discard", check=True)
            run_lapisctl(runner, cfg, "acl", "rule", "add", "seq=20", "acl=1",
                         "dir=ingress", "stage=pre", "if=outside", "act=drop",
                         "src=198.19.98.0/24", "proto=udp", "dport=9002", check=True)
            run_lapisctl(runner, cfg, "tx", "validate", check=True)
            run_lapisctl(runner, cfg, "tx", "discard", check=True)
            t_kill = monotonic()
            t_kill_rel = round(max(0.0, t_kill - t_probe_start), 3)
            killed_pids = _kill_lapis_process_hard(
                runner, handle.proc, ctl_socket=str(cfg.get("ctl_socket") or "/run/lapis/lapisd.sock"),
            )
            # Relaunch daemon against the same pin_dir with --append-log so pre-crash telemetry is preserved
            # without triggering O_EXCL exit 2 when publish_history=False.
            adopt_cmd = ["--append-log" if tok == "--replace-log" else tok for tok in handle.command]
            adopt_stderr = work_dir / "lapis_run_adopt_stderr.log"
            handle.proc = runner.popen(adopt_cmd, stderr_path=adopt_stderr)
            adopted = wait_for(
                lambda: (handle.proc is None or handle.proc.poll() is None)
                and run_lapisctl(runner, cfg, "inspect", "status", check=False).returncode == 0,
                timeout=10.0,
                runner=runner,
                step=0.1,
            )
            recovery_s = round(max(0.0, monotonic() - t_kill), 3)
            if not adopted or (handle.proc is not None and handle.proc.poll() is not None):
                handle.unexpected_crash = True
                err_tail = ""
                if adopt_stderr.is_file():
                    err_tail = adopt_stderr.read_text(encoding="utf-8", errors="replace").strip()[-400:]
                raise RuntimeError(
                    "S10 lapis_run failed bpffs link adoption after SIGKILL"
                    + (f": {err_tail}" if err_tail else "")
                )
            pol_after = run_lapisctl(runner, cfg, "inspect", "acl", "policy", "running", check=True).stdout
            rules_after = parse_acl_policy_rule_count(pol_after)
            lost_rules = max(0, rules_before - rules_after)
            run_lapisctl(runner, cfg, "acl", "clear", check=True)
            _commit_and_confirm(runner, cfg, "s10-cleanup")
        runner.sleep(2.0)
        oob = probe_oob_management(runner, cfg, is_lapis=handle.is_lapis, samples=5, monotonic=monotonic)
        if atk_proc is not None:
            atk_proc.wait(timeout=max(30, atk_dur + 20))
    finally:
        terminate_process(runner, atk_proc)
        probe = _finish_remote_probe_loop(runner, cfg, probe_h)

    buckets = probe.get("buckets") or []
    pre_buckets = [float(b["bsr_pct"]) for b in buckets if float(b["time_s"]) < t_kill_rel]
    post_buckets = [
        float(b["bsr_pct"]) for b in buckets
        if t_kill_rel <= float(b["time_s"]) <= (t_kill_rel + 15.0)
    ] or [float(b["bsr_pct"]) for b in buckets if float(b["time_s"]) >= t_kill_rel]
    pre_bsr = (sum(pre_buckets) / len(pre_buckets)) if pre_buckets else float(probe["bsr_pct"])
    post_bsr = (sum(post_buckets) / len(post_buckets)) if post_buckets else float(probe["bsr_pct"])
    benign_drop_spike = (pre_bsr - post_bsr) > 5.0 or post_bsr < 95.0
    atk_offered = 0
    if atk_stdout.is_file():
        atk_txt = atk_stdout.read_text(encoding="utf-8", errors="replace")
        _record_generator_output_text(cfg, "burst_sender.py:s10", atk_txt, expected_target_pps=load_pps)
        with suppress(RuntimeError):
            atk_offered = _extract_tx_packets(atk_txt, "s10_burst")
    return {
        "probe": probe,
        "observations": {
            "evaluation_load_pps": load_pps,
            "link_adoption_recovery_s": recovery_s,
            "lost_active_rules": lost_rules,
            "benign_drop_spike": benign_drop_spike,
            "killed_pids": killed_pids,
        },
        "extra_measurements": {"oob": oob},
        "attack_offered": atk_offered,
        "expected_chaos_restart": True,
    }


def _sample_process_resources(runner: Runner, handle: EngineHandle, elapsed_s: float) -> dict:
    pid = getattr(handle.proc, "pid", None)
    rss_bytes = 0
    fds = 0
    if isinstance(pid, int) and pid > 0:
        children = _find_child_pids(runner, pid)
        target_pid = children[-1] if children else pid
        stats = labutil.read_proc_tree_stats(target_pid)
        if stats:
            rss_bytes = int(stats.get("rss_kb", 0)) * 1024
        else:
            ps_res = runner.run(["ps", "-o", "rss=", "-p", str(target_pid)], timeout=5)
            if ps_res.returncode == 0 and (ps_res.stdout or "").strip().isdigit():
                rss_bytes = int(ps_res.stdout.strip()) * 1024
        fd_res = runner.run(["sudo", "-n", "ls", "-1", f"/proc/{target_pid}/fd"], timeout=5)
        if fd_res.returncode == 0:
            fds = len([ln for ln in (fd_res.stdout or "").splitlines() if ln.strip()])
    return {"time_s": round(elapsed_s, 3), "rss_bytes": rss_bytes, "fds": fds}


def _sample_map_entries(runner: Runner, cfg: dict) -> tuple[int, int, int, dict]:
    res = run_lapisctl(runner, cfg, "inspect", "kernel", check=True)
    kern = _parse_ok_json(res.stdout, "inspect kernel")
    bpf_maps = kern.get("bpf_maps")
    if not isinstance(bpf_maps, list) or not bpf_maps:
        raise ValueError("inspect kernel JSON missing non-empty bpf_maps")
    observed = {
        row["name"]: {"entries": row["entries"], "max_entries": row["max_entries"]}
        for row in bpf_maps
        if isinstance(row, dict) and type(row.get("entries")) is int and type(row.get("max_entries")) is int
        and 0 <= row["entries"] <= row["max_entries"] and row["max_entries"] > 0
    }
    if not observed:
        raise ValueError("inspect kernel JSON contains no measured map occupancy")
    entries = sum(row["entries"] for row in observed.values())
    max_entries = sum(row["max_entries"] for row in observed.values())
    evictions = int(kern.get("map_full_errors", 0))
    return entries, max_entries, evictions, observed


def _exec_s11(protocol, run, handle, cfg, runner, work_dir, *,
              tx_interval_s: float = 300.0, wave_interval_s: float = 180.0,
              sample_interval_s: float = 60.0, monotonic=time.monotonic):
    sustain_s = max(1, int(run["schedule"]["sustain_s"]))
    families = scenarios.supported_families(run)
    start = monotonic()
    deadline = start + sustain_s
    next_tx = start + tx_interval_s
    next_wave = start + min(wave_interval_s, max(1.0, sustain_s / 3.0))

    process_samples = []
    occupancy_samples = []
    oob_samples = []
    oob_timeouts = 0
    latency_replay = {
        "run_id": run["run_id"],
        "engine": run["engine"],
        "scenario": run.get("scenario"),
        "group": run.get("group"),
        "variant": run.get("variant"),
        "intervals": [],
    }
    latency_artifact = work_dir / "benchmark_latency.json"
    shared_latency = None
    if handle.log_path and handle.log_path.parent != work_dir:
        candidate = handle.log_path.parent / "latency" / f"{handle.log_path.stem}.json"
        if candidate.parent.is_dir():
            shared_latency = candidate
    benign_att = 0
    benign_ok = 0
    atk_drop_total = 0
    atk_tx_total = 0
    atk_att_total = 0
    tx_count = 0
    wave_count = 0
    entries = 0
    max_entries = 0
    evictions = 0
    per_map = {}

    iteration = 0
    while True:
        now = monotonic()
        elapsed = max(0.0, now - start)
        if iteration > 0 and now >= deadline:
            break
        probe_dur = min(5.0, max(1.0, deadline - now))
        do_wave = monotonic() >= next_wave and monotonic() < deadline
        if do_wave:
            wave_count += 1
            n2_wb = read_node2_snapshot(runner, cfg, is_lapis=handle.is_lapis, topology=run["topology"])
            probe_h = _start_remote_probe_loop(
                runner, cfg, families, max(5.0, probe_dur), run["seed"] + iteration, work_dir, f"s11_{iteration}",
            )
            hw_spec = _hw_spec(protocol, cfg)
            wave_pps = int(hw_spec.get("s11_wave_pps", hw_spec.get("attack_pps", 30000)))
            wave_s = max(1, int(hw_spec.get("s11_wave_s", 5)))
            try:
                res = _run_node1_script(
                    runner, cfg, "burst_sender.py",
                    [
                        "--iface", cfg["node1_if"],
                        "--dst-mac", cfg["node2_outside_mac"],
                        "--dst-ip", cfg["vip_v4"],
                        "--profile", "mix",
                        "--ip-mode", "disjoint",
                        "--backend", "auto",
                        "--pps", str(wave_pps),
                        "--seconds", str(wave_s),
                        "--seed", str(run["seed"] + wave_count),
                        "--isolated-confirmed",
                    ],
                    timeout=int(max(30, wave_s + 25)),
                )
                if res.returncode != 0:
                    raise RuntimeError(f"S11 wave {wave_count} burst_sender.py failed (rc={res.returncode})")
                wave_pkts = _extract_tx_packets(res.stdout, f"s11_wave_{wave_count}")
                if wave_pkts <= 0:
                    raise RuntimeError(f"S11 wave {wave_count} sent 0 packets")
            finally:
                probe = _finish_remote_probe_loop(runner, cfg, probe_h)
            n2_wa = read_node2_snapshot(runner, cfg, is_lapis=handle.is_lapis, topology=run["topology"])
            side = "outside" if run["topology"] == "inline" else "total"
            vb_all, va_all = n2_wb.get("verdict") or {}, n2_wa.get("verdict") or {}
            use_side = side if (va_all.get(side, {}).get("rx", 0) > 0 or va_all.get(side, {}).get("drop", 0) > 0) else "total"
            vb, va = vb_all.get(use_side, vb_all), va_all.get(use_side, va_all)
            wave_drop = max(0, int(va.get("drop", 0)) - int(vb.get("drop", 0))) if handle.is_lapis else 0
            wave_tx = max(0, int(va.get("tx", 0)) - int(vb.get("tx", 0))) if handle.is_lapis else 0
            atk_att_total += wave_pkts
            atk_drop_total += min(wave_pkts, wave_drop)
            atk_tx_total += min(wave_pkts, wave_tx)
            next_wave += wave_interval_s
        else:
            probe = _run_remote_probe_loop(runner, cfg, families, probe_dur, run["seed"] + iteration, work_dir, f"s11_{iteration}")

        benign_att += int(probe["attempted"])
        benign_ok += int(probe["completed"])

        process_samples.append(_sample_process_resources(runner, handle, elapsed))
        if handle.is_lapis:
            entries, max_entries, evictions, per_map = _sample_map_entries(runner, cfg)
            occupancy_samples.append([round(elapsed, 3), entries])

        oob = probe_oob_management(runner, cfg, is_lapis=handle.is_lapis, samples=2, monotonic=monotonic)
        oob_samples.extend(oob["samples_ms"])
        oob_timeouts += oob["timeouts"]
        phase = "wave_overlap" if do_wave else "between_waves" if wave_count else "before_first_wave"
        interval = latency_history.probe_interval(probe, phase=phase)
        if interval is not None:
            interval["oob_time_ms"] = round(time.time() * 1000)
            interval["oob"] = latency_history.summarize(
                oob["samples_ms"], len(oob["samples_ms"]) + oob["timeouts"], len(oob["samples_ms"]),
            )
            latency_replay["intervals"].append(interval)
            latency_replay["oob_summary"] = metrics.oob_latency(oob_samples, timeouts=oob_timeouts)
            latency_history.write_replay(latency_artifact, latency_replay)
            if shared_latency:
                try:
                    latency_history.write_replay(shared_latency, latency_replay, shared=True)
                except OSError as error:
                    print(f"Benchmark latency publish failed: {error}", file=sys.stderr)

        if handle.is_lapis and monotonic() >= next_tx:
            tx_count += 1
            _commit_and_confirm(runner, cfg, f"soak-tx-{tx_count}", timeout_s=15)
            next_tx += tx_interval_s

        handle.check_alive()
        iteration += 1
        rem = deadline - monotonic()
        if rem <= 0:
            break
        runner.sleep(min(sample_interval_s, rem))

    if len(process_samples) < 2:
        process_samples.append(_sample_process_resources(runner, handle, max(1.0, monotonic() - start)))
    if handle.is_lapis and len(occupancy_samples) < 2:
        entries, max_entries, evictions, per_map = _sample_map_entries(runner, cfg)
        occupancy_samples.append([round(max(1.0, monotonic() - start), 3), entries])

    cb_lines = _extract_cb_jsonl_lines(handle.log_path, runner=runner)
    if handle.is_lapis and not cb_lines:
        raise RuntimeError("S11 missing real daemon cb_ns telemetry in lapis_telemetry.jsonl")
    if benign_att <= 0:
        raise RuntimeError("S11 recorded zero benign probe attempts")
    return {
        "observations": {
            "soak_seconds": sustain_s,
            "tx_cycles": tx_count,
            "attack_waves": wave_count,
        },
        "extra_measurements": {
            "security": {
                "pure_benign": [benign_ok, benign_att],
                "cgnat_benign": [0, 0],
                "attack": [atk_drop_total, atk_att_total],
                "collateral": [0, 0],
                "attack_attribution": "pooled_diagnostic",
                "challenged_tx": atk_tx_total,
            },
            "callbacks": {"lines": cb_lines},
            "process": {"samples": process_samples},
            "map": {
                "entries": entries,
                "max_entries": max_entries,
                "evictions": evictions,
                "seconds": max(1.0, float(sustain_s)),
                "occupancy_samples": occupancy_samples,
                "per_map": per_map,
            },
            "oob": {"samples_ms": oob_samples, "timeouts": oob_timeouts},
        },
        "omit_default_packet_security": True,
    }


def _max_core_utilization(before, after):
    samples = metrics.cpu_utilization(
        metrics.parse_proc_stat(before.get("proc_stat", "")),
        metrics.parse_proc_stat(after.get("proc_stat", "")),
    )
    return max((cpu["total"] for label, cpu in samples.items()
                if label != "cpu" and cpu["total"] is not None), default=None)


def _max_core_steal(before, after):
    """Largest per-core hypervisor steal % over the measured window (audit F19); None if unavailable."""
    samples = metrics.cpu_utilization(
        metrics.parse_proc_stat(before.get("proc_stat", "")),
        metrics.parse_proc_stat(after.get("proc_stat", "")),
    )
    return max((cpu["steal"] for label, cpu in samples.items()
                if label != "cpu" and cpu["steal"] is not None), default=None)


def target_saturation(n2_before, n2_after, n3_before, n3_after, *, topology="inline",
                      n1_before=None, n1_after=None):
    # Audit F22 / B03: topology-aware CPU observability (inline: node2+node3, host: node2, offline: skip).
    if topology == "offline":
        cpu_observable = None
    elif topology == "host":
        cpu_observable = all(bool(metrics.parse_proc_stat(s.get("proc_stat", "")))
                             for s in (n2_before, n2_after))
    else:
        cpu_observable = all(bool(metrics.parse_proc_stat(s.get("proc_stat", "")))
                             for s in (n2_before, n2_after, n3_before, n3_after))
    dut_load = _max_core_utilization(n2_before, n2_after)
    target_load = _max_core_utilization(n3_before, n3_after)
    cpu_saturation = dut_load is not None and target_load is not None and target_load >= 90 and dut_load < 75
    previous_drops, current_drops = n3_before.get("udp_drops"), n3_after.get("udp_drops")
    before_miss = n2_before.get("nic_stats", {}).get("rx_missed_errors")
    after_miss = n2_after.get("nic_stats", {}).get("rx_missed_errors")
    nic_drops = n3_after.get("nic", {}).get("rx_dropped", 0) > n3_before.get("nic", {}).get("rx_dropped", 0)
    queue_saturation = (nic_drops and before_miss is not None and before_miss == after_miss
                        and previous_drops is not None and current_drops is not None and current_drops > previous_drops)
    node1_steal = _max_core_steal(n1_before, n1_after) if (n1_before and n1_after) else None
    return {"target_saturated_first": cpu_saturation or queue_saturation,
            "dut_max_core_pct": dut_load, "target_max_core_pct": target_load,
            "cpu_observable": cpu_observable,
            "dut_max_steal_pct": _max_core_steal(n2_before, n2_after),
            "target_max_steal_pct": _max_core_steal(n3_before, n3_after),
            **({"node1_max_steal_pct": node1_steal} if node1_steal is not None else {})}


def capture_nic_provenance(runner, cfg, topology):
    if topology == "offline" or isinstance(runner, DryRunner):
        return {}
    ports = [("node1", cfg["node1_if"], cfg["node1_ssh"]), ("node2", cfg["outside_if"], None)]
    if topology == "inline":
        ports.extend((("node2", cfg["inside_if"], None), ("node3", cfg["node3_if"], cfg["node3_ssh"])))
    result = {}
    for node, iface, remote in ports:
        record = {}
        for key, command in (("driver", ["ethtool", "-i", iface]), ("channels", ["ethtool", "-l", iface]),
                             ("pause", ["ethtool", "-a", iface]), ("link", ["ip", "-j", "link", "show", "dev", iface])):
            output = runner.ssh(remote, command, timeout=10) if remote else runner.run(command, timeout=10)
            record[key] = (output.stdout or "").strip() if output.returncode == 0 else None
        links = json.loads(record["link"] or "[]")
        record["mtu"] = links[0].get("mtu") if links else None
        result[f"{node}:{iface}"] = record
    return result


def _reset_work_dir(runner: Runner, work_dir: Path) -> None:
    """Remove stale root-owned or previous-attempt artifacts before executing a fresh run."""
    if isinstance(runner, DryRunner) or not work_dir.exists():
        return
    if work_dir.name != "work":
        return
    resolved = work_dir.resolve()
    if resolved == Path("/") or len(resolved.parts) < 3:
        return
    runner.run(["sudo", "-n", "rm", "-rf", "--", str(resolved)], timeout=15)


def execute_live_run(protocol: dict, run: dict, *, work_dir: Path, cfg: dict,
                     runner: Runner | None = None, hardware_profile: str = "virtio_single_queue",
                     monotonic=time.monotonic, soak_options: dict | None = None) -> dict:
    """Execute one planned S1-S11 run live and return an evidence dict accepted by analyze_run()."""
    runner = runner or Runner()
    cfg = {**cfg, "hardware_profile": hardware_profile}
    scenario = run["scenario"]
    group = run["group"]
    topology = run["topology"]
    is_lapis = is_lapis_engine(run["engine"])
    _reset_work_dir(runner, work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    git_sha = manifest.git_head()
    provenance = manifest.runtime_provenance(cfg, runner)

    switched_to_host = False
    try:
        if topology == "host":
            # Mark BEFORE invoking switch_testbed_topology so even a mid-switch timeout/SIGTERM
            # guarantees finally: restores inline-3vm (never stranding node2 with ens20 DOWN).
            switched_to_host = True
            sw = switch_testbed_topology(runner, cfg, "host-2vm")
            if sw.returncode != 0:
                return {
                    "run_id": run["run_id"], "seed": run["seed"], "engine": run["engine"],
                    "git_head": git_sha, "hardware_profile": hardware_profile,
                    "preflight": {"ok": False, "mode": "host-2vm", "returncode": sw.returncode},
                    "ethtool_k": {},
                    "calibration": {"target_saturated_first": False, "unexpected_crash": False,
                                    "generator": {"tx_dropped": 0, "qdisc_dropped": 0, "tx_attempted": 1}},
                    "observations": {"topology": "host-2vm"},
                    "measurements": {},
                }
            prepare_node1_known_hosts(runner, cfg)

        cooldown_report: dict | None = None
        if topology != "offline":
            _cleanup_orphan_lapis_run(runner, cfg)
            _cleanup_orphan_baselines(runner)
            detach_stale_xdp(runner, cfg, topology=topology)
            default_cooldown = 20.0 if hardware_profile == "bare_metal_multi_queue" else 10.0
            raw_cooldown = cfg.get("inter_run_cooldown_s")
            cooldown_s = float(default_cooldown if raw_cooldown is None else raw_cooldown)
            cooldown_report = recover_between_passes(
                {
                    "outside": cfg["outside_if"],
                    "inside": cfg["inside_if"],
                    "node1": cfg["node1_ssh"],
                    "node1_if": cfg["node1_if"],
                    "node3": cfg["node3_ssh"],
                    "node3_if": cfg["node3_if"],
                    "remote_dir": cfg["remote_node1_dir"],
                    "topology": topology,
                    "hardware_profile": hardware_profile,
                    "cooldown_s": cooldown_s,
                    "quiescence_timeout_s": float(cfg.get("quiescence_timeout_s", 70.0)),
                    "reset_services": bool(cfg.get("reset_bench_services", True)),
                },
                runner,
            )

        preflight = run_preflight_check(runner, cfg, topology)
        ethtool_k = capture_ethtool_k(runner, cfg, topology) if preflight["ok"] else {}
        nic_config = capture_nic_provenance(runner, cfg, topology) if preflight["ok"] else {}
        if not preflight["ok"]:
            return {
                "run_id": run["run_id"], "seed": run["seed"], "engine": run["engine"],
                "git_head": git_sha, "hardware_profile": hardware_profile,
                "preflight": preflight, "ethtool_k": ethtool_k,
                "calibration": {"target_saturated_first": False, "unexpected_crash": False,
                                "generator": {"tx_dropped": 0, "qdisc_dropped": 0, "tx_attempted": 1}},
                "observations": {}, "measurements": {},
            }

        cfg.pop("_gen_reports", None)
        t_start = monotonic()
        n1_b: dict = {}
        n2_b: dict = {}
        n3_b: dict = {}
        n1_a: dict = {}
        n2_a: dict = {}
        n3_a: dict = {}

        engine_crash = False
        lapis_log_path: Path | None = None
        original_gro = None
        current_gro = None
        linear_pass = None
        if scenario == "S4.4" and topology != "offline":
            offloads = ethtool_k.get(f"node2:{cfg['outside_if']}", "")
            gro = re.search(r"^generic-receive-offload:\s+(on|off)\b", offloads, re.MULTILINE)
            if gro is None:
                raise RuntimeError("S4.4 could not read the original GRO setting")
            original_gro = current_gro = gro[1]

        def set_gro(state):
            nonlocal current_gro
            if current_gro == state:
                return
            changed = runner.run(["sudo", "-n", "ethtool", "-K", cfg["outside_if"], "gro", state], timeout=15)
            if changed.returncode != 0:
                raise RuntimeError(f"S4.4 could not set GRO {state} while XDP was detached")
            current_gro = state

        try:
            if original_gro is not None:
                set_gro("off")
                linear_dir = work_dir / "gro_off"
                with activate_engine(protocol, run, work_dir=linear_dir, cfg=cfg, runner=runner) as linear_handle:
                    linear_pass = _measure_s4_gro_pass(run, linear_handle, cfg, runner, linear_dir, gro_on=False)
                    if not linear_handle.check_alive():
                        raise RuntimeError("S4.4 engine exited during the GRO-off pass")
                s44_drain_s = float(cfg.get("step_drain_s", 2.0))
                if s44_drain_s > 0:
                    runner.sleep(s44_drain_s)
                set_gro("on")
            suricata_before: dict = {}
            ml_warmup_info: dict | None = None
            final_pop_ready_obs = 0
            orch_cpu_t0 = time.process_time()
            with activate_engine(protocol, run, work_dir=work_dir, cfg=cfg, runner=runner) as handle:
                lapis_log_path = handle.log_path
                if (
                    scenario == "S3.2"
                    and is_lapis
                    and run["engine"].startswith("lapis-two-tier-")
                    and topology != "offline"
                ):
                    ml_warmup_info = _wait_lapis_ml_warmup(
                        runner, cfg, handle, run["engine"], work_dir=work_dir,
                    )
                if topology != "offline" and scenario not in {"S2.1", "S3.1", "S3.2", "S3.3"}:
                    ensure_static_neighbors(runner, cfg, topology)
                n1_b, n2_b, n3_b = capture_boundary_snapshots(
                    runner, cfg, is_lapis=is_lapis, topology=topology,
                )
                if run["engine"] in {"suricata", "suricata-tuned"} and topology != "offline":
                    suricata_before = baselines.read_suricata_stats(work_dir)
                t_start = monotonic()
                if scenario == "S1.1":
                    payload = _exec_s1_1(protocol, run, handle, cfg, runner, work_dir, monotonic=monotonic)
                elif scenario == "S1.2":
                    payload = _exec_s1_2(protocol, run, handle, cfg, runner, work_dir, monotonic=monotonic)
                elif scenario == "S1.3":
                    payload = _exec_s1_3(protocol, run, handle, cfg, runner, work_dir, monotonic=monotonic)
                elif group == "S2":
                    payload = _exec_s2(protocol, run, handle, cfg, runner, work_dir, monotonic=monotonic)
                elif group == "S3":
                    payload = _exec_s3(protocol, run, handle, cfg, runner, work_dir, monotonic=monotonic)
                elif scenario == "S4.4":
                    gro_pass = _measure_s4_gro_pass(run, handle, cfg, runner, work_dir, gro_on=True)
                    completed = len(gro_pass["families"])
                    s4_obs = {
                        "subcase": "gro_acl",
                        "gro": True,
                        "gro_off_pass": linear_pass,
                        "gro_on_pass": gro_pass,
                    }
                    if handle.is_lapis:
                        kern_bin = manifest.ROOT / "build" / "kern_test"
                        kern_obj = manifest.ROOT / "build" / "lapis.test.bpf.o"
                        parity_res = runner.run(
                            ["sudo", "-n", str(kern_bin), str(kern_obj), "--xdp-buffer-parity-json"],
                            timeout=60,
                        )
                        if parity_res.returncode != 0:
                            raise RuntimeError(
                                f"S4.4 kernel xdp.frags buffer parity failed (rc={parity_res.returncode})"
                            )
                        parity = _parse_json_stdout(parity_res.stdout, "S4.4 kernel xdp.frags parity")
                        s4_obs.update({
                            "acl_path": str(parity["acl_path"]),
                            "non_linear_frames": int(parity["non_linear_frames"]),
                            "comparable_acl_frames": int(parity["comparable_acl_frames"]),
                            "acl_verdict_mismatches": int(parity["acl_verdict_mismatches"]),
                            "kernel_xdp_frags_parity": parity,
                        })
                    payload = {"probe": {"attempted": completed, "completed": completed},
                               "observations": s4_obs,
                               "attack_offered": 0}
                elif group == "S4":
                    payload = _exec_s4(protocol, run, handle, cfg, runner, work_dir, monotonic=monotonic)
                elif group == "S5":
                    payload = _exec_s5(protocol, run, handle, cfg, runner, work_dir, monotonic=monotonic)
                elif group == "S6":
                    payload = _exec_s6(protocol, run, handle, cfg, runner, work_dir, monotonic=monotonic)
                elif group == "S7":
                    payload = _exec_s7(protocol, run, handle, cfg, runner, work_dir, monotonic=monotonic)
                elif group == "S8":
                    payload = _exec_s8(protocol, run, handle, cfg, runner, work_dir, monotonic=monotonic)
                elif scenario == "S9.2":
                    payload = _exec_s9_2(protocol, run, handle, cfg, runner, work_dir, monotonic=monotonic)
                elif scenario == "S10":
                    payload = _exec_s10(protocol, run, handle, cfg, runner, work_dir, monotonic=monotonic)
                elif scenario == "S11":
                    opts = dict(soak_options or {})
                    payload = _exec_s11(protocol, run, handle, cfg, runner, work_dir, monotonic=monotonic, **opts)
                else:
                    raise ValueError(f"unsupported live scenario: {scenario}")

                t_work_end = monotonic()
                if not payload.get("expected_chaos_restart"):
                    handle.check_alive()
                engine_crash = handle.unexpected_crash
                # B12: brief drain delay before reading boundary 'after' snapshots in parallel.
                snapshot_drain_s = float(cfg.get("snapshot_drain_s", 0.25))
                if topology != "offline" and snapshot_drain_s > 0:
                    runner.sleep(snapshot_drain_s)
                if is_lapis and topology != "offline":
                    with suppress(Exception):
                        st_end = run_lapisctl(runner, cfg, "inspect", "ddos", "status", check=False)
                        if st_end.returncode == 0 and (st_end.stdout or "").lstrip().startswith("OK"):
                            final_pop_ready_obs = int(parse_ddos_status(st_end.stdout).get("pop_ready_obs", 0))
                n1_a, n2_a, n3_a = capture_boundary_snapshots(
                    runner, cfg, is_lapis=is_lapis, topology=topology,
                )
        finally:
            if original_gro is not None:
                set_gro(original_gro)

        elapsed = max(0.001, t_work_end - t_start)
        orch_cpu_pct = round(100.0 * max(0.0, time.process_time() - orch_cpu_t0) / elapsed, 3)
        baseline_diag = (
            None if is_lapis or topology == "offline"
            else baselines.collect_baseline_diag(
                run["engine"], work_dir,
                before_diag={"suricata_stats": suricata_before} if suricata_before else None,
            )
        )
        measurements = dict(payload.get("extra_measurements") or {})
        calibration = {
            **target_saturation(n2_b, n2_a, n3_b, n3_a, topology=topology, n1_before=n1_b, n1_after=n1_a),
            "unexpected_crash": engine_crash,
        }

        if topology != "offline":
            pkt_args, gen_cal = build_packet_reconciliation(
                n1_b, n1_a, n2_b, n2_a, n3_b, n3_a,
                seconds=elapsed, topology=topology, is_lapis=is_lapis, baseline_diag=baseline_diag,
                layer_comparable=(scenario != "S4.4"),
                segmentation_note=("node1_tso_gso_on_vs_node2_mtu_1500" if scenario == "S4.4" else None),
            )
            calibration["generator"] = gen_cal
            calibration["generator_reports"] = list(cfg.pop("_gen_reports", []))
            probe_payload = payload.get("probe") if isinstance(payload.get("probe"), dict) else {}
            calibration["probe_client_config_errors"] = int(probe_payload.get("client_config_errors", 0) or 0)
            if is_lapis:
                cb_lines = _extract_cb_jsonl_lines(lapis_log_path, runner=runner)
                if not cb_lines:
                    raise RuntimeError("empty daemon cb_ns telemetry in lapis_telemetry.jsonl (zero-fabrication gate)")
                measurements.setdefault("callbacks", {"lines": cb_lines})
            if not payload.get("omit_default_packet_security"):
                if pkt_args["offered"] <= 0:
                    raise RuntimeError("zero offered packets observed during live run (zero-fabrication gate)")
                d_arp = None
                if isinstance(n2_b.get("arp_rx_packets"), int) and isinstance(n2_a.get("arp_rx_packets"), int):
                    diff_arp = n2_a["arp_rx_packets"] - n2_b["arp_rx_packets"]
                    if diff_arp >= 0:
                        d_arp = diff_arp
                if run["scenario"] in {"S2.1", "S3.1", "S3.2", "S3.3", "S5.2"} and int(payload.get("attack_offered", 0)) > 0:
                    arp_rx_est = d_arp
                    if arp_rx_est is None:
                        rx_frac = min(1.0, pkt_args["rx"] / pkt_args["offered"]) if pkt_args["offered"] > 0 else 1.0
                        if run["scenario"] == "S2.1":
                            arp_rx_est = min(pkt_args["rx"], int(round(int(payload["attack_offered"]) * rx_frac)))
                        elif run["scenario"] == "S5.2":
                            # 2 of 8 S5.2 torture frames target ff02::1 link-local multicast (never routed).
                            arp_rx_est = min(pkt_args["rx"], int(round(int(payload["attack_offered"]) * 0.25 * rx_frac)))
                        elif int(payload.get("arp_offered", 0) or 0) > 0:
                            arp_rx_est = min(pkt_args["rx"], int(round(int(payload["arp_offered"]) * rx_frac)))
                    if arp_rx_est is not None:
                        pkt_args["l2_local_offered"] = arp_rx_est
                        # L3/L4-only engines (none, nftables, ebpf-firewall, suricata, snort3) never drop L2 ARP.
                        if not is_lapis and run["engine"] not in {"xdpfw", "xdp-filter"}:
                            pkt_args["l2_dropped_explicit"] = 0
                elif run["scenario"] in {"S2.2", "S2.3", "S2.4", "S2.4b", "S2.5", "S2.6"} and d_arp is not None and d_arp > 200:
                    calibration["parasitic_arp_leak"] = True
                measurements.setdefault("packet", pkt_args)
                if not payload.get("omit_default_security"):
                    probe = payload.get("probe") or {}
                    benign_ok = int(probe.get("completed", 0))
                    benign_att = int(probe.get("attempted", 0))
                    if benign_att <= 0:
                        raise RuntimeError("zero benign probe attempts recorded (zero-fabrication gate)")
                    atk_off = int(payload.get("attack_offered", 0))
                    atk_drop = min(atk_off, pkt_args["dut_dropped"]) if atk_off > 0 else 0
                    sec_entry = {
                        "pure_benign": [benign_ok, benign_att],
                        "cgnat_benign": [0, 0],
                        "attack": [atk_drop, atk_off],
                        "collateral": [0, 0],
                    }
                    if atk_off > 0:
                        sec_entry["attack_attribution"] = "pooled_diagnostic"
                        sec_entry["challenged_tx"] = int(pkt_args.get("dut_tx", 0) or 0)
                    measurements.setdefault("security", sec_entry)
                if payload.get("needs_security_timing"):
                    sched = run["schedule"]
                    onset = float(payload.get("attack_onset_s", sched["baseline_s"]))
                    stop = float(payload.get("attack_stop_s", onset + max(1.0, float(sched["sustain_s"]))))
                    measurements["security_timing"] = _collect_security_timing(
                        handle,
                        attack_onset_s=onset,
                        attack_stop_s=stop,
                        probe_data=payload.get("probe") or {},
                        run_start_mono=float(payload.get("run_start_mono", t_start)),
                        runner=runner,
                        target_cls=payload.get("target_cls"),
                    )
            if n2_b.get("proc_stat") and n2_a.get("proc_stat"):
                cpu_entry = {"node2": {"before": n2_b["proc_stat"], "after": n2_a["proc_stat"]}}
                if n3_b.get("proc_stat") and n3_a.get("proc_stat"):
                    cpu_entry["node3"] = {"before": n3_b["proc_stat"], "after": n3_a["proc_stat"]}
                if n1_b.get("proc_stat") and n1_a.get("proc_stat"):
                    cpu_entry["node1"] = {"before": n1_b["proc_stat"], "after": n1_a["proc_stat"]}
                measurements.setdefault("cpu", cpu_entry)

        obs_out = dict(payload.get("observations") or {})
        obs_out["orchestrator_cpu_pct"] = orch_cpu_pct
        if is_lapis and lapis_log_path is not None:
            lapis_summary = _summarize_lapis_telemetry(lapis_log_path, runner=runner)
            obs_pop_candidates = [
                int(lapis_summary.get("max_pop_ready_obs", 0) or 0),
                int(final_pop_ready_obs or 0),
                int((ml_warmup_info or {}).get("pop_ready_obs", 0) or 0),
                int(obs_out.get("population_observations", 0) or 0),
                int(obs_out.get("warmup_population_observations", 0) or 0),
            ]
            lapis_summary["max_pop_ready_obs"] = max(obs_pop_candidates)
            obs_out["lapis_telemetry_summary"] = lapis_summary
        if ml_warmup_info is not None:
            obs_out["ml_warmup"] = ml_warmup_info
            if not ml_warmup_info.get("ml_ready"):
                calibration["ml_not_ready"] = True
        if scenario in {"S7.1", "S7.2"} and run["engine"].startswith("lapis-two-tier-"):
            if not obs_out.get("ml_ready"):
                calibration["ml_not_ready"] = True
        probe_out = payload.get("probe") if isinstance(payload.get("probe"), dict) else None
        if probe_out and isinstance(probe_out.get("per_family"), dict) and "per_family_bsr" not in obs_out:
            obs_out["per_family_bsr"] = probe_out["per_family"]

        return {
            "run_id": run["run_id"],
            "seed": run["seed"],
            "engine": run["engine"],
            "family": run.get("family") or scenarios.family_stratum(run),
            **({"block_id": run["block_id"]} if run.get("block_id") is not None else {}),
            **({"block_order": run["block_order"]} if run.get("block_order") is not None else {}),
            **({"workload_fingerprint": run["workload_fingerprint"]} if run.get("workload_fingerprint") else {}),
            "git_head": git_sha,
            "hardware_profile": hardware_profile,
            "preflight": preflight,
            "ethtool_k": ethtool_k,
            "provenance": provenance,
            "nic_configuration": nic_config,
            "xdp_attach_mode": handle.xdp_attach_mode,
            **({"cooldown": cooldown_report} if cooldown_report is not None else {}),
            "calibration": calibration,
            "observations": obs_out,
            "measurements": measurements,
        }
    finally:
        if switched_to_host:
            restore = switch_testbed_topology(runner, cfg, "inline-3vm")
            if restore.returncode != 0:
                raise RuntimeError(f"failed to restore inline testbed: {(restore.stderr or '').strip()}")
            prepare_node1_known_hosts(runner, cfg)


def verify_benign_probes_preflight(runner: Runner, cfg: dict, families=("ipv4", "ipv6")) -> None:
    """Fail-closed functional preflight over all 6 benign services before starting a live campaign (WP-1 / RFC 9411 §4)."""
    if isinstance(runner, DryRunner):
        return
    key_path = str(cfg.get("benign_ssh_key") or cfg["ssh_key"])
    key_chk = runner.ssh(
        cfg["node1_ssh"],
        ["bash", "-lc", f"test -f {shlex.quote(key_path)} && test -r {shlex.quote(key_path)}"],
        timeout=15,
    )
    if key_chk.returncode != 0:
        detail = (key_chk.stderr or key_chk.stdout or "").strip()[-300:]
        raise RuntimeError(
            f"benign probe preflight failed: LAPIS_BENIGN_SSH_KEY missing or unreadable on "
            f"{cfg['node1_ssh']}: {key_path}" + (f" ({detail})" if detail else "")
        )
    for fam in families:
        cmd = [
            "python3", "-m", "experiments.benchmarks.campaign.traffic",
            "--mode", "probe",
            "--family", fam,
            "--seed", "2026",
            "--ssh-user", str(cfg["ssh_user"]),
            "--ssh-key", key_path,
            "--known-hosts", str(cfg["known_hosts"]),
            "--src-v4", str(cfg["benign_primary_v4"]),
            "--src-v6", str(cfg["benign_primary_v6"]),
            "--dst-v4", str(cfg["vip_v4"]),
            "--dst-v6", str(cfg["vip_v6"]),
            "--iperf-port", str(cfg.get("iperf_port", 5201)),
        ]
        shell_cmd = f"cd {shlex.quote(cfg['remote_repo'])} && {shlex.join(cmd)}"
        res = runner.ssh(cfg["node1_ssh"], ["bash", "-lc", shell_cmd], timeout=30)
        if res.returncode != 0:
            detail = (res.stdout or res.stderr or "").strip()[-600:]
            raise RuntimeError(f"benign probe preflight failed for {fam} (key={key_path}): {detail}")


def run_live_campaign(protocol: dict, plans: list[dict], *, out_dir: Path, resume: bool,
                      config_path: Path | None = None, hardware_profile: str = "virtio_single_queue",
                      ssh_user: str | None = None, ssh_key: Path | None = None,
                      benign_ssh_key: Path | None = None,
                      evidence_dir: Path | None = None, runner: Runner | None = None,
                      monotonic=time.monotonic, soak_options: dict | None = None,
                      in_domain_manifest: Path | None = None, comparison_plan=None,
                      steal_block_retries: int | None = None) -> int:
    """Execute ready runs live, archive evidence JSON, evaluate via analyze_run(), and compute statistics."""
    from experiments.benchmarks.campaign import orchestrator

    runner = runner or Runner()
    if steal_block_retries is None:
        steal_block_retries = 0 if isinstance(runner, DryRunner) else 1
    digest = orchestrator.protocol_digest(protocol)
    analyzer_head = manifest.git_head()
    cfg = load_testbed_config(config_path, ssh_user=ssh_user, ssh_key=ssh_key, benign_ssh_key=benign_ssh_key)
    cfg.update(hardware_profile=hardware_profile, in_domain_manifest=in_domain_manifest)
    cfg["require_native"] |= protocol["hardware_profiles"][hardware_profile].get("require_native_xdp", False)
    raw_evidence_dir = evidence_dir or (out_dir / "evidence")
    rows = []
    invalid = skipped = completed = 0

    pending_live = []
    for run in plans:
        if run["status"] != "ready":
            continue
        target = out_dir / run["run_id"] / "run_manifest.json"
        existing = (
            orchestrator.resume_result(
                target, run, digest,
                hardware_profile=hardware_profile,
                expected_git_head=analyzer_head,
                expected_analyzer_version=manifest.ANALYZER_VERSION,
            )
            if resume
            else None
        )
        if existing is None and run["topology"] != "offline":
            pending_live.append(run)

    lapisd_was_active = False
    try:
        if pending_live:
            lapisd_was_active = stop_system_lapisd(runner)
            detach_stale_xdp(runner, cfg, topology="inline")
            if any(r["topology"] == "inline" for r in pending_live):
                init_pf = run_preflight_check(runner, cfg, "inline")
                if not init_pf["ok"]:
                    sw = switch_testbed_topology(runner, cfg, "inline-3vm")
                    if sw.returncode != 0:
                        detail = (sw.stderr or sw.stdout or "").strip()[-400:]
                        raise RuntimeError(
                            f"failed to bootstrap inline-3vm testbed before campaign (rc={sw.returncode})"
                            + (f": {detail}" if detail else "")
                        )
                    init_pf = run_preflight_check(runner, cfg, "inline")
                    if not init_pf["ok"]:
                        detail = (init_pf.get("stderr") or init_pf.get("stdout") or "").strip()[-400:]
                        raise RuntimeError(
                            f"inline-3vm preflight failed after bootstrap (rc={init_pf['returncode']})"
                            + (f": {detail}" if detail else "")
                        )
            sync_node1_bundle(runner, cfg)
            prepare_node1_known_hosts(runner, cfg)
            if any(r["topology"] == "inline" for r in pending_live):
                verify_benign_probes_preflight(runner, cfg)

        def _execute_one(run, *, allow_resume: bool, retry_attempt: int = 0):
            nonlocal skipped
            target = out_dir / run["run_id"] / "run_manifest.json"
            existing = (
                orchestrator.resume_result(
                    target, run, digest,
                    hardware_profile=hardware_profile,
                    expected_git_head=analyzer_head,
                    expected_analyzer_version=manifest.ANALYZER_VERSION,
                )
                if allow_resume
                else None
            )
            if existing is not None:
                skipped += 1
                return {**run, **existing}, True
            provenance = {
                "run": run,
                "analyzer_git_head": analyzer_head,
                "prng_seed": run["seed"],
                "allow_supervised_engines": run["allow_supervised_engines"],
                "protocol_sha256": digest,
                **({"steal_block_retry": retry_attempt} if retry_attempt > 0 else {}),
            }
            try:
                evidence = execute_live_run(
                    protocol, run,
                    work_dir=out_dir / run["run_id"] / "work",
                    cfg=cfg,
                    runner=runner,
                    hardware_profile=hardware_profile,
                    monotonic=monotonic,
                    soak_options=soak_options,
                )
                manifest.write_json(raw_evidence_dir / f"{run['run_id']}.json", evidence)
                result = orchestrator.analyze_run(protocol, run, evidence, cfg=cfg)
            except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError, subprocess.SubprocessError) as exc:
                result = {"status": "invalid", "invalid_reasons": ["live_execution_error"],
                          "evidence_error": str(exc), "metrics": {}}
            manifest.write_json(target, {**provenance, **result})
            if result["status"] == "valid" and run["topology"] != "offline" and run["scenario"] != "S11":
                shared_root = os.environ.get("LAPIS_BENCHMARK_HISTORY_DIR", str(DEFAULT_BENCHMARK_HISTORY))
                try:
                    replay = latency_history.read_run(target.parent)
                    if replay["intervals"]:
                        latency_history.write_replay(target.parent / "work" / "benchmark_latency.json", replay)
                        if shared_root and (published := Path(shared_root) / "latency").is_dir():
                            latency_history.write_replay(published / f"{run['run_id']}.json", replay, shared=True)
                except (OSError, ValueError, KeyError, TypeError) as error:
                    print(f"Benchmark latency replay unavailable for {run['run_id']}: {error}", file=sys.stderr)
            return {**run, **result}, False

        # Group contiguous ready runs into paired blocks (scenario, variant, repeat/block_id) so a
        # hypervisor_steal glitch retries the ENTIRE paired block together (unbiased WP-0B rule).
        blocks: list[list[dict]] = []
        cur_key = None
        for run in plans:
            if run["status"] != "ready":
                continue
            bkey = (run.get("scenario"), run.get("variant"), run.get("block_id", run.get("repeat")))
            if not blocks or bkey != cur_key:
                blocks.append([run])
                cur_key = bkey
            else:
                blocks[-1].append(run)

        for block in blocks:
            block_rows: list[tuple[dict, bool]] = []
            for run in block:
                block_rows.append(_execute_one(run, allow_resume=resume, retry_attempt=0))
            retries_used = 0
            while (
                retries_used < steal_block_retries
                and any("hypervisor_steal" in (r.get("invalid_reasons") or []) for r, was_resumed in block_rows if not was_resumed)
            ):
                retries_used += 1
                runner.sleep(10.0)
                block_rows = [_execute_one(run, allow_resume=False, retry_attempt=retries_used) for run in block]
            for row, was_resumed in block_rows:
                rows.append(row)
                if not was_resumed:
                    invalid += row["status"] == "invalid"
                    completed += row["status"] == "valid"
    finally:
        restore_system_lapisd(runner, lapisd_was_active)

    rows = orchestrator.comparison_rows(
        rows, comparison_plan, out_dir=out_dir, digest=digest,
        hardware_profile=hardware_profile, expected_git_head=analyzer_head,
    )
    expected_pairs = int(protocol["statistics"]["minimum_paired_repeats"])
    comparisons = [
        row for metric in orchestrator.COMPARISON_METRICS
        for row in metrics.paired_comparisons(rows, ref_engine="lapis-two-tier-rule",
                                                 metric=f"metrics.{metric}", protocol=protocol,
                                                 planned_runs=comparison_plan or plans,
                                                 expected_pairs=expected_pairs)
    ]
    manifest.write_json(out_dir / "analysis.json", {
        "completed": completed, "resumed": skipped, "invalid": invalid, "comparisons": comparisons,
    })
    print(f"Live campaign completed: {completed} valid, {skipped} resumed, {invalid} invalid.")
    return int(bool(invalid))

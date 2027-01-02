"""Shared runtime, testbed lifecycle, snapshot, parser, and reconciliation helpers."""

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
import runner_util  # noqa: E402
from runner_util import DryRunner, Runner, IFACE_RE, recover_between_passes, wait_for  # noqa: E402

_ORIG_RECOVER_BETWEEN_PASSES = runner_util.recover_between_passes


def _hook(name: str, default):
    """Resolve facade monkeypatch on live_exec if loaded, falling back to default."""
    facade = sys.modules.get("experiments.benchmarks.campaign.live_exec")
    return getattr(facade, name, default) if facade is not None else default


def _recover_between_passes_fn():
    """Respect both live_exec.recover_between_passes and runner_util.recover_between_passes patches."""
    facade = sys.modules.get("experiments.benchmarks.campaign.live_exec")
    if facade is not None:
        val = getattr(facade, "recover_between_passes", _ORIG_RECOVER_BETWEEN_PASSES)
        if val is not _ORIG_RECOVER_BETWEEN_PASSES:
            return val
    return runner_util.recover_between_passes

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
_MICRO_POP_NORM_STRUCT = struct.Struct("<I2B2x6i6I6i6I")
_MICRO_MAX_MAD = 6144
_TSTATE_WINDOW_GEN_OFFSET = 64  # struct tstate: 4*u32 (16B) + 6*u64 (48B) -> window_gen_id at byte 64
_CLS_INDEX = {"arp": 0, "icmp": 1, "tcp": 2, "udp": 3, "dns": 4}
_CLS_NAMES = ("arp", "icmp", "tcp", "udp", "dns")
_MACRO_ENGINE_INDEX = {"rule": 0, "dt": 1, "rf": 2, "mlp": 3, "hst": 4, "loda": 5}
_MACRO_REPORT_NAMES = ("LAPIS-R+", "v4-DT", "v4-RF", "v4-MLP", "v4A-HST", "v4A-LODA")
_MODE_NUM_TO_STATE = {0: "NORMAL", 1: "SUSPECT", 2: "ATTACK"}
_XDP_FILTER_DISJOINT_V4_SCENARIOS = frozenset({
    "S1.3", "S2.2", "S2.3", "S2.4", "S2.4b", "S3.1", "S3.2", "S3.3", "S8.1", "S9.2", "S10", "S11",
})
_XDP_FILTER_DISJOINT_V6_SCENARIOS = frozenset({
    "S1.3", "S3.1", "S3.2", "S3.3", "S5.1",
})
_SEEDED_GENERATORS = frozenset({"paced_gen.py", "multi_attack_gen.py", "burst_sender.py"})
_TRAFFIC_UNSEEDED_MODES = frozenset({"acl-service-probe", "probe"})
_BURST_MAX_DRIFT_PCT = 5.0
_MORPH_MAX_DRIFT_PCT = 10.0
_BURST_MAX_SEND_ERR_FRAC = 0.005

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


def _build_disjoint_attacker_pool_v6(count: int = 4096) -> tuple[str, ...]:
    """Build deterministic disjoint IPv6 attacker pool matching lapis_txgen.c choose_src_v6()."""
    count = int(count)
    if count < 1 or count > 65000:
        raise ValueError(f"disjoint IPv6 pool size out of range: {count}")
    return tuple(f"2001:2:0:{0xa000 + (i & 0xF):04x}::{1 + (i % 65000):x}" for i in range(count))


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
    default_cfg_path = _hook("DEFAULT_CONFIG_PATH", DEFAULT_CONFIG_PATH)
    cfg_file = Path(config_path) if config_path else default_cfg_path
    effective_cfg = cfg_file if cfg_file.is_file() else default_cfg_path.with_name("config.env.example")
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
        "vip_v4_prefix": get("LAPIS_VIP_V4_PREFIX", "198.18.20.0/24"),
        "vip_v6": get("LAPIS_VIP_V6", baselines.BENCH_VIP_V6),
        "vip_v6_prefix": get("LAPIS_VIP_V6_PREFIX", "2001:2:0:20::/64"),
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
        "quiescence_max_time_wait": (
            int(env_map["LAPIS_QUIESCENCE_MAX_TIME_WAIT"])
            if env_map.get("LAPIS_QUIESCENCE_MAX_TIME_WAIT")
            else None
        ),
        "step_drain_s": float(get("LAPIS_STEP_DRAIN_S", "2.0")),
        "reset_bench_services": get("LAPIS_RESET_BENCH_SERVICES", "1").lower() in {"1", "true", "yes"},
    }
    for key in ("inter_run_cooldown_s", "quiescence_timeout_s", "quiescence_max_time_wait", "step_drain_s"):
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


def _hw_tx_threads(protocol: dict, cfg: dict) -> int:
    raw = _hw_spec(protocol, cfg).get("tx_threads")
    if raw is None or raw == "auto":
        return 0
    if isinstance(raw, bool):
        return 0
    val = int(raw)
    return val if val > 0 else 0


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
        # AUD-S1-L1V: Size verified TCP per-source (l1v) and aggregate (l4) budgets for 10GbE
        # testbed bulk TCP capacity (IPv6 16-stream bulk hits >560 kpps/src); unverified l1u/l2/l3/chal
        # and non-TCP budgets stay default.
        ("ddos", "gcra", "l1v", "tcp", "1000000", "1000000"),
        ("ddos", "gcra", "l4", "tcp", "1000000", "1000000"),
        # AUD-S13-CHAL: Size global SYN challenge budget for 4-queue 500 kpps floods (2,500/CPU,
        # 2% of wire_max) so cold benign clients verify reliably instead of starving at 0.8%/SYN.
        ("ddos", "gcra", "challenge", "10000", "10000"),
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
        # AUD-S10-01: Reap child sudo proc BEFORE wait_for so zombie (Z) parent_pid never causes
        # `kill -0` to return 0 and burn the entire 5.0s timeout inside link_adoption_recovery_s!
        if proc is not None:
            with suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=5)
        check_pids = [cpid for cpid in killed if cpid != parent_pid]
        if check_pids:
            wait_for(
                lambda: (not _find_child_pids(runner, parent_pid))
                and (not _find_lapis_pids_by_socket(runner, ctl_socket))
                and all(runner.run(["sudo", "-n", "kill", "-0", str(cpid)], timeout=5).returncode != 0
                        for cpid in check_pids),
                timeout=5.0,
                runner=runner,
                step=0.05,
            )
    elif proc is not None:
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
    pattern = f"[l]apis_run.*--control-socket {re.escape(ctl_sock)}"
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
    if not isinstance(runner, DryRunner) and cfg.get("outside_if"):
        baselines.ensure_node2_raw_notrack(
            runner,
            cfg["outside_if"],
            cfg.get("inside_if"),
            vip_v4_prefix=cfg.get("vip_v4_prefix", "198.18.20.0/24"),
            vip_v6_prefix=cfg.get("vip_v6_prefix", "2001:2:0:20::/64"),
            topology=topology,
        )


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
        return 0 if 10 <= low16 <= 41 else 1
    return 1


def _build_micro_source_classification(ddos_srcs: list[dict], families: list[str], *,
                                       cohort_roster: dict[str, int] | None = None,
                                       truncated: bool = False,
                                       ev_micro_src: list[dict] | None = None) -> dict:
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
    for row in ev_micro_src or ():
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
    if (root / "experiments/benchmarks/comparators").is_dir():
        rel_paths = (*rel_paths, "experiments/benchmarks/comparators")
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


def prepare_node1_known_hosts(runner: Runner, cfg: dict, *, topology: str = "inline") -> None:
    """Pre-populate isolated benchmark known_hosts on node1 for VIP SSH port 2222.

    Reads the target's isolated bench SSH host public keys over OOB management SSH (inline: node3)
    or from the local filesystem (host-2vm: node2) and writes exact `[VIP]:2222` entries on node1,
    avoiding unbound dataplane `ssh-keyscan` transit-IP leaks and host-key mismatch failures.
    """
    kh = shlex.quote(str(cfg["known_hosts"]))
    v4 = str(cfg["vip_v4"])
    v6 = str(cfg["vip_v6"])
    pub_cmd = ["bash", "-lc", "cat /etc/lapis-bench/ssh_host_*_key.pub 2>/dev/null || true"]
    pub_text = ""
    if topology != "host" and cfg.get("node3_ssh"):
        res = runner.ssh(cfg["node3_ssh"], pub_cmd, timeout=15)
        if res.returncode == 0:
            pub_text = res.stdout or ""
    if not pub_text.strip():
        res_local = runner.run(pub_cmd, timeout=10)
        if res_local.returncode == 0:
            pub_text = res_local.stdout or ""
    lines: list[str] = []
    for raw_line in pub_text.splitlines():
        parts = raw_line.strip().split()
        if len(parts) >= 2:
            ktype, kblob = parts[0], parts[1]
            lines.append(f"[{v4}]:2222 {ktype} {kblob}")
            lines.append(f"[{v6}]:2222 {ktype} {kblob}")
    if lines:
        payload = "\n".join(lines) + "\n"
        cmd = (
            f"umask 077 && printf %s {shlex.quote(payload)} > {kh} && chmod 600 {kh}"
        )
        runner.ssh(cfg["node1_ssh"], ["bash", "-lc", cmd], timeout=20)
        return
    # Fallback only if host pubkeys are unavailable (e.g., DryRunner / custom target)
    cmd = (
        f"rm -f {kh} && "
        f"(ssh-keyscan -T 3 -p 2222 {shlex.quote(v4)} {shlex.quote(v6)} 2>/dev/null || true) > {kh} && "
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


def _xdp_filter_attacker_ips(run: dict, cfg: dict, fallback=DEFAULT_ATTACKER_IPS) -> tuple[str, ...]:
    """Select the exact oracle attacker IP set matching a scenario's traffic generator pools."""
    scenario = run.get("scenario", "")
    variant = run.get("variant", "")
    if scenario in {"S1.1", "S1.2", "S4.1", "S4.4", "S6.1", "S6.2"} or (scenario == "S9.2" and variant == "H1"):
        return ()
    families = set(scenarios.supported_families(run))
    ips: list[str] = []
    if scenario in {"S2.5", "S2.6", "S3.1", "S3.2", "S3.3", "S9.2"}:
        # Include both configured /30 reflectors and full traffic.REFLECTOR_V4_POOL (16 IPs) used by traffic.py.
        ips.extend(cfg.get("reflector_ips") or ())
        ips.extend(traffic.REFLECTOR_V4_POOL)
        if scenario in {"S3.1", "S3.2", "S3.3", "S9.2"}:
            if "ipv4" in families:
                ips.extend(_build_disjoint_attacker_pool(4096))
            if "ipv6" in families:
                # COMP-AUD-01 + AUD-ORACLE-01: Include both C lapis_txgen 4096-source IPv6 pool and Python BOTNET_V6_SAMPLE.
                ips.extend(_build_disjoint_attacker_pool_v6(4096))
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
            if scenario in _XDP_FILTER_DISJOINT_V6_SCENARIOS:
                ips.extend(_build_disjoint_attacker_pool_v6(4096))
                ips.extend(traffic.BOTNET_V6_SAMPLE)
            else:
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
        history_setting = os.environ.get("LAPIS_BENCHMARK_HISTORY_DIR", "")
        history_dir = Path(history_setting) if history_setting else DEFAULT_BENCHMARK_HISTORY
        publish_history = (not isinstance(runner, DryRunner) and bool(history_setting)
                           and os.access(history_dir, os.W_OK | os.X_OK))
        log_path = artifact_log
        if publish_history:
            # A fresh pathname keeps previous attempts and their index cursors intact.
            with tempfile.NamedTemporaryFile(prefix=f"{run['run_id']}-", suffix=".jsonl",
                                             dir=history_dir, delete=False) as stream:
                log_path = Path(stream.name)
            log_path.chmod(0o640)
        lapisd_was_active = _hook("stop_system_lapisd", stop_system_lapisd)(runner)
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
            _hook("_cleanup_orphan_lapis_run", _cleanup_orphan_lapis_run)(runner, cfg)
            reset_bpf_pin_dir(runner, cfg)
            _hook("restore_system_lapisd", restore_system_lapisd)(runner, lapisd_was_active)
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
    _hook("detach_stale_xdp", detach_stale_xdp)(runner, cfg, topology=topology)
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
        hw_nfq = _hw_spec(protocol, cfg).get("nfq_queues", "auto")
        queue_count = baselines.resolve_nfq_queue_count(cfg["outside_if"], hw_nfq)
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
        enforce=(run.get("scenario") != "S1.2"),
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
    # AUD-MQ-04: Under classful `qdisc mq <h>: root`, Linux reports the aggregate sum of child
    # drops on the root `mq` stanza AND repeats each queue's drops on child `parent` stanzas.
    # Avoid double-counting by reading only the root stanza when `qdisc mq ... root` is present.
    raw = text or ""
    stanzas = re.split(r"(?m)^(?=qdisc\s)", raw)
    mq_root_drops: list[int] = []
    for stanza in stanzas:
        if re.match(r"^qdisc\s+mq\s+\S+\s+root\b", stanza):
            mq_root_drops.extend(int(m.group(1)) for m in _TC_DROP_RE.finditer(stanza))
    if mq_root_drops:
        return sum(mq_root_drops)
    return sum(int(m.group(1)) for m in _TC_DROP_RE.finditer(raw))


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
    _ps_t0 = time.monotonic()
    proc_res = runner.ssh(cfg["node1_ssh"], ["cat", "/proc/stat"], timeout=15)
    _ps_ts = 0.5 * (_ps_t0 + time.monotonic())
    if tc_res.returncode == 0:
        stats["qdisc_dropped"] = _parse_tc_qdisc_drops(tc_res.stdout)
        present.append("qdisc_dropped")
    else:
        errors.append(f"node1_qdisc_rc={tc_res.returncode}")
    stats["ethtool_s"] = (eth_res.stdout or "")[:2000]
    if proc_res.returncode == 0 and proc_res.stdout:
        stats["proc_stat"] = proc_res.stdout
        stats["proc_stat_ts"] = _ps_ts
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
    q_xdp_packets = 0
    q_xdp_drops = 0
    q_xdp_tx = 0
    saw_q_rx = saw_q_xdp_pkts = saw_q_drop = saw_q_tx = False
    for name, value in re.findall(r"^\s*([A-Za-z0-9_.-]+):\s*(\d+)\s*$", output or "", re.M):
        v = int(value)
        if name in {
            "rx_packets", "rx_xdp_packets", "rx_missed_errors",
            "xdp_drop", "rx_xdp_drop", "rx_xdp_drops",
            "xdp_tx", "rx_xdp_tx",
        }:
            out[name] = v
        elif re.fullmatch(r"rx_queue_\d+_packets", name):
            q_rx_packets += v
            saw_q_rx = True
        elif re.fullmatch(r"rx\d+_xdp_packets", name):
            q_xdp_packets += v
            saw_q_xdp_pkts = True
        elif re.fullmatch(r"(?:rx_queue_\d+|rx\d+)_xdp_drops?", name):
            q_xdp_drops += v
            saw_q_drop = True
        elif re.fullmatch(r"(?:rx_queue_\d+|rx\d+)_xdp_tx", name):
            q_xdp_tx += v
            saw_q_tx = True
    if "rx_packets" not in out:
        if saw_q_rx:
            out["rx_packets"] = q_rx_packets
        elif "rx_xdp_packets" in out:
            out["rx_packets"] = out["rx_xdp_packets"]
        elif saw_q_xdp_pkts:
            out["rx_packets"] = q_xdp_packets
    if "xdp_drop" not in out:
        if "rx_xdp_drops" in out:
            out["xdp_drop"] = out["rx_xdp_drops"]
        elif "rx_xdp_drop" in out:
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
    """Parse Linux /proc/net/snmp Ip counters (e.g. InDelivers, ReasmReqds, ReasmFails, ReasmTimeout)."""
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


def _parse_proc_snmp6(text: str) -> dict[str, int]:
    """Parse Linux /proc/net/snmp6 key-value counters (e.g. Ip6InDelivers, Ip6InHdrErrors, Ip6InAddrErrors)."""
    out: dict[str, int] = {}
    for line in (text or "").splitlines():
        toks = line.split()
        if len(toks) == 2 and toks[0].startswith("Ip6"):
            try:
                out[toks[0]] = int(toks[1])
            except ValueError:
                continue
    return out


def _parse_proc_synproxy(text: str) -> dict[str, int]:
    """Parse Linux /proc/net/stat/synproxy per-CPU hex counters summed across CPUs (Audit AUD-V6-01)."""
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    if len(lines) < 2:
        return {}
    header = lines[0].split()
    if "cookie_valid" not in header:
        return {}
    totals = {k: 0 for k in header}
    parsed_rows = 0
    for row in lines[1:]:
        cols = row.split()
        if len(cols) != len(header):
            continue
        try:
            for k, val in zip(header, cols):
                totals[k] += int(val, 16)
            parsed_rows += 1
        except ValueError:
            continue
    return totals if parsed_rows > 0 else {}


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
    _ps_t0 = time.monotonic()
    proc_res = runner.run(["cat", "/proc/stat"], timeout=10)
    snap["proc_stat_ts"] = 0.5 * (_ps_t0 + time.monotonic())
    snap["proc_stat"] = proc_res.stdout or ""
    snmp_res = runner.run(["cat", "/proc/net/snmp"], timeout=10)
    if snmp_res.returncode == 0 and snmp_res.stdout:
        snap["ip_snmp"] = _parse_proc_snmp_ip(snmp_res.stdout)
    snmp6_res = runner.run(["cat", "/proc/net/snmp6"], timeout=10)
    if snmp6_res.returncode == 0 and snmp6_res.stdout:
        snmp6_parsed = _parse_proc_snmp6(snmp6_res.stdout)
        if snmp6_parsed:
            snap["ip6_snmp"] = snmp6_parsed
    sp_res = runner.run(["cat", "/proc/net/stat/synproxy"], timeout=5)
    if sp_res.returncode == 0 and sp_res.stdout:
        sp_parsed = _parse_proc_synproxy(sp_res.stdout)
        if sp_parsed:
            snap["synproxy_stat"] = sp_parsed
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
                arp_why = snap["why"].get("arp")
                if isinstance(arp_why, dict):
                    snap["arp_rx_packets"] = sum(int(v) for v in arp_why.values())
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
        _ps_t0 = time.monotonic()
        stat_res = runner.ssh(cfg["node3_ssh"], ["cat", "/proc/stat"], timeout=15)
        snap["proc_stat_ts"] = 0.5 * (_ps_t0 + time.monotonic())
        snap["proc_stat"] = stat_res.stdout or ""
        eth_res = runner.ssh(cfg["node3_ssh"], ["ethtool", "-S", iface], timeout=15)
        snap["nic_stats"] = _parse_driver_stats(eth_res.stdout) if eth_res.returncode == 0 else {}
        udp_res = runner.ssh(cfg["node3_ssh"], ["cat", "/proc/net/udp", "/proc/net/udp6"], timeout=10)
        monitored_udp_ports = set(cfg["udp_echo_ports"]) | {int(cfg.get("dns_port", 53))}
        snap["udp_drops"] = _udp_queue_drops(udp_res.stdout, monitored_udp_ports)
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
            elif name == "coredns":
                dns_lines = [ln for ln in res.stdout.splitlines() if ln.startswith("coredns_dns_")]
                out[name] = "\n".join(dns_lines)[:4000] if dns_lines else res.stdout[:600]
            else:
                out[name] = res.stdout[:600]
    return out


def probe_oob_management(runner: Runner, cfg: dict, *, is_lapis: bool, samples: int = 5,
                         monotonic=time.monotonic) -> dict:
    """Measure identical OOB TCP management latency (`ssh-keyscan` on mgmt_node2_ip) for ALL engines.

    For LAPIS, local `lapisctl inspect status` control-plane latency is recorded separately so primary
    OOB management latency remains strictly apples-to-apples across LAPIS and comparators.
    """
    n_samples = max(1, samples)
    latencies = []
    timeouts = 0
    for _ in range(n_samples):
        t0 = monotonic()
        try:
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
    out: dict = {
        "samples_ms": latencies,
        "timeouts": timeouts,
        "probe_method": "ssh-keyscan",
    }
    if is_lapis:
        ctl_latencies = []
        ctl_timeouts = 0
        for _ in range(n_samples):
            t0 = monotonic()
            try:
                res = run_lapisctl(runner, cfg, "inspect", "status", timeout=3, check=False)
                ok = res.returncode == 0 and (res.stdout or "").lstrip().startswith("OK")
            except subprocess.TimeoutExpired:
                ok = False
            dt_ms = max(0.01, (monotonic() - t0) * 1000.0)
            if ok:
                ctl_latencies.append(round(dt_ms, 3))
            else:
                ctl_timeouts += 1
        out["lapisctl_samples_ms"] = ctl_latencies
        out["lapisctl_timeouts"] = ctl_timeouts
    return out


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


def parse_acl_policy_snapshot(text: str) -> dict:
    """Return canonicalized ACL rules and attaches from `inspect acl policy running` JSON.

    Excludes volatile runtime fields (`boot_id`, `saved_wall_ns`, `ttl_rem_ns`) so
    snapshots can be compared verbatim across SIGKILL + bpffs adoption.
    """
    pol = _parse_ok_json(text, "inspect acl policy running")
    acls = pol.get("acls")
    if not isinstance(acls, list):
        raise ValueError("inspect acl policy JSON missing 'acls' list")

    def _strip_volatile(obj):
        if isinstance(obj, dict):
            return {
                k: _strip_volatile(v)
                for k, v in sorted(obj.items())
                if k not in {"boot_id", "saved_wall_ns", "ttl_rem_ns"}
            }
        if isinstance(obj, list):
            return [_strip_volatile(v) for v in obj]
        return obj

    rules: list[str] = []
    for acl in acls:
        if not isinstance(acl, dict):
            continue
        acl_meta = {
            "acl_id": acl.get("acl_id"),
            "def_act": acl.get("def_act"),
            "frag_miss_act": acl.get("frag_miss_act"),
            "parse_err_act": acl.get("parse_err_act"),
        }
        for rule in (acl.get("rules") or []):
            canon = {**acl_meta, "rule": _strip_volatile(rule)}
            rules.append(json.dumps(canon, sort_keys=True, separators=(",", ":")))
    rules.sort()

    raw_attaches = pol.get("attaches")
    attaches: list[str] = []
    if isinstance(raw_attaches, list):
        for att in raw_attaches:
            attaches.append(json.dumps(_strip_volatile(att), sort_keys=True, separators=(",", ":")))
        attaches.sort()
    return {
        "rule_count": len(rules),
        "rules": rules,
        "attaches": attaches,
    }


def parse_acl_policy_rule_count(text: str) -> int:
    return parse_acl_policy_snapshot(text)["rule_count"]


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
    """Fetch complete micro_src_policy table via B07 key-cursor pagination (`cursor=<ip> limit=N`)."""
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


def read_ml_window_gen_id(runner: Runner, cfg: dict, *, log_path: Path | None = None) -> int | None:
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


def read_micro_pop_norm(runner: Runner, cfg: dict) -> dict | None:
    """Read real struct micro_pop_norm (mu, mad, anchor_mu, anchor_mad) from pinned micro_pop_state."""
    res = runner.run(
        ["sudo", "-n", "bpftool", "-j", "map", "lookup", "pinned", f"{cfg['pin_dir']}/maps/micro_pop_state",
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
        if len(raw) < _MICRO_POP_NORM_STRUCT.size:
            return None
        u = _MICRO_POP_NORM_STRUCT.unpack_from(raw, 0)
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


def read_macro_baseline_state(runner: Runner, cfg: dict, engine: str, cls_idx: int = _CLS_INDEX["udp"]) -> dict | None:
    """Read full coherent macro normalizer state (mu, ready_wins, initialized) from pinned macro_state."""
    _, macro_name = engine_names.LAPIS_ENGINE_SPECS.get(engine, ("macro-only", "rule"))
    eng_idx = _MACRO_ENGINE_INDEX.get(macro_name, 0)
    map_idx = eng_idx * 5 + int(cls_idx)
    kbytes = [f"0x{b:02x}" for b in struct.pack("<I", map_idx)]
    res = runner.run(
        ["sudo", "-n", "bpftool", "-j", "map", "lookup", "pinned", f"{cfg['pin_dir']}/maps/macro_state",
         "key", *kbytes],
        timeout=10,
    )
    if res.returncode != 0 or not (res.stdout or "").strip():
        return None
    try:
        obj = json.loads(res.stdout)
        val = obj.get("value") if isinstance(obj, dict) else None
        raw = bpf_metrics._decode_bpftool_bytes(val)
        unpacked = bpf_metrics.unpack_macro_cls_state(raw)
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


def read_macro_baseline(runner: Runner, cfg: dict, engine: str, cls_idx: int = _CLS_INDEX["udp"]) -> int | None:
    """Read real macro normalizer mu[0] for (engine, cls_idx) from pinned macro_state."""
    state = read_macro_baseline_state(runner, cfg, engine, cls_idx=cls_idx)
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
            _hook("read_node1_tx_snapshot", read_node1_tx_snapshot)(runner, cfg),
            _hook("read_node2_snapshot", read_node2_snapshot)(runner, cfg, is_lapis=is_lapis, topology=topology),
            _hook("read_node3_snapshot", read_node3_snapshot)(runner, cfg, topology),
        )
    with ThreadPoolExecutor(max_workers=3) as pool:
        f1 = pool.submit(_hook("read_node1_tx_snapshot", read_node1_tx_snapshot), runner, cfg)
        f2 = pool.submit(_hook("read_node2_snapshot", read_node2_snapshot), runner, cfg, is_lapis=is_lapis, topology=topology)
        f3 = pool.submit(_hook("read_node3_snapshot", read_node3_snapshot), runner, cfg, topology)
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

    dut_drop, dut_tx, dut_redirect = 0, 0, 0
    xf_policy_drop: int | None = None
    xf_aborted_count: int | None = None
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
                dut_redirect = strict_delta(vb, va, "redirect", f"node2.verdict.{side}", required=False)
    elif isinstance(baseline_diag, dict):
        nft = baseline_diag.get("nft") or {}
        suricata = baseline_diag.get("suricata_stats") or {}
        snort = baseline_diag.get("snort3_stats") or {}
        xdp_filter = baseline_diag.get("xdp_filter_stats") or {}
        xdpfw_stats = baseline_diag.get("xdpfw_stats") or {}
        engine_name = baseline_diag.get("engine")
        # AUD-SUR-01: Credit ONLY explicit rule/policy drops to dut_drop; never credit flow_memcap/OOM
        # or stream_error drops whenever Suricata 8 emits any ips.drop_reason.* breakdown.
        if any(k.startswith("ips.drop_reason.") for k in suricata):
            sur_policy_drop = int(suricata.get("ips.drop_reason.rules", 0)) + int(suricata.get("ips.drop_reason.flow_drop", 0))
        else:
            sur_policy_drop = max(int(suricata.get("ips.dropped", 0)), int(suricata.get("ips.blocked", 0)))
        snort_policy_drop = int(snort.get("daq_block", 0)) + int(snort.get("daq_blacklist", 0))
        dut_drop = int(nft.get("drop_packets", 0)) + sur_policy_drop + snort_policy_drop
        synproxy_cookie_valid_delta = None
        synproxy_cookie_invalid_delta = None
        if engine_name == "nftables-tuned":
            sp_chal = int(nft.get("synproxy_challenge_packets", nft.get("synproxy_packets", 0)))
            sp_ack = int(nft.get("synproxy_ack_packets", 0))
            sp_b = n2_before.get("synproxy_stat") if isinstance(n2_before.get("synproxy_stat"), dict) else {}
            sp_a = n2_after.get("synproxy_stat") if isinstance(n2_after.get("synproxy_stat"), dict) else {}
            # Audit AUD-V6-01: `synproxy_ack` counts ALL invalid-ct ACKs before cookie validation,
            # so spoofed ACK floods (S3.1/S3.2) pollute sp_ack. Prefer kernel /proc/net/stat/synproxy
            # `cookie_valid` delta (exact completed handshakes); fall back to sp_ack only when absent.
            if "cookie_valid" in sp_b and "cookie_valid" in sp_a:
                cv_d = int(sp_a["cookie_valid"]) - int(sp_b["cookie_valid"])
                if cv_d >= 0:
                    synproxy_cookie_valid_delta = cv_d
            if "cookie_invalid" in sp_b and "cookie_invalid" in sp_a:
                ci_d = int(sp_a["cookie_invalid"]) - int(sp_b["cookie_invalid"])
                if ci_d >= 0:
                    synproxy_cookie_invalid_delta = ci_d
            valid_handshakes = synproxy_cookie_valid_delta if synproxy_cookie_valid_delta is not None else sp_ack
            # Legitimate SYNPROXY handshakes appear in both synproxy_challenge and forwarded;
            # only unanswered SYN challenges are consumed at the DUT without forwarding.
            dut_tx = max(0, sp_chal - valid_handshakes)
            # Audit AUD-V6-01b: Linux nft_synproxy drops invalid-cookie ACKs internally (NF_DROP)
            # without reaching `drop_synproxy_invalid` (proven on live S3.1: sp_ack == cookie_valid + cookie_invalid).
            if synproxy_cookie_invalid_delta is not None:
                dut_drop += synproxy_cookie_invalid_delta
        if engine_name in {"xdpfw", "xdp-filter", "ebpf-firewall"}:
            if drv_rx > 0:
                rx = drv_rx
                rx_source = "node2.ethtool"
            drv_drop = strict_delta(n2_before.get("nic_stats", {}), n2_after.get("nic_stats", {}), "xdp_drop", "node2.ethtool")
            xf_drop = int(xdp_filter.get("xdp_drop", 0))
            xf_aborted = int(xdp_filter.get("xdp_aborted", 0))
            if engine_name == "xdp-filter" and xdp_filter:
                xf_policy_drop = xf_drop
                xf_aborted_count = xf_aborted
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

    snmp_b = n2_before.get("ip_snmp") if isinstance(n2_before.get("ip_snmp"), dict) else {}
    snmp_a = n2_after.get("ip_snmp") if isinstance(n2_after.get("ip_snmp"), dict) else {}
    snmp6_b = n2_before.get("ip6_snmp") if isinstance(n2_before.get("ip6_snmp"), dict) else {}
    snmp6_a = n2_after.get("ip6_snmp") if isinstance(n2_after.get("ip6_snmp"), dict) else {}

    def _snmp_delta(before_d: dict, after_d: dict, key: str) -> int | None:
        if key in before_d and key in after_d:
            delta = int(after_d[key]) - int(before_d[key])
            if delta >= 0:
                return delta
        return None

    ip4_in_delivers = _snmp_delta(snmp_b, snmp_a, "InDelivers")
    ip6_in_delivers = _snmp_delta(snmp6_b, snmp6_a, "Ip6InDelivers")
    reasm_fails_delta = _snmp_delta(snmp_b, snmp_a, "ReasmFails")
    reasm_reqds_delta = _snmp_delta(snmp_b, snmp_a, "ReasmReqds")
    ip6_reasm_fails_delta = _snmp_delta(snmp6_b, snmp6_a, "Ip6ReasmFails")
    forwarded_source: str | None = None

    if topology == "inline":
        target_rx = strict_delta(n3_before.get("nic", {}), n3_after.get("nic", {}), "rx_packets", "node3.nic", required=True)
        inside_old, inside_new = n2_before.get("inside", {}), n2_after.get("inside", {})
        if "tx_packets" in inside_old and "tx_packets" in inside_new:
            forwarded = strict_delta(inside_old, inside_new, "tx_packets", "node2.inside", required=True)
            forwarded_source = "node2.inside.tx_packets"
        else:
            forwarded = target_rx
            forwarded_source = "node3.nic.rx_packets"
        if "tx_bytes" in inside_old and "tx_bytes" in inside_new:
            byte_deltas["forwarded"] = strict_delta(inside_old, inside_new, "tx_bytes", "node2.inside", required=True)
        else:
            byte_deltas["forwarded"] = strict_delta(n3_before.get("nic", {}), n3_after.get("nic", {}), "rx_bytes", "node3.nic", required=False)
    else:
        # Host topology has no egress forwarding interface; never fabricate
        # forwarded = max(0, rx - dut_drop - dut_tx - nic_rx_drop). Observe local IP stack
        # delivery via SNMP IpInDelivers (+ Ip6InDelivers) & ReasmFails, or mark unobservable.
        if ip4_in_delivers is not None or ip6_in_delivers is not None:
            snmp_delivered = (ip4_in_delivers or 0) + (ip6_in_delivers or 0)
            tol = max(100, int(rx * 0.01))
            if snmp_delivered + dut_drop + dut_tx <= rx + tol:
                forwarded = snmp_delivered
                forwarded_source = "node2.snmp.IpInDelivers"
            else:
                forwarded = None
                forwarded_source = "unobservable_host_snmp_exceeds_rx"
        else:
            forwarded = None
            forwarded_source = "unobservable"

    provenance_map: dict = {
        "rx_source": rx_source,
        "rx_candidates": rx_candidates,
        "topology": topology,
        "forwarded_source": forwarded_source,
        "forwarded_observable": forwarded is not None,
        "node1_source": (n1_after.get("_meta") or {}).get("source_id"),
        "node2_source": (n2_after.get("_meta") or {}).get("source_id"),
        "node3_source": (n3_after.get("_meta") or {}).get("source_id"),
    }
    if ip4_in_delivers is not None:
        provenance_map["node2_ip_in_delivers"] = ip4_in_delivers
    if ip6_in_delivers is not None:
        provenance_map["node2_ip6_in_delivers"] = ip6_in_delivers
    if reasm_fails_delta is not None:
        provenance_map["node2_ip_reasm_fails"] = reasm_fails_delta
    if ip6_reasm_fails_delta is not None:
        provenance_map["node2_ip6_reasm_fails"] = ip6_reasm_fails_delta
    if reasm_reqds_delta is not None:
        provenance_map["node2_ip_reasm_reqds"] = reasm_reqds_delta
    if not is_lapis and isinstance(baseline_diag, dict) and baseline_diag.get("engine") == "nftables-tuned":
        if synproxy_cookie_valid_delta is not None:
            provenance_map["synproxy_cookie_valid"] = synproxy_cookie_valid_delta
        if synproxy_cookie_invalid_delta is not None:
            provenance_map["synproxy_cookie_invalid"] = synproxy_cookie_invalid_delta
    if xf_policy_drop is not None:
        provenance_map["xdp_policy_drop"] = xf_policy_drop
    if xf_aborted_count is not None:
        provenance_map["xdp_aborted"] = xf_aborted_count
    if dut_redirect > 0:
        provenance_map["dut_redirect"] = dut_redirect
    if not layer_comparable and segmentation_note:
        provenance_map["segmentation_mismatch"] = segmentation_note

    redir_uncounted = (
        min(dut_redirect, max(0, target_rx - forwarded))
        if dut_redirect > 0 and target_rx is not None and forwarded is not None else 0
    )
    packet_args = {
        "offered": tx_pkts,
        "rx": rx,
        "forwarded": forwarded,
        "dut_dropped": dut_drop,
        "dut_tx": dut_tx,
        "dut_redirect": dut_redirect,
        "target_rx": target_rx,
        "dut_overload_loss": (
            max(0, rx - (forwarded + redir_uncounted) - dut_drop - dut_tx)
            if forwarded is not None else None
        ),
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
        "layer_comparable": bool(layer_comparable),
    }
    if not layer_comparable:
        generator_cal["wire_rx"] = rx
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
        "ml_audit_source": "inspect_snapshot",
        "ev_window_omits_fields": ["macro_a_score", "norm.ready_wins", "pop_ready_obs"],
        "max_event_drops": max_event_drops,
        "max_log_dropped_records": max_log_dropped,
        "verdict_read_errors": max_verdict_read_errors,
        "modes_seen": modes_seen,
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


def _max_core_utilization(before, after, *, seconds=None):
    samples = metrics.cpu_utilization(
        metrics.parse_proc_stat(before.get("proc_stat", "")),
        metrics.parse_proc_stat(after.get("proc_stat", "")),
        seconds=seconds,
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
                      n1_before=None, n1_after=None, seconds=None, active_s=None,
                      node2_seconds=None, node3_seconds=None):
    # Audit F22 / B03: topology-aware CPU observability (inline: node2+node3, host: node2, offline: skip).
    if topology == "offline":
        cpu_observable = None
    elif topology == "host":
        cpu_observable = all(bool(metrics.parse_proc_stat(s.get("proc_stat", "")))
                             for s in (n2_before, n2_after))
    else:
        cpu_observable = all(bool(metrics.parse_proc_stat(s.get("proc_stat", "")))
                             for s in (n2_before, n2_after, n3_before, n3_after))
    n2_sec = node2_seconds if node2_seconds is not None else seconds
    n3_sec = node3_seconds if node3_seconds is not None else seconds
    dut_load = _max_core_utilization(n2_before, n2_after, seconds=n2_sec)
    target_load = _max_core_utilization(n3_before, n3_after, seconds=n3_sec)
    active_dut_load = None
    if (dut_load is not None and n2_sec is not None and active_s is not None
            and float(active_s) > 0.5 and float(n2_sec) > float(active_s)):
        active_dut_load = round(min(100.0, float(dut_load) * float(n2_sec) / float(active_s)), 3)
    cpu_saturation = dut_load is not None and target_load is not None and target_load >= 90 and dut_load < 75
    previous_drops, current_drops = n3_before.get("udp_drops"), n3_after.get("udp_drops")
    before_miss = n2_before.get("nic_stats", {}).get("rx_missed_errors")
    after_miss = n2_after.get("nic_stats", {}).get("rx_missed_errors")
    nic_drops = n3_after.get("nic", {}).get("rx_dropped", 0) > n3_before.get("nic", {}).get("rx_dropped", 0)
    udp_drop_increased = (previous_drops is not None and current_drops is not None and current_drops > previous_drops)
    dut_not_missing = (before_miss is None or before_miss == after_miss)
    queue_saturation = (dut_not_missing and udp_drop_increased and (nic_drops or before_miss is None))
    node1_steal = _max_core_steal(n1_before, n1_after) if (n1_before and n1_after) else None
    return {"target_saturated_first": cpu_saturation or queue_saturation,
            "dut_max_core_pct": dut_load, "target_max_core_pct": target_load,
            **({"active_dut_max_core_pct": active_dut_load} if active_dut_load is not None else {}),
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



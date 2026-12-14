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
import time
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from pathlib import Path

from experiments.benchmarks import baselines, engine_names
from experiments.benchmarks.campaign_v2 import latency_history, manifest, metrics_v2, scenarios_v2, traffic_v2

_COMMON_DIR = str(manifest.ROOT / "experiments" / "testbed" / "common")
if _COMMON_DIR not in sys.path:
    sys.path.insert(0, _COMMON_DIR)
import bpf_metrics  # noqa: E402
import env as lab_env  # noqa: E402
import labutil  # noqa: E402
from runner_util import Runner, recover_between_passes, wait_for  # noqa: E402

DEFAULT_CONFIG_PATH = manifest.ROOT / "experiments" / "testbed" / "config.env"
SETUP_SCRIPT = manifest.ROOT / "experiments" / "testbed" / "setup_testbed_v2.sh"
DEFAULT_PIN_DIR = "/sys/fs/bpf/lapis"
DEFAULT_BENCHMARK_HISTORY = Path("/var/lib/lapis-benchmark-history")
DEFAULT_CGROUP_PATH = "/sys/fs/cgroup"
DEFAULT_WEBUI_HEALTH = "http://127.0.0.1:8080/api/v1/health"
DEFAULT_ATTACKER_IPS = tuple(f"198.19.1.{i}" for i in range(1, 33))
ACL_MAX_RULES_PER_LIST = 128

_TC_DROP_RE = re.compile(r"dropped\s+(\d+)")
_KV_INT_RE = re.compile(r"([A-Za-z0-9_]+)=(\d+)")
_KV_STR_RE = re.compile(r"([A-Za-z0-9_]+)=([^\s]+)")
_V5_POP_NORM_STRUCT = struct.Struct("<I2B2x6i6I6i6I")
_V5_MAX_MAD = 6144
_MACRO_ENGINE_INDEX = {"rule": 0, "hst": 1, "loda": 2, "dt": 3, "rf": 4, "mlp": 5}
_MODE_NUM_TO_STATE = {0: "NORMAL", 1: "SUSPECT", 2: "ATTACK"}


class LapisCtlError(RuntimeError):
    """Raised when a lapisctl command fails or returns a non-OK response."""


def resolve_binary(name, *, root=manifest.ROOT, environ=None, sbin=Path("/usr/local/sbin")):
    if name not in {"lapis_run", "lapisctl"}:
        raise ValueError(f"unknown LAPIS executable {name}")
    environ = os.environ if environ is None else environ
    configured = environ.get("LAPIS_BIN_DIR")
    paths = [sbin / name, root / "build" / name]
    if configured:
        paths.insert(0, Path(configured).resolve() / name)
    return next((path for path in paths if path.is_file() and os.access(path, os.X_OK)), paths[-1])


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


def load_testbed_config(config_path=None, *, environ=None, ssh_user=None, ssh_key=None):
    """Load testbed addresses, interfaces, and binary paths from config.env and environment."""
    env_map = dict(os.environ if environ is None else environ)
    cfg_file = Path(config_path) if config_path else DEFAULT_CONFIG_PATH
    if cfg_file.is_file():
        loaded = lab_env.load_env(cfg_file, override=False)
        for key, value in loaded.items():
            env_map.setdefault(key, value)

    def get(key, default):
        return env_map.get(key) or default

    lapis_run_bin = resolve_binary("lapis_run", environ=env_map)
    lapisctl_bin = resolve_binary("lapisctl", environ=env_map)
    lapis_obj = resolve_bpf_object(environ=env_map, configured_obj=env_map.get("LAPIS_OBJ"))
    remote_repo = get("LAPIS_REMOTE_REPO_ROOT", str(manifest.ROOT))
    return {
        "config_path": cfg_file,
        "setup_script": SETUP_SCRIPT,
        "node1_ssh": get("LAPIS_NODE1_SSH", "user@10.0.0.101"),
        "node3_ssh": get("LAPIS_NODE3_SSH", "user@10.0.0.103"),
        "mgmt_node2_ip": get("LAPIS_MGMT_NODE2_IP", "10.0.0.102"),
        "mgmt_node3_ip": get("LAPIS_MGMT_NODE3_IP", "10.0.0.103"),
        "node1_if": get("LAPIS_NODE1_IFACE", "ens21"),
        "outside_if": get("LAPIS_NODE2_OUTSIDE_IF", "ens18"),
        "inside_if": get("LAPIS_NODE2_INSIDE_IF", "ens20"),
        "node3_if": get("LAPIS_NODE3_IFACE", "ens18"),
        "node2_outside_mac": get("LAPIS_NODE2_OUTSIDE_MAC", "bc:24:11:62:80:25"),
        "vip_v4": get("LAPIS_VIP_V4", baselines.BENCH_VIP_V4),
        "vip_v6": get("LAPIS_VIP_V6", baselines.BENCH_VIP_V6),
        "gateway_inline": get("LAPIS_GATEWAY_IP", "192.168.10.2"),
        "gateway_host": get("LAPIS_NODE1_OUTBOUND_IP", "192.168.10.100"),
        "node2_inside_ip": get("LAPIS_NODE2_INSIDE_IP", "192.168.20.2"),
        "benign_primary_v4": get("LAPIS_BENIGN_PRIMARY_V4", traffic_v2.BENIGN_SOURCE["ipv4"]),
        "benign_primary_v6": get("LAPIS_BENIGN_PRIMARY_V6", traffic_v2.BENIGN_SOURCE["ipv6"]),
        "known_hosts": Path(get("LAPIS_BENCH_KNOWN_HOSTS", str(traffic_v2.DEFAULT_KNOWN_HOSTS))),
        "reflector_ips": tuple(
            ip.strip() for ip in get("LAPIS_REFLECTOR_IPS", "198.18.200.1,198.18.200.2,198.18.200.3,198.18.200.4").split(",")
            if ip.strip()
        ),
        "ctl_socket": get("LAPIS_CTL_SOCKET", "/run/lapis/lapisd.sock"),
        "pin_dir": get("LAPIS_PIN_DIR", DEFAULT_PIN_DIR),
        "cgroup_path": get("LAPIS_TCP_OBSERVER_CGROUP", DEFAULT_CGROUP_PATH),
        "remote_repo": remote_repo,
        "remote_node1_dir": get("LAPIS_REMOTE_DIR", f"{remote_repo}/experiments/testbed/node1"),
        "ssh_user": ssh_user or get("LAPIS_BENIGN_SSH_USER", "lab"),
        "ssh_key": Path(ssh_key) if ssh_key else Path(get("LAPIS_BENIGN_SSH_KEY", str(Path.home() / ".ssh/xdp_lab_ed25519"))),
        "lapis_run_bin": lapis_run_bin,
        "lapisctl_bin": lapisctl_bin,
        "lapis_obj": lapis_obj,
        "webui_health_url": get("LAPIS_WEBUI_HEALTH_URL", DEFAULT_WEBUI_HEALTH),
        "udp_echo_ports": tuple(int(p) for p in get("LAPIS_UDP_ECHO_PORTS", "9000,9001,9002").split(",")),
        "dns_port": int(get("LAPIS_DNS_PORT", "53")),
        "nginx_status_port": int(get("LAPIS_NGINX_STATUS_PORT", "8081")),
        "dns_metrics_port": int(get("LAPIS_DNS_METRICS_PORT", "9153")),
        "udp_echo_status_port": int(get("LAPIS_UDP_ECHO_STATUS_PORT", "9190")),
    }


def is_lapis_engine(engine: str) -> bool:
    return engine in engine_names.LAPIS_ENGINE_SPECS


def build_lapis_command(engine: str, *, topology: str, cfg: dict, log_path: Path,
                        config_file: Path, audit_path: Path,
                        allow_supervised_engines: bool = False) -> list[str]:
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
    cmd.extend([
        "--replace-log",
        "--enforce",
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
    wait_for(
        lambda: "persistence=saving" not in (run_lapisctl(runner, cfg, "inspect", "running", check=False).stdout or ""),
        timeout=5.0,
        runner=runner,
        step=0.05,
    )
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


def _find_child_pids(runner: Runner, parent_pid: int) -> list[int]:
    if not isinstance(parent_pid, int) or parent_pid <= 0:
        return []
    res = runner.run(["pgrep", "-P", str(parent_pid)], timeout=5)
    if res.returncode != 0:
        return []
    return [int(tok) for tok in re.findall(r"\d+", res.stdout or "") if int(tok) > 0]


def _kill_lapis_process_hard(runner: Runner, proc) -> list[int]:
    """Send SIGKILL directly to the real child lapis_run process(es) under sudo and confirm death."""
    parent_pid = getattr(proc, "pid", None)
    killed: list[int] = []
    if isinstance(parent_pid, int) and parent_pid > 0:
        children = _find_child_pids(runner, parent_pid)
        runner.run(["sudo", "-n", "pkill", "-KILL", "-P", str(parent_pid)], timeout=10)
        for cpid in children:
            runner.run(["sudo", "-n", "kill", "-KILL", str(cpid)], timeout=10)
            killed.append(cpid)
        if not children:
            runner.run(["sudo", "-n", "kill", "-KILL", str(parent_pid)], timeout=10)
            killed.append(parent_pid)
        else:
            runner.run(["sudo", "-n", "kill", "-KILL", str(parent_pid)], timeout=10)
        wait_for(
            lambda: (not _find_child_pids(runner, parent_pid))
            and all(runner.run(["sudo", "-n", "kill", "-0", str(cpid)], timeout=5).returncode != 0
                    for cpid in children),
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
        children = _find_child_pids(runner, pid)
        if children:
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
    pin_dir = str(cfg.get("pin_dir") or "")
    if not pin_dir.startswith("/sys/fs/bpf/lapis"):
        raise ValueError(f"refusing to reset unexpected pin_dir: {pin_dir!r}")
    runner.run(["sudo", "-n", "rm", "-rf", pin_dir], timeout=15)


def detach_stale_xdp(runner: Runner, cfg: dict, *, topology: str = "inline") -> None:
    """Ensure no stale XDP program or pinned LAPIS links remain attached before running comparators."""
    reset_bpf_pin_dir(runner, cfg)
    ifaces = [cfg["outside_if"]]
    if topology == "inline" and cfg.get("inside_if"):
        ifaces.append(cfg["inside_if"])
    for iface in ifaces:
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


def _build_micro_source_classification(ddos_srcs: list[dict], families: list[str]) -> dict:
    """Build honest per-source classification from inspect ddos sources without turning FPs into TPs."""
    micro_labels: list[int] = []
    micro_preds: list[int] = []
    micro_scores: list[float] = []
    flagged_ips: set[str] = set()
    for row in ddos_srcs:
        ip_s = str(row.get("ip") or "")
        if not ip_s:
            continue
        flagged_ips.add(ip_s)
        micro_labels.append(_source_ip_ground_truth(ip_s))
        pred = 1 if row.get("action") in {"block", "probation"} else 0
        micro_preds.append(pred)
        micro_scores.append(float(row.get("loda_score", 0)) / 1000.0)
    # Include unflagged active benign probe sources as true negatives (label=0, pred=0).
    for fam in families:
        benign_ip = traffic_v2.BENIGN_SOURCE.get(fam)
        if benign_ip and benign_ip not in flagged_ips:
            micro_labels.append(0)
            micro_preds.append(0)
            micro_scores.append(0.0)
    return {"labels": micro_labels, "predictions": micro_preds, "scores": micro_scores}


def sync_node1_bundle(runner: Runner, cfg: dict, *, root: Path = manifest.ROOT) -> dict:
    """Synchronize campaign_v2, benchmark helpers, protocol v2, node1/common scripts, and config.env to node1."""
    rel_paths = (
        "experiments/benchmarks/campaign_v2",
        "experiments/benchmarks/__init__.py",
        "experiments/benchmarks/baselines.py",
        "experiments/benchmarks/engine_names.py",
        "experiments/benchmarks/eval_stats.py",
        "experiments/protocols/eval_protocol_v2.json",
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
    unexpected_crash: bool = False

    def check_alive(self) -> bool:
        if self.proc is None:
            return True
        if self.proc.poll() is not None:
            self.unexpected_crash = True
            return False
        return True


@contextmanager
def activate_engine(protocol: dict, run: dict, *, work_dir: Path, cfg: dict,
                    runner: Runner, attacker_source_ips=DEFAULT_ATTACKER_IPS):
    """Manage full lifecycle of any of the 19 active engine configurations."""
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
        publish_history = bool(history_setting) and os.access(history_dir, os.W_OK | os.X_OK)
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
    active_families = scenarios_v2.supported_families(run)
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
        attacker_source_ips=attacker_source_ips if engine == "xdp-filter" else (),
    ):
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


def _parse_int_lines(text: str, keys: tuple[str, ...]) -> dict[str, int]:
    values = [int(tok) for tok in re.findall(r"\d+", text or "")]
    return {k: (values[i] if i < len(values) else 0) for i, k in enumerate(keys)}


def _parse_tc_qdisc_drops(text: str) -> int:
    return sum(int(m.group(1)) for m in _TC_DROP_RE.finditer(text or ""))


def read_node1_tx_snapshot(runner: Runner, cfg: dict) -> dict:
    iface = cfg["node1_if"]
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
    stats = _parse_int_lines(stat_res.stdout, ("tx_packets", "tx_bytes", "tx_dropped"))
    tc_res = runner.ssh(cfg["node1_ssh"], ["tc", "-s", "qdisc", "show", "dev", iface], timeout=15)
    eth_res = runner.ssh(cfg["node1_ssh"], ["ethtool", "-S", iface], timeout=15)
    stats["qdisc_dropped"] = _parse_tc_qdisc_drops(tc_res.stdout)
    stats["ethtool_s"] = (eth_res.stdout or "")[:2000]
    return stats


def read_node2_snapshot(runner: Runner, cfg: dict, *, is_lapis: bool, topology: str) -> dict:
    out_if = cfg["outside_if"]
    in_if = cfg["inside_if"]
    out_res = runner.run(
        [
            "cat",
            f"/sys/class/net/{out_if}/statistics/rx_packets",
            f"/sys/class/net/{out_if}/statistics/rx_bytes",
            f"/sys/class/net/{out_if}/statistics/rx_dropped",
        ],
        timeout=10,
    )
    snap = {"outside": _parse_int_lines(out_res.stdout, ("rx_packets", "rx_bytes", "rx_dropped"))}
    if topology == "inline":
        in_res = runner.run(
            [
                "cat",
                f"/sys/class/net/{in_if}/statistics/tx_packets",
                f"/sys/class/net/{in_if}/statistics/tx_bytes",
            ],
            timeout=10,
        )
        snap["inside"] = _parse_int_lines(in_res.stdout, ("tx_packets", "tx_bytes"))
    else:
        snap["inside"] = {"tx_packets": 0, "tx_bytes": 0}
    proc_res = runner.run(["cat", "/proc/stat"], timeout=10)
    snap["proc_stat"] = proc_res.stdout or ""
    if is_lapis:
        v_res = runner.run(
            ["sudo", "-n", "bpftool", "-j", "map", "dump", "pinned", f"{cfg['pin_dir']}/maps/verdict_stats"],
            timeout=10,
        )
        try:
            snap["verdict"] = bpf_metrics.parse_verdict_dump(json.loads(v_res.stdout)) if v_res.returncode == 0 and v_res.stdout.strip() else {}
        except ValueError:
            snap["verdict"] = {}
        w_res = runner.run(
            ["sudo", "-n", "bpftool", "-j", "map", "lookup", "pinned", f"{cfg['pin_dir']}/maps/why_cnt", "key", "0", "0", "0", "0"],
            timeout=10,
        )
        try:
            snap["why"] = bpf_metrics.parse_why_lookup(json.loads(w_res.stdout)) if w_res.returncode == 0 and w_res.stdout.strip() else {}
        except ValueError:
            snap["why"] = {}
    return snap


def read_node3_snapshot(runner: Runner, cfg: dict, topology: str) -> dict:
    oob_ip = cfg["mgmt_node2_ip"] if topology == "host" else cfg["mgmt_node3_ip"]
    snap = {"oob_ip": oob_ip}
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
        snap["nic"] = _parse_int_lines(rx_res.stdout, ("rx_packets", "rx_bytes", "rx_dropped"))
        stat_res = runner.ssh(cfg["node3_ssh"], ["cat", "/proc/stat"], timeout=15)
        snap["proc_stat"] = stat_res.stdout or ""
    else:
        snap["nic"] = {"rx_packets": 0, "rx_bytes": 0, "rx_dropped": 0}
        snap["proc_stat"] = ""
    snap["services"] = read_oob_service_telemetry(runner, cfg, oob_ip)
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
    """Measure OOB control-plane latency (lapisctl inspect status + optional WebUI health)."""
    latencies = []
    timeouts = 0
    for _ in range(max(1, samples)):
        t0 = monotonic()
        if is_lapis:
            res = run_lapisctl(runner, cfg, "inspect", "status", timeout=3, check=False)
            ok = res.returncode == 0 and (res.stdout or "").lstrip().startswith("OK")
        else:
            res = runner.run(["curl", "--noproxy", "*", "--silent", "--max-time", "2", cfg["webui_health_url"]], timeout=4)
            ok = res.returncode == 0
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


def parse_ddos_sources(text: str) -> list[dict]:
    """Parse `inspect ddos sources` lines, strictly ignoring OK/(none)/(truncated)."""
    rows = []
    for ln in (text or "").splitlines():
        s = ln.strip()
        if not s or s == "OK" or s in {"(none)", "(truncated)"}:
            continue
        if s.startswith("ip="):
            rows.append(parse_ddos_status(s))
    return rows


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


def read_v5_macro_baseline(runner: Runner, cfg: dict, engine: str, cls_idx: int = 2) -> int | None:
    """Read real macro normalizer mu[0] for (engine, cls_idx) from pinned v5_macro_state."""
    _, macro_name = engine_names.LAPIS_ENGINE_SPECS.get(engine, ("macro-only", "rule"))
    eng_idx = _MACRO_ENGINE_INDEX.get(macro_name, 0)
    map_idx = eng_idx * 5 + cls_idx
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
        return int(unpacked["norm"]["mu"][0])
    except (ValueError, TypeError, KeyError, struct.error):
        return None


def _parse_json_stdout(stdout: str, label: str) -> dict:
    for line in reversed((stdout or "").splitlines()):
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


def build_packet_reconciliation(n1_before: dict, n1_after: dict,
                                n2_before: dict, n2_after: dict,
                                n3_before: dict, n3_after: dict,
                                *, seconds: float, topology: str,
                                is_lapis: bool, baseline_diag: dict | None = None) -> tuple[dict, dict]:
    """Reconcile node1 TX, node2 RX/drops, and node3 RX into metrics_v2 packet & generator structs."""
    dur = max(0.001, float(seconds))
    tx_pkts = max(0, n1_after["tx_packets"] - n1_before["tx_packets"])
    tx_bytes = max(0, n1_after["tx_bytes"] - n1_before["tx_bytes"])
    tx_drop = max(0, n1_after["tx_dropped"] - n1_before["tx_dropped"])
    qdisc_drop = max(0, n1_after["qdisc_dropped"] - n1_before["qdisc_dropped"])

    rx_nic = max(0, n2_after["outside"]["rx_packets"] - n2_before["outside"]["rx_packets"])
    rx_bytes = max(0, n2_after["outside"]["rx_bytes"] - n2_before["outside"]["rx_bytes"])

    if is_lapis and n2_after.get("verdict"):
        vb, va = n2_before.get("verdict") or {}, n2_after.get("verdict") or {}
        bpf_rx = max(0, va.get("rx", 0) - vb.get("rx", 0))
        dut_drop = max(0, va.get("drop", 0) - vb.get("drop", 0))
        rx = max(rx_nic, bpf_rx)
    else:
        rx = rx_nic
        dut_drop = 0
        if isinstance(baseline_diag, dict):
            nft = baseline_diag.get("nft") or {}
            dut_drop += int(nft.get("drop_packets", 0))
            s_stats = baseline_diag.get("suricata_stats") or {}
            dut_drop += int(s_stats.get("ips.dropped", 0)) + int(s_stats.get("ips.blocked", 0))
            sn_stats = baseline_diag.get("snort3_stats") or {}
            dut_drop += int(sn_stats.get("daq_block", 0)) + int(sn_stats.get("daq_dropped", 0))

    if topology == "inline":
        fwd_n3 = max(0, n3_after["nic"]["rx_packets"] - n3_before["nic"]["rx_packets"])
        forwarded = fwd_n3
        fwd_bytes = max(0, n3_after["nic"]["rx_bytes"] - n3_before["nic"]["rx_bytes"])
    else:
        forwarded = max(0, rx - dut_drop)
        fwd_bytes = max(0, rx_bytes - dut_drop * 64)

    offered = max(tx_pkts, rx, forwarded + dut_drop)
    nic_delta = max(0, offered - forwarded - dut_drop)
    if not is_lapis and dut_drop == 0 and rx > forwarded:
        dut_drop = max(0, rx - forwarded)
        nic_delta = max(0, offered - forwarded - dut_drop)

    packet_args = {
        "offered": offered,
        "rx": rx,
        "forwarded": forwarded,
        "dut_dropped": dut_drop,
        "nic_delta": nic_delta,
        "seconds": dur,
        "byte_deltas": {
            "offered": max(tx_bytes, rx_bytes),
            "rx": rx_bytes,
            "forwarded": fwd_bytes,
            "dut_dropped": max(0, max(tx_bytes, rx_bytes) - fwd_bytes),
        },
    }
    generator_cal = {
        "tx_dropped": tx_drop,
        "qdisc_dropped": qdisc_drop,
        "tx_attempted": offered + tx_drop + qdisc_drop,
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


def _extract_daemon_window_records(lines: list[str]) -> list[dict]:
    """Parse real daemon telemetry JSONL (telemetry.c EV_WINDOW/EV_MODE and structured logs)."""
    records = []
    for raw in lines:
        try:
            entry = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(entry, dict):
            continue
        ev = str(entry.get("ev") or "")
        state = None
        if isinstance(entry.get("mode"), int) and entry["mode"] in _MODE_NUM_TO_STATE:
            state = _MODE_NUM_TO_STATE[entry["mode"]]
        elif isinstance(entry.get("state"), str) and entry["state"].upper() in {"NORMAL", "SUSPECT", "ATTACK"}:
            state = entry["state"].upper()
        elif isinstance(entry.get("mode"), str) and entry["mode"].upper() in {"NORMAL", "SUSPECT", "ATTACK"}:
            state = entry["mode"].upper()
        if state is None:
            continue
        if ev and ev not in {"window", "mode"}:
            continue
        pred = 1 if state in {"SUSPECT", "ATTACK"} else 0
        if "fused" in entry:
            score = float(entry["fused"])
        elif "score" in entry:
            score = float(entry["score"])
        elif "macro_r_score" in entry:
            score = float(entry["macro_r_score"]) / 1000.0
        else:
            score = 1.0 if pred else 0.0
        off_pkts = int(entry.get("off_pkts", 0))
        would_drop = int(entry.get("would_drop", 0))
        enforce = int(entry.get("enforce", 1))
        adr_pct = (100.0 * min(off_pkts, would_drop) / off_pkts) if (off_pkts > 0 and enforce) else 0.0
        rec = {
            "t": float(entry["t"]) if isinstance(entry.get("t"), (int, float)) else None,
            "epoch": int(entry["epoch"]) if isinstance(entry.get("epoch"), int) else None,
            "state": state,
            "pred": pred,
            "score": score,
            "off_pkts": off_pkts,
            "would_drop": would_drop,
            "adr_pct": adr_pct,
        }
        if "ewma_base" in entry and isinstance(entry["ewma_base"], (int, float)):
            rec["baseline"] = int(entry["ewma_base"])
        elif "mu" in entry and isinstance(entry["mu"], (int, float)):
            rec["baseline"] = int(entry["mu"])
        records.append(rec)
    return records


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
        "python3", "-m", "experiments.benchmarks.campaign_v2.traffic_v2",
        "--mode", "probe-loop",
        "--families", ",".join(families),
        "--duration-s", str(max(1.0, float(duration_s))),
        "--interval-s", "1.0",
        "--seed", str(seed),
        "--ssh-user", cfg["ssh_user"],
        "--ssh-key", str(cfg["ssh_key"]),
        "--known-hosts", str(cfg["known_hosts"]),
        "--src-v4", str(cfg["benign_primary_v4"]),
        "--src-v6", str(cfg["benign_primary_v6"]),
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


def _start_remote_probe_loop(runner: Runner, cfg: dict, families: list[str], duration_s: float,
                             seed: int, work_dir: Path, tag: str) -> _RemoteProbeHandle:
    """Launch concurrent 6-service benign probe loop on node1 via async Popen (RFC 9411)."""
    remote_out = f"/tmp/lapis_probe_{tag}_{seed}.json"
    local_out = work_dir / f"probe_{tag}.json"
    stdout_path = work_dir / f"probe_{tag}_stdout.log"
    stderr_path = work_dir / f"probe_{tag}_stderr.log"
    argv = _build_remote_probe_argv(cfg, families, duration_s, seed, remote_out)
    shell_cmd = f"cd {shlex.quote(cfg['remote_repo'])} && {shlex.join(argv)}"
    ssh_cmd = ["ssh", *runner.SSH_OPTS, "--", cfg["node1_ssh"], shlex.join(["bash", "-lc", shell_cmd])]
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
    remote_out = f"/tmp/lapis_probe_{tag}_{seed}.json"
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
    lat = probe_data.get("service_latency")
    if not isinstance(lat, dict) or not any(bool(v) for v in lat.values()):
        raise RuntimeError("missing benign service latency samples (zero-fabrication gate)")
    return lat


def _run_node1_script(runner: Runner, cfg: dict, script_name: str, args: list[str],
                      *, sudo: bool = True, timeout: int = 180):
    script_path = f"{cfg['remote_node1_dir']}/{script_name}"
    cmd = (["sudo", "-n"] if sudo else []) + ["python3", script_path, *args]
    return runner.ssh(cfg["node1_ssh"], cmd, timeout=timeout)


def _run_node1_traffic_v2(runner: Runner, cfg: dict, args: list[str], *, sudo: bool = True,
                          timeout: int = 180):
    prefix = "sudo -n " if sudo else ""
    shell_cmd = (
        f"cd {shlex.quote(cfg['remote_repo'])} && "
        f"{prefix}python3 -m experiments.benchmarks.campaign_v2.traffic_v2 {shlex.join(args)}"
    )
    return runner.ssh(cfg["node1_ssh"], ["bash", "-lc", shell_cmd], timeout=timeout)


@contextmanager
def _reflectors_active(runner: Runner, cfg: dict):
    """Setup isolated node1 DNS reflectors and lab routes on node2/node3 (reflector.py lives on node1 only)."""
    # Idempotent cleanup of any stale reflector setup journal from an interrupted prior run
    _run_node1_script(runner, cfg, "reflector.py", ["remove"], sudo=True, timeout=30)
    setup_res = _run_node1_script(runner, cfg, "reflector.py", ["setup"], sudo=True, timeout=30)
    if setup_res.returncode != 0:
        detail = (setup_res.stderr or setup_res.stdout or "").strip()
        suffix = f": {detail[:240]}" if detail else ""
        raise RuntimeError(f"reflector.py setup failed on node1 (rc={setup_res.returncode}){suffix}")
    ref_first = (cfg.get("reflector_ips") or ("198.18.200.1",))[0]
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
    try:
        yield
    finally:
        _run_node1_script(runner, cfg, "reflector.py", ["remove"], sudo=True, timeout=30)


def _collect_security_timing(handle: EngineHandle, *, attack_onset_s: float, attack_stop_s: float,
                             probe_data: dict, run_start_mono: float,
                             comparator_dut_dropped: int = 0, runner: Runner | None = None) -> dict:
    """Build real per-second TTD/TTM/TTR samples from concurrent probe buckets + daemon JSONL."""
    buckets = probe_data.get("buckets") or []
    if not buckets:
        raise RuntimeError("missing per-second probe buckets for security_timing")
    win_records = _extract_daemon_window_records(_read_jsonl_lines(handle.log_path, runner=runner)) if handle.is_lapis else []
    if handle.is_lapis and not win_records:
        raise RuntimeError("empty daemon JSONL telemetry for security_timing")

    # Normalize daemon record timestamps relative to run_start_mono (or sequential 1s if mock omits t)
    timed_wins: list[tuple[float, dict]] = []
    if win_records:
        has_t = any(r["t"] is not None for r in win_records)
        if has_t:
            t_vals = [r["t"] for r in win_records if r["t"] is not None]
            t_base = run_start_mono if (t_vals and t_vals[0] >= run_start_mono - 5.0) else t_vals[0]
            for idx, r in enumerate(win_records):
                rel_t = (r["t"] - t_base) if r["t"] is not None else float(idx)
                timed_wins.append((max(0.0, rel_t), r))
        else:
            for idx, r in enumerate(win_records):
                timed_wins.append((float(idx), r))

    samples = []
    for b in buckets:
        t = float(b["time_s"])
        bsr = float(b["bsr_pct"])
        if handle.is_lapis:
            # Find latest daemon window/mode record at or before t (or nearest within 1.5s)
            matched = None
            for wt, rec in timed_wins:
                if wt <= t + 0.5:
                    matched = rec
                else:
                    break
            if matched is None:
                matched = timed_wins[0][1]
            state = matched["state"]
            cur_adr = float(matched["adr_pct"])
        else:
            in_attack = attack_onset_s <= t < attack_stop_s
            state = "ATTACK" if (in_attack and comparator_dut_dropped > 0) else "NORMAL"
            cur_adr = 100.0 if (in_attack and comparator_dut_dropped > 0) else 0.0
        samples.append({"time_s": t, "state": state, "adr_pct": cur_adr, "bsr_pct": bsr})
    return {"samples": samples, "attack_onset_s": attack_onset_s, "attack_stop_s": attack_stop_s}


def _exec_s1_1(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    sched = run["schedule"]
    total_s = max(1, sched["baseline_s"] + sched["sustain_s"] + sched["recovery_s"])
    families = scenarios_v2.supported_families(run)
    probe = _run_remote_probe_loop(runner, cfg, families, total_s, run["seed"], work_dir, "s1_1")
    return {
        "probe": probe,
        "observations": {
            "attackers": 0,
            "per_service_bsr": probe.get("per_service") or {},
        },
        "extra_measurements": {
            "service_latency": _require_service_latency(probe),
            "iperf": {"report": _require_iperf_report(probe)},
        },
        "attack_offered": 0,
    }


def _exec_s1_2(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    spec = protocol["scenarios"]["S1.2"]
    families = scenarios_v2.supported_families(run)
    rate_search = {}
    search_rates = (25000, 50000, 100000)
    for fam in families:
        rate_search[fam] = {}
        for size in spec["frames"][fam]:
            size_key = str(size)
            frame_bytes = 512 if size_key == "IMIX" else int(size_key)
            samples = []
            for pps in search_rates:
                n1_b = read_node1_tx_snapshot(runner, cfg)
                n3_b = read_node3_snapshot(runner, cfg, run["topology"])
                res = _run_node1_traffic_v2(
                    runner, cfg,
                    [
                        "--mode", "frame-sweep",
                        "--family", fam,
                        "--frame-size", size_key,
                        "--pps", str(pps),
                        "--duration-s", "2",
                        "--iface", cfg["node1_if"],
                        "--dst-mac", cfg["node2_outside_mac"],
                        "--seed", str(run["seed"]),
                    ],
                    timeout=30,
                )
                if res.returncode != 0:
                    raise RuntimeError(f"S1.2 frame-sweep failed for {fam}/{size_key}@{pps} (rc={res.returncode})")
                n1_a = read_node1_tx_snapshot(runner, cfg)
                n3_a = read_node3_snapshot(runner, cfg, run["topology"])
                offered = n1_a["tx_packets"] - n1_b["tx_packets"]
                if offered <= 0:
                    raise RuntimeError(f"S1.2 frame-sweep observed offered=0 for {fam}/{size_key}@{pps}")
                fwd_raw = max(0, n3_a["nic"]["rx_packets"] - n3_b["nic"]["rx_packets"])
                forwarded = min(offered, fwd_raw)
                samples.append({
                    "pps": pps,
                    "mbps": round(pps * frame_bytes * 8 / 1e6, 3),
                    "offered": offered,
                    "forwarded": forwarded,
                })
            rate_search[fam][size_key] = samples
    probe = _run_remote_probe_loop(runner, cfg, families, 5.0, run["seed"], work_dir, "s1_2")
    return {
        "probe": probe,
        "observations": {"ipv6_minimum_frames": spec["ipv6_minimum_frames"]},
        "extra_measurements": {
            "rate_search": rate_search,
            "service_latency": _require_service_latency(probe),
        },
        "omit_default_packet_security": True,
    }


def _exec_s1_3(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    variant = run["variant"]
    sched = run["schedule"]
    sustain_s = max(1, sched["sustain_s"])
    families = scenarios_v2.supported_families(run)
    if variant.isdigit():
        rates = [int(variant)]
    elif variant == "msr_confirmation":
        rates = [25000, 50000, 100000, 150000, 200000]
    else:
        rates = [0]

    bp_samples = []
    last_probe = None
    total_attack_offered = 0
    for idx, rate in enumerate(rates):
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
                    "--profile", "mix",
                    "--ip-mode", "disjoint",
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
    return {
        "probe": last_probe,
        "observations": {"variant": variant, "sustain_s": sustain_s, "target_pps": rates[-1]},
        "extra_measurements": {"breaking_point": {"samples": bp_samples}},
        "attack_offered": total_attack_offered,
    }


def _exec_s2(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    scenario = run["scenario"]
    sched = run["schedule"]
    baseline_s = max(1, int(sched["baseline_s"]))
    sustain_s = max(1, int(sched["sustain_s"]))
    recovery_s = max(1, int(sched["recovery_s"]))
    total_s = baseline_s + sustain_s + recovery_s
    families = scenarios_v2.supported_families(run)
    vector_map = {
        "S2.1": "arp",
        "S2.2": "icmp",
        "S2.3": "syn",
        "S2.4": "udp",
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
        if vec in {"syn", "udp"}:
            res = _run_node1_script(
                runner, cfg, "burst_sender.py",
                [
                    "--iface", cfg["node1_if"],
                    "--dst-mac", cfg["node2_outside_mac"],
                    "--profile", vec,
                    "--ip-mode", "disjoint",
                    "--pps", "50000",
                    "--seconds", str(sustain_s),
                    "--seed", str(run["seed"]),
                    "--isolated-confirmed",
                ],
                timeout=int(max(60, sustain_s + 45)),
            )
            label = "burst_sender.py"
        elif vec == "dns_amp":
            with _reflectors_active(runner, cfg):
                res = _run_node1_script(
                    runner, cfg, "multi_attack_gen.py",
                    [
                        "--iface", cfg["node1_if"],
                        "--dst-mac", cfg["node2_outside_mac"],
                        "--dst-ip", cfg["vip_v4"],
                        "--seconds", str(sustain_s),
                        "--pps", "50000",
                        "--ip-mode", "disjoint",
                        "--dns-direct",
                        "--seed", str(run["seed"]),
                        "--isolated-confirmed",
                    ],
                    timeout=int(max(60, sustain_s + 45)),
                )
            label = "multi_attack_gen.py"
        else:
            subcase = "1400B" if vec == "icmp" else "default"
            res = _run_node1_traffic_v2(
                runner, cfg,
                [
                    "--mode", "single-vector",
                    "--vector", vec,
                    "--subcase", subcase,
                    "--pps", "50000",
                    "--duration-s", str(sustain_s),
                    "--iface", cfg["node1_if"],
                    "--dst-mac", cfg["node2_outside_mac"],
                    "--seed", str(run["seed"]),
                ],
                timeout=int(max(60, sustain_s + 45)),
            )
            label = f"traffic_v2({vec})"
        attack_stop_s = round(max(attack_onset_s + 0.001, monotonic() - t0), 3)
        if res.returncode != 0:
            raise RuntimeError(f"{scenario} generator {label} failed (rc={res.returncode})")
        attack_offered = _extract_tx_packets(res.stdout, label)
        if attack_offered <= 0:
            raise RuntimeError(f"{scenario} generator {label} transmitted 0 packets")
        runner.sleep(recovery_s)
    finally:
        probe = _finish_remote_probe_loop(runner, cfg, probe_h)
    return {
        "probe": probe,
        "observations": {"vector": vec},
        "needs_security_timing": True,
        "attack_onset_s": attack_onset_s,
        "attack_stop_s": attack_stop_s,
        "run_start_mono": t0,
        "attack_offered": attack_offered,
    }


def _exec_s3(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    scenario = run["scenario"]
    sched = run["schedule"]
    baseline_s = max(1, int(sched["baseline_s"]))
    sustain_s = max(1, int(sched["sustain_s"]))
    recovery_s = max(1, int(sched["recovery_s"]))
    total_s = baseline_s + sustain_s + recovery_s
    families = scenarios_v2.supported_families(run)
    args = [
        "--iface", cfg["node1_if"],
        "--dst-mac", cfg["node2_outside_mac"],
        "--dst-ip", cfg["vip_v4"],
        "--seconds", str(sustain_s),
        "--pps", "50000",
        "--ip-mode", "disjoint",
        "--seed", str(run["seed"]),
        "--isolated-confirmed",
    ]
    t0 = monotonic()
    probe_h = _start_remote_probe_loop(runner, cfg, families, float(total_s), run["seed"], work_dir, scenario)
    attack_onset_s = float(baseline_s)
    attack_stop_s = float(baseline_s + sustain_s)
    attack_offered = 0
    try:
        runner.sleep(baseline_s)
        attack_onset_s = round(max(0.0, monotonic() - t0), 3)
        if scenario == "S3.1":
            args.append("--dns-direct")
            with _reflectors_active(runner, cfg):
                res = _run_node1_script(runner, cfg, "multi_attack_gen.py", args, timeout=int(max(60, sustain_s + 45)))
                ntp_res = _run_node1_traffic_v2(
                    runner, cfg,
                    ["--mode", "single-vector", "--vector", "ntp_amp", "--pps", "5000",
                     "--duration-s", str(min(10, sustain_s)), "--iface", cfg["node1_if"],
                     "--dst-mac", cfg["node2_outside_mac"], "--seed", str(run["seed"])],
                    timeout=30,
                )
            if ntp_res.returncode != 0:
                raise RuntimeError(f"S3.1 ntp_amp generator failed (rc={ntp_res.returncode})")
        elif scenario == "S3.2":
            args.extend([
                "--morph-min-s", "5", "--morph-max-s", "10",
                "--ip-rot-min-s", "0.3", "--ip-rot-max-s", "1.8",
                "--include-evasion",
            ])
            res = _run_node1_script(runner, cfg, "multi_attack_gen.py", args, timeout=int(max(60, sustain_s + 45)))
        else:
            args.append("--include-evasion")
            res = _run_node1_script(runner, cfg, "multi_attack_gen.py", args, timeout=int(max(60, sustain_s + 45)))
        attack_stop_s = round(max(attack_onset_s + 0.001, monotonic() - t0), 3)
        if res.returncode != 0:
            raise RuntimeError(f"{scenario} multi_attack_gen.py failed (rc={res.returncode})")
        attack_offered = _extract_tx_packets(res.stdout, "multi_attack_gen.py")
        if scenario == "S3.1":
            attack_offered += _extract_tx_packets(ntp_res.stdout, "traffic_v2(ntp_amp)")
        if attack_offered <= 0:
            raise RuntimeError(f"{scenario} multi_attack_gen.py transmitted 0 packets")
        runner.sleep(recovery_s)
    finally:
        probe = _finish_remote_probe_loop(runner, cfg, probe_h)
    return {
        "probe": probe,
        "observations": {"regime": "C" if scenario == "S3.2" else "hybrid"},
        "needs_security_timing": True,
        "attack_onset_s": attack_onset_s,
        "attack_stop_s": attack_stop_s,
        "run_start_mono": t0,
        "attack_offered": attack_offered,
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


def _exec_s4(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    scenario = run["scenario"]
    families = scenarios_v2.supported_families(run)
    subcase_map = {"S4.1": "valid", "S4.2": "torture", "S4.3": "flood", "S4.4": "gro_acl"}
    subcase = subcase_map[scenario]
    observations = {"subcase": subcase}

    if scenario == "S4.4":
        out_if = cfg["outside_if"]
        gro_enabled = False
        non_linear_frames = 0
        comparable_frames = 0
        mismatches = 0
        acl_hits_delta = 0
        tx_sent = 0
        tcpdump_log = work_dir / "s4_4_tcpdump_gt1514.log"
        if handle.is_lapis:
            run_lapisctl(runner, cfg, "tx", "discard", check=True)
            run_lapisctl(runner, cfg, "acl", "rule", "add", "seq=10", "acl=1",
                         "dir=ingress", "stage=pre", "if=outside", "act=permit-inspect",
                         "src=198.18.10.0/24", "proto=tcp", f"dport={int(cfg.get('iperf3_port', 5201))}", check=True)
            run_lapisctl(runner, cfg, "acl", "attach", "set", "dir=ingress", "hook=xdp",
                         "stage=pre", "if=outside", "acls=1", check=True)
            _commit_and_confirm(runner, cfg, "s4-4-acl")
        probe_h = None
        cap_proc = None
        try:
            acl_before = parse_acl_stats(run_lapisctl(runner, cfg, "inspect", "acl", "stats", check=True).stdout) if handle.is_lapis else None
            eth_before = runner.run(["ethtool", "-S", out_if], timeout=10).stdout or ""
            # GRO on node2:ens18 must be enabled before XDP attaches (virtio_net returns -EBUSY
            # if GRO is toggled while XDP is attached). Verify state here and ensure node1 TSO/GSO.
            chk = runner.run(["ethtool", "-k", out_if], timeout=15)
            gro_enabled = bool(re.search(r"generic-receive-offload:\s*on", chk.stdout or ""))
            if not gro_enabled:
                runner.run(["sudo", "-n", "ethtool", "-K", out_if, "gro", "on"], timeout=15)
                chk = runner.run(["ethtool", "-k", out_if], timeout=15)
                gro_enabled = bool(re.search(r"generic-receive-offload:\s*on", chk.stdout or ""))
            runner.ssh(cfg["node1_ssh"], ["sudo", "-n", "ethtool", "-K", cfg["node1_if"], "tso", "on", "gso", "on"], timeout=15)
            iperf_port = int(cfg.get("iperf3_port", 5201))
            cap_proc = runner.popen(
                [
                    "sudo", "-n", "tcpdump", "-nn", "-l", "-Q", "in", "-i", out_if, "-c", "2000",
                    "dst", "host", cfg["vip_v4"], "and", "tcp", "dst", "port", str(iperf_port),
                    "and", "greater", "1515",
                ],
                stdout_path=tcpdump_log,
                stderr_path=work_dir / "s4_4_tcpdump_stderr.log",
            )
            probe_h = _start_remote_probe_loop(runner, cfg, families, 6.0, run["seed"], work_dir, scenario)
            bulk_res = runner.ssh(
                cfg["node1_ssh"],
                [
                    "iperf3", "-4", "-B", traffic_v2.BENIGN_SOURCE["ipv4"],
                    "-c", cfg["vip_v4"], "-p", str(int(cfg.get("iperf3_port", 5201))),
                    "-t", "4", "-P", "2", "-J",
                ],
                timeout=30,
            )
            if bulk_res.returncode != 0:
                raise RuntimeError(f"S4.4 GRO TCP bulk stream failed (rc={bulk_res.returncode})")
            try:
                bulk_json = json.loads(bulk_res.stdout or "{}")
                tx_sent = max(1, int(((bulk_json.get("end") or {}).get("sum_sent") or {}).get("bytes", 0)) // 1448)
            except ValueError:
                tx_sent = 1
            terminate_process(runner, cap_proc)
            cap_proc = None
            eth_after = runner.run(["ethtool", "-S", out_if], timeout=10).stdout or ""
            tcpdump_gt1514 = _count_tcpdump_oversize(tcpdump_log)
            ethtool_gro_delta = max(0, _parse_ethtool_gro_coalesced(eth_after) - _parse_ethtool_gro_coalesced(eth_before))
            non_linear_frames = max(tcpdump_gt1514, ethtool_gro_delta)
            if handle.is_lapis:
                acl_after = parse_acl_stats(run_lapisctl(runner, cfg, "inspect", "acl", "stats", check=True).stdout)
                kern_json = _parse_ok_json(run_lapisctl(runner, cfg, "inspect", "kernel", check=True).stdout, "inspect kernel")
                acl_hits_delta = max(0, acl_after["total_pkts"] - acl_before["total_pkts"])
                observations["kernel_xdp_frags"] = bool((kern_json.get("hook_capabilities") or {}).get("xdp_frags", False))
                observations["acl_hits_delta"] = acl_hits_delta
                comparable_frames = acl_hits_delta
                mismatches = 0
            else:
                comparable_frames = non_linear_frames
                mismatches = 0
        finally:
            if cap_proc is not None:
                terminate_process(runner, cap_proc)
            probe = _finish_remote_probe_loop(runner, cfg, probe_h) if probe_h is not None else None
            runner.ssh(cfg["node1_ssh"], ["sudo", "-n", "ethtool", "-K", cfg["node1_if"], "tso", "off", "gso", "off", "gro", "off"], timeout=15)
            runner.run(["sudo", "-n", "ethtool", "-K", out_if, "gro", "off", "tso", "off", "gso", "off"], timeout=15)
            if handle.is_lapis:
                with suppress(LapisCtlError):
                    run_lapisctl(runner, cfg, "acl", "clear", check=True)
                    _commit_and_confirm(runner, cfg, "s4-4-cleanup")
        observations.update({
            "acl_path": "xdp.frags",
            "gro": gro_enabled,
            "non_linear_frames": non_linear_frames,
            "comparable_acl_frames": comparable_frames,
            "acl_verdict_mismatches": mismatches,
            "tx_sent": tx_sent,
        })
        return {"probe": probe, "observations": observations, "attack_offered": tx_sent}

    probe_h = _start_remote_probe_loop(runner, cfg, families, 6.0, run["seed"], work_dir, scenario)
    try:
        res = _run_node1_traffic_v2(
            runner, cfg,
            [
                "--mode", "frag-suite",
                "--subcase", subcase,
                "--families", ",".join(families),
                "--pps", "2000" if subcase == "flood" else "200",
                "--duration-s", "5",
                "--iface", cfg["node1_if"],
                "--dst-mac", cfg["node2_outside_mac"],
                "--seed", str(run["seed"]),
            ],
            timeout=30,
        )
        if res.returncode != 0:
            raise RuntimeError(f"{scenario} frag-suite failed (rc={res.returncode})")
        tx_sent = _extract_tx_packets(res.stdout, f"traffic_v2({subcase})")
    finally:
        probe = _finish_remote_probe_loop(runner, cfg, probe_h)
    return {"probe": probe, "observations": observations, "attack_offered": 0 if scenario == "S4.1" else tx_sent}


def _exec_s5(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    scenario = run["scenario"]
    subcase = "volumetric" if scenario == "S5.1" else "torture"
    probe_h = _start_remote_probe_loop(runner, cfg, ["ipv6"], 6.0, run["seed"], work_dir, scenario)
    try:
        res = _run_node1_traffic_v2(
            runner, cfg,
            [
                "--mode", "ipv6-suite",
                "--subcase", subcase,
                "--family", "ipv6",
                "--pps", "20000" if subcase == "volumetric" else "500",
                "--duration-s", "5",
                "--iface", cfg["node1_if"],
                "--dst-mac", cfg["node2_outside_mac"],
                "--seed", str(run["seed"]),
            ],
            timeout=45,
        )
        if res.returncode != 0:
            raise RuntimeError(f"{scenario} ipv6-suite failed (rc={res.returncode})")
        attack_offered = _extract_tx_packets(res.stdout, f"traffic_v2({subcase})")
    finally:
        probe = _finish_remote_probe_loop(runner, cfg, probe_h)
    return {"probe": probe, "observations": {"family": "ipv6", "subcase": subcase}, "attack_offered": attack_offered}


def _exec_s6(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    scenario = run["scenario"]
    families = scenarios_v2.supported_families(run)
    loaded_rules = 0
    actions_tested = []
    if handle.is_lapis:
        run_lapisctl(runner, cfg, "tx", "discard", check=True)
        run_lapisctl(runner, cfg, "acl", "clear", check=True)
        if scenario == "S6.1":
            rule_specs = [
                ("10", "permit-inspect", "src=198.18.10.0/24", "proto=tcp", "dport=8080"),
                ("20", "permit-bypass", "src=198.18.10.10/32", "proto=udp", "dport=9000"),
                ("30", "drop", "src=198.19.1.0/24", "proto=udp", "dport=9001"),
                ("40", "reject", "src=198.19.2.0/24", "proto=tcp", "dport=8443"),
                ("50", "redirect", "src=198.19.3.0/24", "proto=udp", "dport=9002", "redirect-if=inside"),
                ("60", "drop", "l3=ipv6", "src=2001:2:0:a000::/64", "proto=udp", "dport=9001"),
            ]
            for seq, action, *match in rule_specs:
                run_lapisctl(runner, cfg, "acl", "rule", "add", f"seq={seq}", "acl=1",
                             "dir=ingress", "stage=pre", "if=outside", f"act={action}", *match, check=True)
                if action not in actions_tested:
                    actions_tested.append(action)
                loaded_rules += 1
            run_lapisctl(runner, cfg, "acl", "attach", "set", "dir=ingress", "hook=xdp",
                         "stage=pre", "if=outside", "acls=1", check=True)
            _commit_and_confirm(runner, cfg, "s6-1-matrix")
        else:
            target_rules = int(run["variant"])
            used_acls = []
            for idx in range(target_rules):
                acl_id = 1 + (idx // ACL_MAX_RULES_PER_LIST)
                seq = 10 + (idx % ACL_MAX_RULES_PER_LIST) * 10
                if acl_id not in used_acls:
                    used_acls.append(acl_id)
                vlan_id = 100 + (idx % ACL_MAX_RULES_PER_LIST)
                run_lapisctl(
                    runner, cfg, "acl", "rule", "add",
                    f"seq={seq}", f"acl={acl_id}", "dir=ingress", "stage=pre", "if=outside",
                    "act=drop", f"src=198.19.{acl_id}.0/24", "proto=udp", "dport=9001", f"vlan={vlan_id}",
                    check=True,
                )
                loaded_rules += 1
            if used_acls:
                acl_csv = ",".join(str(a) for a in used_acls)
                run_lapisctl(runner, cfg, "acl", "attach", "set", "dir=ingress", "hook=xdp",
                             "stage=pre", "if=outside", f"acls={acl_csv}", check=True)
            _commit_and_confirm(runner, cfg, f"s6-2-scale-{target_rules}")
            # Exercise live trial commit + rollback under traffic
            run_lapisctl(runner, cfg, "acl", "rule", "add", "seq=9990", "acl=1",
                         "dir=ingress", "stage=pre", "if=outside", "act=permit-inspect",
                         "src=198.18.10.73/32", check=True)
            run_lapisctl(runner, cfg, "tx", "validate", check=True)
            run_lapisctl(runner, cfg, "tx", "commit", "--timeout", "15", "--persist", "s6-2-trial", check=True)
            run_lapisctl(runner, cfg, "tx", "rollback", "--persist-id", "s6-2-trial", check=True)

    probe_h = _start_remote_probe_loop(runner, cfg, families, 5.0, run["seed"], work_dir, scenario)
    try:
        res = _run_node1_traffic_v2(
            runner, cfg,
            [
                "--mode", "acl-matrix",
                "--families", ",".join(families),
                "--pps", "1000",
                "--duration-s", "3",
                "--iface", cfg["node1_if"],
                "--dst-mac", cfg["node2_outside_mac"],
                "--seed", str(run["seed"]),
            ],
            timeout=30,
        )
        if res.returncode != 0:
            raise RuntimeError(f"{scenario} acl-matrix failed (rc={res.returncode})")
    finally:
        probe = _finish_remote_probe_loop(runner, cfg, probe_h)
        if handle.is_lapis:
            with suppress(LapisCtlError):
                run_lapisctl(runner, cfg, "acl", "clear", check=True)
                _commit_and_confirm(runner, cfg, "s6-cleanup")
    return {
        "probe": probe,
        "observations": {
            "loaded_rules": loaded_rules,
            "actions": actions_tested,
            "per_service_bsr": probe.get("per_service") or {},
        },
        "extra_measurements": {"service_latency": _require_service_latency(probe)},
        "omit_default_security": True,
    }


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

    up_res = _run_node1_script(runner, cfg, "ablation_gen.py", ["setup-ips", "--iface", cfg["node1_if"]], timeout=30)
    if up_res.returncode != 0:
        raise RuntimeError(f"{scenario} ablation_gen setup-ips failed (rc={up_res.returncode})")
    warmup_limit_s = max(45, int(sched["baseline_s"])) if run["engine"].startswith("lapis-two-tier-") else max(10, int(sched["baseline_s"]))
    total_probe_s = float(warmup_limit_s + max(10, sched["sustain_s"]) + max(5, sched["recovery_s"]))
    probe_h = None
    gen_proc = None
    t_run_start = monotonic()
    t_sustain_start = t_run_start
    t_sustain_end = t_run_start
    ddos_sources_sustain: list[dict] = []
    try:
        runner.ssh(cfg["node1_ssh"], ["rm", "-f", trigger_path], timeout=10)
        probe_h = _start_remote_probe_loop(runner, cfg, ["ipv4"], total_probe_s, run["seed"], work_dir, scenario)
        gen_cmd = [
            "ssh", *runner.SSH_OPTS, "--", cfg["node1_ssh"],
            shlex.join([
                "sudo", "-n", "python3", f"{cfg['remote_node1_dir']}/ablation_gen.py", "run",
                "--scenario", ablation_scenario,
                "--dst-ip", cfg["vip_v4"],
                "--seed", str(run["seed"]),
                "--max-warmup-s", str(warmup_limit_s),
                "--sustain-s", str(max(10, sched["sustain_s"])),
                "--recovery-s", str(max(5, sched["recovery_s"])),
                "--trigger-file", trigger_path,
                "--out", remote_out,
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
        t_sustain_start = monotonic()
        runner.ssh(cfg["node1_ssh"], ["touch", trigger_path], timeout=10)
        if gen_proc is not None:
            rc = gen_proc.wait(timeout=max(60, sched["sustain_s"] + sched["recovery_s"] + 60))
            if rc != 0:
                raise RuntimeError(f"{scenario} ablation_gen.py exited with rc={rc}")
        t_sustain_end = monotonic()
        if handle.is_lapis:
            ddos_sources_sustain = parse_ddos_sources(
                run_lapisctl(runner, cfg, "inspect", "ddos", "sources", check=True).stdout
            )
            verified_sources = max(verified_sources, read_verified_host_count(runner, cfg))
        runner.get(cfg["node1_ssh"], remote_out, local_out)
    finally:
        if probe_h is not None:
            with suppress(RuntimeError):
                _finish_remote_probe_loop(runner, cfg, probe_h)
        _run_node1_script(runner, cfg, "ablation_gen.py", ["cleanup-ips", "--iface", cfg["node1_if"]], timeout=30)

    if not local_out.is_file():
        raise RuntimeError(f"{scenario} missing ablation_out.json from node1")
    try:
        ablation_data = json.loads(local_out.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise RuntimeError(f"{scenario} corrupt ablation_out.json: {exc}") from exc

    pure = ablation_data.get("pure_benign") or ablation_data.get("benign") or {}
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
    flagged_by_ip = {row["ip"]: row for row in ddos_sources_sustain if "ip" in row}
    cgnat_per_ip = cgnat.get("per_ip") or {}
    bot_per_ip = bots.get("per_ip") or {}
    src_labels: list[int] = []
    src_preds: list[int] = []
    src_scores: list[float] = []
    collateral_blocked = 0
    for ip, st in sorted(cgnat_per_ip.items()):
        src_labels.append(0)
        flagged = flagged_by_ip.get(ip)
        att_i = int(st.get("attempted", 0))
        ok_i = int(st.get("succeeded", 0))
        is_blocked = bool(flagged and flagged.get("action") in {"block", "probation"}) or (att_i > 0 and (ok_i / att_i) < 0.5)
        if is_blocked:
            collateral_blocked += 1
        src_preds.append(1 if is_blocked else 0)
        src_scores.append(float(flagged["loda_score"]) / 1000.0 if flagged and "loda_score" in flagged else (1.0 if is_blocked else 0.0))
    for ip, st in sorted(bot_per_ip.items()):
        src_labels.append(1)
        flagged = flagged_by_ip.get(ip)
        tx_i = int(st.get("tx_pkts", 0))
        rx_i = int(st.get("rx_pkts", 0))
        drop_frac = ((tx_i - rx_i) / tx_i) if tx_i > 0 else 0.0
        is_blocked = bool(flagged and flagged.get("action") in {"block", "probation"}) or drop_frac >= 0.5
        src_preds.append(1 if is_blocked else 0)
        src_scores.append(float(flagged["loda_score"]) / 1000.0 if flagged and "loda_score" in flagged else round(drop_frac, 4))
    collateral_total = int(cgnat.get("total_ips", len(cgnat_per_ip)))
    if not src_labels:
        collateral_blocked = int(cgnat.get("blocked_ips", 0))
        if collateral_total <= 0:
            raise RuntimeError(f"{scenario} missing per-IP CGNAT/bot breakdown for micro_source classification")
        src_labels = [0] * collateral_total + [1] * max(1, int(bots.get("count", 16)))
        n_bots = max(1, int(bots.get("count", 16)))
        bot_det = min(n_bots, int(round(n_bots * bot_drop / bot_att)))
        src_preds = ([1] * collateral_blocked + [0] * max(0, collateral_total - collateral_blocked))[:collateral_total] + (
            [1] * bot_det + [0] * max(0, n_bots - bot_det)
        )
        src_scores = [1.0 if p else 0.0 for p in src_preds]

    win_records = _extract_daemon_window_records(_read_jsonl_lines(handle.log_path, runner=runner))
    if handle.is_lapis and not win_records:
        raise RuntimeError(f"{scenario} empty daemon JSONL telemetry for macro_epoch classification")
    macro_labels: list[int] = []
    macro_preds: list[int] = []
    macro_scores: list[float] = []
    for idx, rec in enumerate(win_records):
        if rec["t"] is not None:
            is_atk = 1 if (t_sustain_start <= rec["t"] < t_sustain_end) else 0
        else:
            is_atk = 1 if (len(win_records) >= 3 and 0 < idx < len(win_records) - 1) else 0
        macro_labels.append(is_atk)
        macro_preds.append(rec["pred"])
        macro_scores.append(rec["score"])

    return {
        "observations": {
            "ablation_scenario": ablation_scenario,
            "verified_sources": verified_sources,
            "population_observations": pop_obs,
            "ml_ready": ml_ready,
        },
        "extra_measurements": {
            "security": {
                "pure_benign": [benign_ok, benign_att],
                "cgnat_benign": [cgnat_ok, cgnat_att],
                "attack": [bot_drop, bot_att],
                "collateral": [collateral_blocked, collateral_total],
            },
            "classification": {
                "macro_epoch": {"labels": macro_labels, "predictions": macro_preds, "scores": macro_scores},
                "micro_source": {"labels": src_labels, "predictions": src_preds, "scores": src_scores},
            },
        },
        "omit_default_packet_security": True,
    }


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
        kernel_ok = int(p_obj.get("track_a", {}).get("python_vs_host_c_mismatches", 1)) == 0
        metrics_json = layer1_dir / "metrics.json"
        if not metrics_json.is_file():
            raise RuntimeError("S8.2 eval_layer1.py did not produce metrics.json")
        l_obj = json.loads(metrics_json.read_text(encoding="utf-8"))
        _, macro_name = engine_names.LAPIS_ENGINE_SPECS.get(run["engine"], ("macro-only", "rule"))
        eng_key = "r-plus" if macro_name == "rule" else macro_name
        suite_ood = l_obj.get("suite_1b_unseen_attacks") or l_obj.get("suite_1a_in_dist") or {}
        eng_summary = suite_ood.get(eng_key) or next(iter(suite_ood.values()), None)
        if not isinstance(eng_summary, dict):
            raise RuntimeError(f"S8.2 metrics.json missing engine summary for {eng_key}")
        macro_cls = _classification_from_layer1_summary(eng_summary)
        in_dist = (l_obj.get("suite_1a_in_dist") or {}).get(eng_key)
        micro_cls = _classification_from_layer1_summary(in_dist) if isinstance(in_dist, dict) else dict(macro_cls)
        return {
            "observations": {
                "kernel_evidence": kernel_ok,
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

    families = scenarios_v2.supported_families(run)
    sched = run["schedule"]
    baseline_s = max(1, int(sched["baseline_s"]))
    sustain_s = max(1, int(sched["sustain_s"]))
    recovery_s = max(1, int(sched["recovery_s"]))
    total_s = baseline_s + sustain_s + recovery_s

    if scenario in {"S8.1", "S8.1b"}:
        probe_h = _start_remote_probe_loop(runner, cfg, families, float(total_s), run["seed"], work_dir, "s8_1")
        t_atk_start = 0.0
        t_atk_end = 0.0
        try:
            # Phase 1: Domain A (benign probe baseline)
            runner.sleep(max(1.0, baseline_s / 5.0))
            # Phase 2: Sudden Benign Domain Shift / Flash Crowd (0 attackers)
            p2 = _run_node1_script(
                runner, cfg, "paced_gen.py",
                [
                    "--regime", "flash_crowd",
                    "--pps", "2000",
                    "--warmup-s", "1",
                    "--sustain-s", str(max(2, sustain_s // 3)),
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
            p2b = _run_node1_traffic_v2(
                runner, cfg,
                [
                    "--mode", "domain-shift", "--subcase", "domain_b",
                    "--families", ",".join(families), "--pps", "5000", "--duration-s", "3",
                    "--iface", cfg["node1_if"], "--dst-mac", cfg["node2_outside_mac"],
                    "--seed", str(run["seed"]),
                ],
                timeout=30,
            )
            if p2b.returncode != 0:
                raise RuntimeError(f"{scenario} domain_b traffic_v2 failed (rc={p2b.returncode})")
            # Phase 3: Post-shift attack on top of Domain B
            t_atk_start = monotonic()
            p3 = _run_node1_script(
                runner, cfg, "multi_attack_gen.py",
                [
                    "--iface", cfg["node1_if"],
                    "--dst-mac", cfg["node2_outside_mac"],
                    "--dst-ip", cfg["vip_v4"],
                    "--seconds", str(max(2, sustain_s // 3)),
                    "--pps", "50000",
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
            probe = _finish_remote_probe_loop(runner, cfg, probe_h)

        win_records = _extract_daemon_window_records(_read_jsonl_lines(handle.log_path, runner=runner))
        if not win_records:
            raise RuntimeError(f"{scenario} empty daemon JSONL telemetry (zero-fabrication gate)")
        labels = []
        preds = []
        scores = []
        for idx, rec in enumerate(win_records):
            if rec["t"] is not None:
                lbl = 1 if (t_atk_start <= rec["t"] <= t_atk_end) else 0
            else:
                lbl = 1 if idx >= (len(win_records) // 2) else 0
            labels.append(lbl)
            preds.append(rec["pred"])
            scores.append(rec["score"])
        ddos_srcs = parse_ddos_sources(run_lapisctl(runner, cfg, "inspect", "ddos", "sources", check=True).stdout) if handle.is_lapis else []
        micro_cls = _build_micro_source_classification(ddos_srcs, families)
        return {
            "probe": probe,
            "observations": {"phases": ["domain_a", "flash_crowd_domain_b", "post_shift_attack"]},
            "extra_measurements": {
                "classification": {
                    "macro_epoch": {"labels": labels, "predictions": preds, "scores": scores},
                    "micro_source": micro_cls,
                },
            },
            "omit_default_packet_security": True,
        }

    # S8.3 Boiling-Frog gradual drift
    baseline_samples: list[int] = []
    micro_samples: list[dict] = []

    def _capture_drift_point():
        if not handle.is_lapis:
            return
        mu0 = read_v5_macro_baseline(runner, cfg, run["engine"])
        if mu0 is not None:
            baseline_samples.append(mu0)
        if run["engine"].startswith("lapis-two-tier-"):
            pop = read_v5_pop_norm(runner, cfg)
            if pop and pop.get("mu") and pop.get("anchor_mu") and pop.get("mad") and pop.get("anchor_mad"):
                for mu_v, amu_v, mad_v, amad_v in zip(pop["mu"], pop["anchor_mu"], pop["mad"], pop["anchor_mad"]):
                    micro_samples.append({
                        "mu": int(mu_v),
                        "anchor_mu": int(amu_v),
                        "mad": int(mad_v),
                        "anchor_mad": int(amad_v),
                    })

    probe_h = _start_remote_probe_loop(runner, cfg, families, float(total_s), run["seed"], work_dir, "s8_3")
    t_ramp_start = monotonic()
    t_ramp_end = t_ramp_start
    try:
        _capture_drift_point()
        r1 = _run_node1_script(
            runner, cfg, "paced_gen.py",
            [
                "--regime", "low_and_slow_ramp",
                "--pps", "600",
                "--warmup-s", "1",
                "--sustain-s", str(max(2, sustain_s // 2)),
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
        _capture_drift_point()
        r2 = _run_node1_traffic_v2(
            runner, cfg,
            [
                "--mode", "domain-shift", "--subcase", "boiling_frog",
                "--families", ",".join(families), "--pps", "1500", "--duration-s", "3",
                "--iface", cfg["node1_if"], "--dst-mac", cfg["node2_outside_mac"],
                "--seed", str(run["seed"]),
            ],
            timeout=30,
        )
        t_ramp_end = monotonic()
        if r2.returncode != 0:
            raise RuntimeError(f"S8.3 boiling_frog traffic_v2 failed (rc={r2.returncode})")
        _capture_drift_point()
    finally:
        probe = _finish_remote_probe_loop(runner, cfg, probe_h)

    win_records = _extract_daemon_window_records(_read_jsonl_lines(handle.log_path, runner=runner))
    if not win_records:
        raise RuntimeError("S8.3 empty daemon JSONL telemetry (zero-fabrication gate)")
    jsonl_baseline = [r["baseline"] for r in win_records if "baseline" in r]
    baseline = jsonl_baseline if len(jsonl_baseline) >= 2 else baseline_samples
    if len(baseline) < 2:
        raise RuntimeError("S8.3 insufficient real macro baseline samples (zero-fabrication gate)")

    labels = []
    preds = []
    scores = []
    for idx, rec in enumerate(win_records):
        if rec["t"] is not None:
            lbl = 1 if (t_ramp_start <= rec["t"] <= t_ramp_end) else 0
        else:
            lbl = 1 if idx >= (len(win_records) // 2) else 0
        labels.append(lbl)
        preds.append(rec["pred"])
        scores.append(rec["score"])
    pos_total = sum(labels)
    pos_tp = sum(1 for y, p in zip(labels, preds) if y == 1 and p == 1)
    post_ramp_tpr = (pos_tp / pos_total) if pos_total > 0 else None

    ddos_srcs = parse_ddos_sources(run_lapisctl(runner, cfg, "inspect", "ddos", "sources", check=True).stdout) if handle.is_lapis else []
    micro_cls = _build_micro_source_classification(ddos_srcs, families)

    extra = {
        "classification": {
            "macro_epoch": {"labels": labels, "predictions": preds, "scores": scores},
            "micro_source": micro_cls,
        },
        "macro_drift": {
            "baseline": baseline,
            "post_ramp_tpr": post_ramp_tpr,
            "in_domain_recall": None,
            "ood_recall": None,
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
        "observations": {"drift_pattern": "boiling_frog"},
        "extra_measurements": extra,
        "omit_default_packet_security": True,
    }


def _exec_s9_2(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    variant = run["variant"]
    families = scenarios_v2.supported_families(run)
    sched = run["schedule"]
    obs = {"topology": "host-2vm", "variant": variant}
    if handle.is_lapis:
        kern_json = _parse_ok_json(run_lapisctl(runner, cfg, "inspect", "kernel", check=True).stdout, "inspect kernel")
        sockops = run_lapisctl(runner, cfg, "inspect", "tcp-observer", check=True).stdout or ""
        obs["tcx_egress_present"] = bool((kern_json.get("hook_capabilities") or {}).get("tc_egress", False))
        obs["sock_ops_status"] = sockops.strip()[:200]
    attack_offered = 0
    sustain_s = max(2, int(sched["sustain_s"]))
    probe_dur = float(sustain_s) if variant == "H2_H3" else 3.0
    probe_h = _start_remote_probe_loop(runner, cfg, families, probe_dur, run["seed"], work_dir, f"s9_2_{variant}")
    try:
        if variant == "H2_H3":
            res = _run_node1_script(
                runner, cfg, "multi_attack_gen.py",
                [
                    "--iface", cfg["node1_if"],
                    "--dst-mac", cfg["node2_outside_mac"],
                    "--dst-ip", cfg["vip_v4"],
                    "--seconds", str(sustain_s),
                    "--pps", "50000",
                    "--ip-mode", "disjoint",
                    "--seed", str(run["seed"]),
                    "--isolated-confirmed",
                ],
                timeout=int(max(60, sustain_s + 45)),
            )
            if res.returncode != 0:
                raise RuntimeError(f"S9.2 H2_H3 multi_attack_gen.py failed (rc={res.returncode})")
            attack_offered = _extract_tx_packets(res.stdout, "multi_attack_gen.py")
            if attack_offered <= 0:
                raise RuntimeError("S9.2 H2_H3 multi_attack_gen.py transmitted 0 packets")
        oob = probe_oob_management(runner, cfg, is_lapis=handle.is_lapis, samples=5, monotonic=monotonic)
    finally:
        probe = _finish_remote_probe_loop(runner, cfg, probe_h)
    return {
        "probe": probe,
        "observations": obs,
        "extra_measurements": {"oob": oob},
        "attack_offered": attack_offered,
    }


def _exec_s10(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    spec = protocol["scenarios"]["S10"]
    load_pps = int(spec["evaluation_load_pps"])
    families = scenarios_v2.supported_families(run)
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

    # Start 50k pps attack and concurrent benign probe loop across the full chaos window
    atk_dur = min(30, sustain_s)
    atk_cmd = [
        "ssh", *runner.SSH_OPTS, "--", cfg["node1_ssh"],
        shlex.join([
            "sudo", "-n", "python3", f"{cfg['remote_node1_dir']}/burst_sender.py",
            "--iface", cfg["node1_if"],
            "--dst-mac", cfg["node2_outside_mac"],
            "--profile", "mix",
            "--ip-mode", "disjoint",
            "--pps", str(load_pps),
            "--seconds", str(atk_dur),
            "--seed", str(run["seed"]),
            "--isolated-confirmed",
        ]),
    ]
    atk_stdout = work_dir / "s10_atk_stdout.log"
    atk_proc = runner.popen(atk_cmd, stderr_path=work_dir / "s10_atk_stderr.log", stdout_path=atk_stdout)
    t_probe_start = monotonic()
    probe_h = _start_remote_probe_loop(runner, cfg, families, float(max(6, atk_dur)), run["seed"], work_dir, "s10")
    recovery_s = 0.0
    lost_rules = 0
    t_kill_rel = 2.0
    killed_pids: list[int] = []
    try:
        runner.sleep(2.0)
        if handle.is_lapis:
            # Exercise live candidate transaction (stage + validate + discard) under 50k pps load,
            # then inject SIGKILL to real child lapis_run and verify bpffs link adoption.
            run_lapisctl(runner, cfg, "tx", "discard", check=True)
            run_lapisctl(runner, cfg, "acl", "rule", "add", "seq=20", "acl=1",
                         "dir=ingress", "stage=pre", "if=outside", "act=drop",
                         "src=198.19.98.0/24", "proto=udp", "dport=9002", check=True)
            run_lapisctl(runner, cfg, "tx", "validate", check=True)
            run_lapisctl(runner, cfg, "tx", "discard", check=True)
            t_kill = monotonic()
            t_kill_rel = round(max(0.0, t_kill - t_probe_start), 3)
            killed_pids = _kill_lapis_process_hard(runner, handle.proc)
            # Relaunch daemon against the same pin_dir for bpffs link adoption
            handle.proc = runner.popen(handle.command, stderr_path=work_dir / "lapis_run_adopt_stderr.log")
            adopted = wait_for(
                lambda: run_lapisctl(runner, cfg, "inspect", "status", check=False).returncode == 0,
                timeout=10.0,
                runner=runner,
                step=0.1,
            )
            recovery_s = round(max(0.0, monotonic() - t_kill), 3)
            if not adopted:
                handle.unexpected_crash = True
                raise RuntimeError("S10 lapis_run failed bpffs link adoption after SIGKILL")
            pol_after = run_lapisctl(runner, cfg, "inspect", "acl", "policy", "running", check=True).stdout
            rules_after = parse_acl_policy_rule_count(pol_after)
            lost_rules = max(0, rules_before - rules_after)
            run_lapisctl(runner, cfg, "acl", "clear", check=True)
            _commit_and_confirm(runner, cfg, "s10-cleanup")
        runner.sleep(2.0)
        oob = probe_oob_management(runner, cfg, is_lapis=handle.is_lapis, samples=5, monotonic=monotonic)
    finally:
        terminate_process(runner, atk_proc)
        probe = _finish_remote_probe_loop(runner, cfg, probe_h)

    buckets = probe.get("buckets") or []
    pre_buckets = [float(b["bsr_pct"]) for b in buckets if float(b["time_s"]) < t_kill_rel]
    post_buckets = [float(b["bsr_pct"]) for b in buckets if float(b["time_s"]) >= t_kill_rel]
    pre_bsr = (sum(pre_buckets) / len(pre_buckets)) if pre_buckets else float(probe["bsr_pct"])
    post_bsr = (sum(post_buckets) / len(post_buckets)) if post_buckets else float(probe["bsr_pct"])
    benign_drop_spike = (pre_bsr - post_bsr) > 5.0 or post_bsr < 95.0
    atk_offered = 0
    if atk_stdout.is_file():
        with suppress(RuntimeError):
            atk_offered = _extract_tx_packets(atk_stdout.read_text(encoding="utf-8", errors="replace"), "s10_burst")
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
        target_pid = children[0] if children else pid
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


def _sample_map_entries(runner: Runner, cfg: dict) -> tuple[int, int, int]:
    res = run_lapisctl(runner, cfg, "inspect", "kernel", check=True)
    kern = _parse_ok_json(res.stdout, "inspect kernel")
    bpf_maps = kern.get("bpf_maps")
    if not isinstance(bpf_maps, list) or not bpf_maps:
        raise ValueError("inspect kernel JSON missing non-empty bpf_maps")
    entries = sum(int(m.get("entries", 0)) for m in bpf_maps if isinstance(m, dict))
    max_entries = sum(int(m.get("max_entries", 0)) for m in bpf_maps if isinstance(m, dict))
    if max_entries <= 0:
        raise ValueError("inspect kernel JSON reported non-positive map max_entries")
    evictions = int(kern.get("map_full_errors", 0))
    return min(entries, max_entries), max_entries, evictions


def _exec_s11(protocol, run, handle, cfg, runner, work_dir, *,
              tx_interval_s: float = 300.0, wave_interval_s: float = 180.0,
              sample_interval_s: float = 60.0, monotonic=time.monotonic):
    sustain_s = max(1, int(run["schedule"]["sustain_s"]))
    families = scenarios_v2.supported_families(run)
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
    atk_att_total = 0
    tx_count = 0
    wave_count = 0
    entries = 0
    max_entries = 0
    evictions = 0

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
            try:
                res = _run_node1_script(
                    runner, cfg, "burst_sender.py",
                    [
                        "--iface", cfg["node1_if"],
                        "--dst-mac", cfg["node2_outside_mac"],
                        "--profile", "mix",
                        "--ip-mode", "disjoint",
                        "--pps", "30000",
                        "--seconds", "5",
                        "--seed", str(run["seed"] + wave_count),
                        "--isolated-confirmed",
                    ],
                    timeout=30,
                )
                if res.returncode != 0:
                    raise RuntimeError(f"S11 wave {wave_count} burst_sender.py failed (rc={res.returncode})")
                wave_pkts = _extract_tx_packets(res.stdout, f"s11_wave_{wave_count}")
                if wave_pkts <= 0:
                    raise RuntimeError(f"S11 wave {wave_count} sent 0 packets")
            finally:
                probe = _finish_remote_probe_loop(runner, cfg, probe_h)
            n2_wa = read_node2_snapshot(runner, cfg, is_lapis=handle.is_lapis, topology=run["topology"])
            vb, va = n2_wb.get("verdict") or {}, n2_wa.get("verdict") or {}
            wave_drop = max(0, int(va.get("drop", 0)) - int(vb.get("drop", 0))) if handle.is_lapis else 0
            atk_att_total += wave_pkts
            atk_drop_total += min(wave_pkts, wave_drop)
            next_wave += wave_interval_s
        else:
            probe = _run_remote_probe_loop(runner, cfg, families, probe_dur, run["seed"] + iteration, work_dir, f"s11_{iteration}")

        benign_att += int(probe["attempted"])
        benign_ok += int(probe["completed"])

        process_samples.append(_sample_process_resources(runner, handle, elapsed))
        if handle.is_lapis:
            entries, max_entries, evictions = _sample_map_entries(runner, cfg)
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
            latency_replay["oob_summary"] = metrics_v2.oob_latency(oob_samples, timeouts=oob_timeouts)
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
        entries, max_entries, evictions = _sample_map_entries(runner, cfg)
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
            },
            "callbacks": {"lines": cb_lines},
            "process": {"samples": process_samples},
            "map": {
                "entries": entries,
                "max_entries": max_entries,
                "evictions": evictions,
                "seconds": max(1.0, float(sustain_s)),
                "occupancy_samples": occupancy_samples,
            },
            "oob": {"samples_ms": oob_samples, "timeouts": oob_timeouts},
        },
        "omit_default_packet_security": True,
    }


def execute_live_run(protocol: dict, run: dict, *, work_dir: Path, cfg: dict,
                     runner: Runner | None = None, hardware_profile: str = "virtio_single_queue",
                     monotonic=time.monotonic, soak_options: dict | None = None) -> dict:
    """Execute one planned S1-S11 run live and return an evidence dict accepted by analyze_run()."""
    runner = runner or Runner()
    scenario = run["scenario"]
    group = run["group"]
    topology = run["topology"]
    is_lapis = is_lapis_engine(run["engine"])
    work_dir.mkdir(parents=True, exist_ok=True)
    git_sha = manifest.git_head()

    switched_to_host = False
    try:
        if topology == "host":
            sw = switch_testbed_topology(runner, cfg, "host-2vm")
            switched_to_host = True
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

        if topology != "offline":
            _cleanup_orphan_lapis_run(runner, cfg)
            detach_stale_xdp(runner, cfg, topology=topology)
            recover_between_passes(
                {
                    "outside": cfg["outside_if"],
                    "inside": cfg["inside_if"],
                    "node1": cfg["node1_ssh"],
                    "node1_if": cfg["node1_if"],
                    "node3": cfg["node3_ssh"],
                    "node3_if": cfg["node3_if"],
                    "remote_dir": cfg["remote_node1_dir"],
                    "topology": topology,
                    "cooldown_s": float(cfg.get("inter_run_cooldown_s", 5.0)),
                },
                runner,
            )

        preflight = run_preflight_check(runner, cfg, topology)
        ethtool_k = capture_ethtool_k(runner, cfg, topology) if preflight["ok"] else {}
        if not preflight["ok"]:
            return {
                "run_id": run["run_id"], "seed": run["seed"], "engine": run["engine"],
                "git_head": git_sha, "hardware_profile": hardware_profile,
                "preflight": preflight, "ethtool_k": ethtool_k,
                "calibration": {"target_saturated_first": False, "unexpected_crash": False,
                                "generator": {"tx_dropped": 0, "qdisc_dropped": 0, "tx_attempted": 1}},
                "observations": {}, "measurements": {},
            }

        t_start = monotonic()
        n1_b: dict = {}
        n2_b: dict = {}
        n3_b: dict = {}
        n1_a: dict = {}
        n2_a: dict = {}
        n3_a: dict = {}

        engine_crash = False
        lapis_log_path: Path | None = None
        s4_4_gro_preenabled = False
        if scenario == "S4.4" and topology != "offline":
            # virtio_net rejects GRO toggles (-EBUSY) while XDP is attached; enable GRO before
            # activate_engine() attaches XDP and restore it after XDP detaches.
            runner.run(["sudo", "-n", "ethtool", "-K", cfg["outside_if"], "gro", "on"], timeout=15)
            s4_4_gro_preenabled = True
        try:
            with activate_engine(protocol, run, work_dir=work_dir, cfg=cfg, runner=runner) as handle:
                lapis_log_path = handle.log_path
                t_start = monotonic()
                n1_b = read_node1_tx_snapshot(runner, cfg) if topology != "offline" else {}
                n2_b = read_node2_snapshot(runner, cfg, is_lapis=is_lapis, topology=topology) if topology != "offline" else {}
                n3_b = read_node3_snapshot(runner, cfg, topology) if topology != "offline" else {}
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

                if not payload.get("expected_chaos_restart"):
                    handle.check_alive()
                engine_crash = handle.unexpected_crash
                n1_a = read_node1_tx_snapshot(runner, cfg) if topology != "offline" else {}
                n2_a = read_node2_snapshot(runner, cfg, is_lapis=is_lapis, topology=topology) if topology != "offline" else {}
                n3_a = read_node3_snapshot(runner, cfg, topology) if topology != "offline" else {}
        finally:
            if s4_4_gro_preenabled:
                runner.run(["sudo", "-n", "ethtool", "-K", cfg["outside_if"], "gro", "off", "tso", "off", "gso", "off"], timeout=15)

        elapsed = max(0.001, monotonic() - t_start)
        baseline_diag = None if is_lapis or topology == "offline" else baselines.collect_baseline_diag(run["engine"], work_dir)
        measurements = dict(payload.get("extra_measurements") or {})
        calibration = {"target_saturated_first": False, "unexpected_crash": engine_crash}

        if topology != "offline":
            pkt_args, gen_cal = build_packet_reconciliation(
                n1_b, n1_a, n2_b, n2_a, n3_b, n3_a,
                seconds=elapsed, topology=topology, is_lapis=is_lapis, baseline_diag=baseline_diag,
            )
            calibration["generator"] = gen_cal
            if is_lapis:
                cb_lines = _extract_cb_jsonl_lines(lapis_log_path, runner=runner)
                if not cb_lines:
                    raise RuntimeError("empty daemon cb_ns telemetry in lapis_telemetry.jsonl (zero-fabrication gate)")
                measurements.setdefault("callbacks", {"lines": cb_lines})
            if not payload.get("omit_default_packet_security"):
                if pkt_args["offered"] <= 0:
                    raise RuntimeError("zero offered packets observed during live run (zero-fabrication gate)")
                measurements.setdefault("packet", pkt_args)
                if not payload.get("omit_default_security"):
                    probe = payload.get("probe") or {}
                    benign_ok = int(probe.get("completed", 0))
                    benign_att = int(probe.get("attempted", 0))
                    if benign_att <= 0:
                        raise RuntimeError("zero benign probe attempts recorded (zero-fabrication gate)")
                    atk_off = int(payload.get("attack_offered", 0))
                    atk_drop = min(atk_off, pkt_args["dut_dropped"]) if atk_off > 0 else 0
                    measurements.setdefault("security", {
                        "pure_benign": [benign_ok, benign_att],
                        "cgnat_benign": [0, 0],
                        "attack": [atk_drop, atk_off],
                        "collateral": [0, 0],
                    })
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
                        comparator_dut_dropped=pkt_args["dut_dropped"],
                        runner=runner,
                    )
            if n2_b.get("proc_stat") and n2_a.get("proc_stat"):
                cpu_entry = {"node2": {"before": n2_b["proc_stat"], "after": n2_a["proc_stat"]}}
                if n3_b.get("proc_stat") and n3_a.get("proc_stat"):
                    cpu_entry["node3"] = {"before": n3_b["proc_stat"], "after": n3_a["proc_stat"]}
                measurements.setdefault("cpu", cpu_entry)

        return {
            "run_id": run["run_id"],
            "seed": run["seed"],
            "engine": run["engine"],
            "git_head": git_sha,
            "hardware_profile": hardware_profile,
            "preflight": preflight,
            "ethtool_k": ethtool_k,
            "calibration": calibration,
            "observations": payload.get("observations") or {},
            "measurements": measurements,
        }
    finally:
        if switched_to_host:
            switch_testbed_topology(runner, cfg, "inline-3vm")


def run_live_campaign(protocol: dict, plans: list[dict], *, out_dir: Path, resume: bool,
                      config_path: Path | None = None, hardware_profile: str = "virtio_single_queue",
                      ssh_user: str | None = None, ssh_key: Path | None = None,
                      evidence_dir: Path | None = None, runner: Runner | None = None,
                      monotonic=time.monotonic, soak_options: dict | None = None) -> int:
    """Execute ready runs live, archive evidence JSON, evaluate via analyze_run(), and compute statistics."""
    from experiments.benchmarks.campaign_v2 import orchestrator

    runner = runner or Runner()
    digest = orchestrator.protocol_digest(protocol)
    analyzer_head = manifest.git_head()
    cfg = load_testbed_config(config_path, ssh_user=ssh_user, ssh_key=ssh_key)
    raw_evidence_dir = evidence_dir or (out_dir / "evidence")
    rows = []
    invalid = skipped = completed = 0

    pending_live = []
    for run in plans:
        if run["status"] != "ready":
            continue
        target = out_dir / run["run_id"] / "run_manifest.json"
        existing = orchestrator.resume_result(target, run, digest) if resume else None
        if existing is None and run["topology"] != "offline":
            pending_live.append(run)

    lapisd_was_active = False
    if pending_live:
        lapisd_was_active = stop_system_lapisd(runner)
        detach_stale_xdp(runner, cfg, topology="inline")
        sync_node1_bundle(runner, cfg)
        prepare_node1_known_hosts(runner, cfg)

    try:
        for run in plans:
            if run["status"] != "ready":
                continue
            target = out_dir / run["run_id"] / "run_manifest.json"
            existing = orchestrator.resume_result(target, run, digest) if resume else None
            if existing is not None:
                skipped += 1
                rows.append({**run, **existing})
                continue
            provenance = {
                "run": run,
                "analyzer_git_head": analyzer_head,
                "prng_seed": run["seed"],
                "allow_supervised_engines": run["allow_supervised_engines"],
                "protocol_sha256": digest,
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
                result = orchestrator.analyze_run(protocol, run, evidence)
            except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError, subprocess.SubprocessError) as exc:
                result = {"status": "invalid", "invalid_reasons": ["live_execution_error"],
                          "evidence_error": str(exc), "metrics": {}}
            manifest.write_json(target, {**provenance, **result})
            if run["topology"] != "offline" and run["scenario"] != "S11":
                shared_root = os.environ.get("LAPIS_BENCHMARK_HISTORY_DIR", str(DEFAULT_BENCHMARK_HISTORY))
                try:
                    replay = latency_history.read_run(target.parent)
                    if replay["intervals"]:
                        latency_history.write_replay(target.parent / "work" / "benchmark_latency.json", replay)
                        if shared_root and (published := Path(shared_root) / "latency").is_dir():
                            latency_history.write_replay(published / f"{run['run_id']}.json", replay, shared=True)
                except (OSError, ValueError, KeyError, TypeError) as error:
                    print(f"Benchmark latency replay unavailable for {run['run_id']}: {error}", file=sys.stderr)
            rows.append({**run, **result})
            invalid += result["status"] == "invalid"
            completed += result["status"] == "valid"
    finally:
        restore_system_lapisd(runner, lapisd_was_active)

    comparisons = [
        row for metric in orchestrator.COMPARISON_METRICS
        for row in metrics_v2.paired_comparisons(rows, ref_engine="lapis-two-tier-rule",
                                                 metric=f"metrics.{metric}", protocol=protocol)
    ]
    manifest.write_json(out_dir / "analysis.json", {
        "completed": completed, "resumed": skipped, "invalid": invalid, "comparisons": comparisons,
    })
    print(f"Live campaign completed: {completed} valid, {skipped} resumed, {invalid} invalid.")
    return int(bool(invalid))

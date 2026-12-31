"""Shared S3 multi-vector & adaptive executors and reflector context manager."""

from __future__ import annotations

import shlex
import time
from contextlib import contextmanager

from experiments.benchmarks.campaign import scenarios

from ..base import (
    RunContext,
    ScenarioExecutor,
    _abort_remote_popen,
    _abort_remote_probe_loop,
    _finish_remote_probe_loop,
    _record_generator_output_text,
    _run_node1_script,
    _ssh_popen_opts,
    _start_remote_probe_loop,
)
from ..runtime import Runner, _extract_tx_packets, _hw_spec, _parse_json_stdout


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
    probe = None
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
                    ntp_rc = ntp_proc.wait(timeout=int(max(30, sustain_s + 30))) if ntp_proc is not None else 0
                    v6_rc = v6_proc.wait(timeout=int(max(30, sustain_s + 30))) if v6_proc is not None else 0
                    attack_stop_s = round(max(attack_onset_s + 0.001, monotonic() - t0), 3)
                finally:
                    _abort_remote_popen(runner, cfg, ntp_proc, "--vector ntp_amp")
                    _abort_remote_popen(runner, cfg, v6_proc, "--mode ipv6-suite --subcase volumetric")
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
                _abort_remote_popen(runner, cfg, v6_proc, "--mode ipv6-suite --subcase volumetric")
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
                _abort_remote_popen(runner, cfg, v6_proc, "--mode ipv6-suite --subcase volumetric")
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
        probe = _finish_remote_probe_loop(runner, cfg, probe_h)
    finally:
        if probe is None:
            _abort_remote_probe_loop(runner, cfg, probe_h)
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



class BaseS3Executor(ScenarioExecutor):
    """Shared execution engine for S3.1, S3.2, and legacy S3.3."""

    needs_ml_warmup = True
    skip_static_neighbors = True
    l2_local_scenario = True

    def execute(self, ctx: RunContext) -> dict:
        return _exec_s3(
            ctx.protocol, ctx.run, ctx.handle, ctx.cfg, ctx.runner, ctx.work_dir,
            monotonic=ctx.monotonic,
        )


class LegacyS33Executor(BaseS3Executor):
    scenario_id = "S3.3"
    needs_ml_warmup = False

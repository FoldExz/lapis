"""S10 chaos crash and bpffs link-adoption recovery executor."""

from __future__ import annotations

from collections import Counter
import json
import shlex
import time
from contextlib import suppress

from experiments.benchmarks.campaign import scenarios

from ..base import (
    RunContext,
    ScenarioExecutor,
    _abort_remote_popen,
    _abort_remote_probe_loop,
    _finish_remote_probe_loop,
    _record_generator_output_text,
    _ssh_popen_opts,
    _start_remote_probe_loop,
)
from ..runtime import (
    DryRunner,
    _commit_and_confirm,
    _extract_tx_packets,
    _hw_spec,
    _hw_tx_threads,
    _kill_lapis_process_hard,
    _read_jsonl_lines,
    parse_acl_policy_snapshot,
    parse_acl_stats,
    probe_oob_management,
    run_lapisctl,
    wait_for,
)


def _write_readable_artifact(path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    with suppress(OSError):
        path.chmod(0o644)


def _acl_rule_hits(stats_text: str, *, acl_id: int = 1, seq: int = 10) -> int:
    parsed = parse_acl_stats(stats_text)
    total = 0
    for row in parsed.get("rules") or []:
        if int(row.get("acl_id", -1)) == acl_id and int(row.get("seq", -1)) == seq:
            total += int(row.get("pkts", 0))
    return total


def _send_s10_acl_probe(runner, cfg, *, count: int = 2, src_ip: str = "198.19.99.1", dport: int = 9001) -> int:
    """Send tagged AF_PACKET UDP frames matching S10 seq=10 drop rule (src=198.19.99.0/24 dport=9001)."""
    if isinstance(runner, DryRunner):
        return int(count)
    py_code = (
        "# lapis_s10_acl_probe\n"
        "import json, socket, struct\n"
        f"iface={cfg['node1_if']!r}; dst_mac={cfg['node2_outside_mac']!r}; "
        f"src_ip={src_ip!r}; dst_ip={cfg['vip_v4']!r}; dport={int(dport)}; count={int(count)}\n"
        "def csum(b):\n"
        "    if len(b)&1: b+=b'\\x00'\n"
        "    s=sum(struct.unpack(f'!{len(b)//2}H',b))\n"
        "    while s>>16: s=(s&0xffff)+(s>>16)\n"
        "    return (~s)&0xffff\n"
        "s=socket.socket(socket.AF_PACKET, socket.SOCK_RAW)\n"
        "s.bind((iface,0))\n"
        "src_mac=s.getsockname()[4]\n"
        "dmac=bytes.fromhex(dst_mac.replace(':',''))\n"
        "payload=b'LAPIS_S10_ACL_PROBE'\n"
        "udp=struct.pack('!HHHH',49001,dport,8+len(payload),0)+payload\n"
        "ip_hdr=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(udp),0x510a,0,64,17,0,"
        "socket.inet_aton(src_ip),socket.inet_aton(dst_ip))\n"
        "ck=csum(ip_hdr)\n"
        "ip_hdr=ip_hdr[:10]+struct.pack('!H',ck)+ip_hdr[12:]\n"
        "frame=dmac+src_mac+b'\\x08\\x00'+ip_hdr+udp\n"
        "for _ in range(count): s.send(frame)\n"
        "s.close()\n"
        "print(json.dumps({'acl_probe_tx':count}))\n"
    )
    res = runner.ssh(cfg["node1_ssh"], ["sudo", "-n", "python3", "-c", py_code], timeout=15)
    if res.returncode != 0:
        raise RuntimeError(f"S10 ACL probe failed (rc={res.returncode}): {(res.stderr or res.stdout or '').strip()[-240:]}")
    out_txt = (res.stdout or "").strip()
    try:
        data = json.loads(out_txt.splitlines()[-1]) if out_txt else {}
    except ValueError as exc:
        raise RuntimeError(f"S10 ACL probe returned invalid JSON: {out_txt!r}") from exc
    tx = int(data.get("acl_probe_tx", 0) or 0)
    if tx != int(count):
        raise RuntimeError(f"S10 ACL probe sent {tx} != expected {count}")
    return tx


def _compute_post_adopt_window_timing(log_path, audit_path, runner) -> dict:
    """Derive post-adopt telemetry liveness timings from daemon JSONL logs (same CLOCK_MONOTONIC)."""
    adopt_start_t = None
    pre_kill_discard_t = None
    first_post_win_t = None
    adopt_instance = None
    for raw in _read_jsonl_lines(audit_path, runner=runner):
        try:
            entry = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(entry, dict) or not isinstance(entry.get("t"), (int, float)):
            continue
        t_val = float(entry["t"])
        if entry.get("action") == "start":
            # Last accepted/observed start in S10 is the post-SIGKILL relaunch instance.
            if entry.get("result") in (None, "accepted"):
                adopt_start_t = t_val
                adopt_instance = entry.get("instance_id")
    if adopt_start_t is not None:
        for raw in _read_jsonl_lines(audit_path, runner=runner):
            try:
                entry = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(entry, dict) or not isinstance(entry.get("t"), (int, float)):
                continue
            t_val = float(entry["t"])
            if entry.get("action") == "discard" and t_val < adopt_start_t:
                if pre_kill_discard_t is None or t_val > pre_kill_discard_t:
                    pre_kill_discard_t = t_val
        for raw in _read_jsonl_lines(log_path, runner=runner):
            try:
                entry = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(entry, dict) or entry.get("ev") != "window":
                continue
            if not isinstance(entry.get("t"), (int, float)):
                continue
            t_val = float(entry["t"])
            inst_match = (adopt_instance is None or entry.get("instance_id") in (None, adopt_instance))
            if t_val >= adopt_start_t and inst_match:
                if first_post_win_t is None or t_val < first_post_win_t:
                    first_post_win_t = t_val
    return {
        "audit_discard_to_start_s": (
            round(adopt_start_t - pre_kill_discard_t, 3)
            if (adopt_start_t is not None and pre_kill_discard_t is not None)
            else None
        ),
        "first_post_adopt_window_s": (
            round(first_post_win_t - adopt_start_t, 3)
            if (first_post_win_t is not None and adopt_start_t is not None)
            else None
        ),
        "discard_to_first_window_s": (
            round(first_post_win_t - pre_kill_discard_t, 3)
            if (first_post_win_t is not None and pre_kill_discard_t is not None)
            else None
        ),
    }


def _exec_s10(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    spec = protocol["scenarios"]["S10"]
    hw_spec = _hw_spec(protocol, cfg)
    load_pps = int(hw_spec.get("s10_evaluation_load_pps", spec["evaluation_load_pps"]))
    families = scenarios.supported_families(run)
    sched = run["schedule"]
    sustain_s = max(5, int(sched["sustain_s"]))

    # Stage an active 1-based ACL rule prior to injected crash to prove zero lost active rules
    snap_before = {"rule_count": 0, "rules": [], "attaches": []}
    rules_before = 0
    acl_hits_pre1 = 0
    acl_hits_post0 = None
    acl_probe_tx = 0
    acl_probe_hits_pre = None
    acl_probe_hits_post = None
    if handle.is_lapis:
        run_lapisctl(runner, cfg, "tx", "discard", check=True)
        run_lapisctl(runner, cfg, "acl", "rule", "add", "seq=10", "acl=1",
                     "dir=ingress", "stage=pre", "if=outside", "act=drop",
                     "src=198.19.99.0/24", "proto=udp", "dport=9001", check=True)
        run_lapisctl(runner, cfg, "acl", "attach", "set", "dir=ingress", "hook=xdp",
                     "stage=pre", "if=outside", "acls=1", check=True)
        _commit_and_confirm(runner, cfg, "s10-pre-chaos")
        pol_before = run_lapisctl(runner, cfg, "inspect", "acl", "policy", "running", check=True).stdout
        _write_readable_artifact(work_dir / "s10_acl_policy_before.json", pol_before)
        snap_before = parse_acl_policy_snapshot(pol_before)
        rules_before = snap_before["rule_count"]
        if rules_before < 1:
            raise RuntimeError("S10 pre-chaos ACL rule failed to appear in running policy JSON")
        stats_pre0 = run_lapisctl(runner, cfg, "inspect", "acl", "stats", check=True).stdout
        _write_readable_artifact(work_dir / "s10_acl_stats_pre0.txt", stats_pre0)
        acl_probe_tx += _send_s10_acl_probe(runner, cfg, count=2)
        runner.sleep(0.05)
        stats_pre1 = run_lapisctl(runner, cfg, "inspect", "acl", "stats", check=True).stdout
        _write_readable_artifact(work_dir / "s10_acl_stats_before.txt", stats_pre1)
        acl_hits_pre1 = _acl_rule_hits(stats_pre1)
        acl_probe_hits_pre = acl_hits_pre1 - _acl_rule_hits(stats_pre0)
        if not isinstance(runner, DryRunner) and acl_probe_hits_pre < 1:
            raise RuntimeError(f"S10 pre-chaos ACL seq=10 probe had {acl_probe_hits_pre} dataplane hits")

    # Bound S10 chaos window per eval_protocol.json scenarios.S10.chaos_attack_cap_s so
    # burst_sender exits naturally and crash-window BSR is not diluted by long steady-state sustain.
    cap_s = max(1, int(spec.get("chaos_attack_cap_s", 30)))
    atk_dur = min(sustain_s, cap_s)
    pre_kill_s = min(6.0, max(2.0, atk_dur / 5.0))
    probe_dur = int(max(6, atk_dur + 2))
    executed_schedule = {
        "baseline_s": 0,
        "sustain_s": int(atk_dur),
        "recovery_s": 0,
        "overhead_s": 0,
        "pre_kill_s": round(float(pre_kill_s), 3),
        "probe_s": probe_dur,
    }
    tx_threads = _hw_tx_threads(protocol, cfg)
    s10_burst_argv = [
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
    ]
    if tx_threads > 0:
        s10_burst_argv.extend(["--threads", str(tx_threads)])
    atk_cmd = [
        "ssh", *_ssh_popen_opts(runner), "--", cfg["node1_ssh"],
        shlex.join(s10_burst_argv),
    ]
    atk_stdout = work_dir / "s10_atk_stdout.log"
    atk_proc = runner.popen(atk_cmd, stderr_path=work_dir / "s10_atk_stderr.log", stdout_path=atk_stdout)
    t_probe_start = monotonic()
    probe_h = _start_remote_probe_loop(runner, cfg, families, float(probe_dur), run["seed"], work_dir, "s10")
    probe = None
    recovery_s = 0.0
    lost_rules = 0
    rules_after = 0
    acl_exact_match = None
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
            t_kill_wall = time.time()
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
                step=0.02,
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
            _write_readable_artifact(work_dir / "s10_acl_policy_after.json", pol_after)
            snap_after = parse_acl_policy_snapshot(pol_after)
            rules_after = snap_after["rule_count"]
            missing_rules = sum((Counter(snap_before["rules"]) - Counter(snap_after["rules"])).values())
            missing_attaches = sum((Counter(snap_before["attaches"]) - Counter(snap_after["attaches"])).values())
            lost_rules = int(missing_rules + missing_attaches)
            acl_exact_match = (
                snap_before["rules"] == snap_after["rules"]
                and snap_before["attaches"] == snap_after["attaches"]
            )
            stats_post0 = run_lapisctl(runner, cfg, "inspect", "acl", "stats", check=True).stdout
            _write_readable_artifact(work_dir / "s10_acl_stats_post0.txt", stats_post0)
            acl_hits_post0 = _acl_rule_hits(stats_post0)
            if not isinstance(runner, DryRunner) and acl_hits_post0 < acl_hits_pre1:
                raise RuntimeError(
                    f"S10 ACL seq=10 counter reset across SIGKILL+adopt "
                    f"(pre1={acl_hits_pre1} > post0={acl_hits_post0})"
                )
            acl_probe_tx += _send_s10_acl_probe(runner, cfg, count=2)
            runner.sleep(0.05)
            stats_post1 = run_lapisctl(runner, cfg, "inspect", "acl", "stats", check=True).stdout
            _write_readable_artifact(work_dir / "s10_acl_stats_after.txt", stats_post1)
            acl_probe_hits_post = _acl_rule_hits(stats_post1) - acl_hits_post0
            if not isinstance(runner, DryRunner) and acl_probe_hits_post < 1:
                raise RuntimeError(f"S10 post-adopt ACL seq=10 probe had {acl_probe_hits_post} dataplane hits")
            run_lapisctl(runner, cfg, "acl", "clear", check=True)
            _commit_and_confirm(runner, cfg, "s10-cleanup")
        runner.sleep(2.0)
        oob = probe_oob_management(runner, cfg, is_lapis=handle.is_lapis, samples=5, monotonic=monotonic)
        atk_rc = atk_proc.wait(timeout=max(30, atk_dur + 20)) if atk_proc is not None else 0
        probe = _finish_remote_probe_loop(runner, cfg, probe_h)
    finally:
        _abort_remote_popen(runner, cfg, atk_proc, "burst_sender.py")
        if probe is None:
            _abort_remote_probe_loop(runner, cfg, probe_h)

    buckets = probe.get("buckets") or []
    if "t_kill_wall" in locals() and probe.get("start_wall_s"):
        t_kill_rel = round(max(0.0, t_kill_wall - float(probe["start_wall_s"])), 3)
    pre_buckets = [float(b["bsr_pct"]) for b in buckets if float(b["time_s"]) < t_kill_rel]
    post_buckets = [
        float(b["bsr_pct"]) for b in buckets
        if t_kill_rel <= float(b["time_s"]) <= (t_kill_rel + 15.0)
    ] or [float(b["bsr_pct"]) for b in buckets if float(b["time_s"]) >= t_kill_rel]
    crash_window = [
        float(b["bsr_pct"]) for b in buckets
        if (t_kill_rel - 1.0) <= float(b["time_s"]) <= (t_kill_rel + recovery_s + 2.0)
    ]
    pre_bsr = (sum(pre_buckets) / len(pre_buckets)) if pre_buckets else float(probe["bsr_pct"])
    post_bsr = (sum(post_buckets) / len(post_buckets)) if post_buckets else float(probe["bsr_pct"])
    min_crash_bsr = min(crash_window) if crash_window else post_bsr
    benign_drop_spike = (pre_bsr - post_bsr) > 5.0 or post_bsr < 95.0 or min_crash_bsr < 90.0
    atk_offered = 0
    if atk_stdout.is_file():
        atk_txt = atk_stdout.read_text(encoding="utf-8", errors="replace")
        _record_generator_output_text(cfg, "burst_sender.py:s10", atk_txt, expected_target_pps=load_pps, returncode=atk_rc)
        with suppress(RuntimeError):
            atk_offered = _extract_tx_packets(atk_txt, "s10_burst")
    if not isinstance(runner, DryRunner) and atk_proc is not None and (atk_rc != 0 or atk_offered <= 0):
        raise RuntimeError(f"S10 burst_sender.py failed (rc={atk_rc}, tx={atk_offered})")
    win_timing = {
        "audit_discard_to_start_s": None,
        "first_post_adopt_window_s": None,
        "discard_to_first_window_s": None,
    }
    if handle.is_lapis and not isinstance(runner, DryRunner):
        win_timing = _compute_post_adopt_window_timing(
            handle.log_path, work_dir / "lapis_audit.jsonl", runner,
        )
    return {
        "probe": probe,
        "observations": {
            "evaluation_load_pps": load_pps,
            "eval_load_pps_nominal": int(spec["evaluation_load_pps"]),
            "link_adoption_recovery_s": recovery_s,
            "control_ready_s": recovery_s,
            "audit_discard_to_start_s": win_timing["audit_discard_to_start_s"],
            "first_post_adopt_window_s": win_timing["first_post_adopt_window_s"],
            "discard_to_first_window_s": win_timing["discard_to_first_window_s"],
            "lost_active_rules": lost_rules,
            "acl_rules_before_count": rules_before,
            "acl_rules_after_count": rules_after,
            "acl_rules_and_attaches_exact_match": acl_exact_match,
            "acl_probe_pkts": acl_probe_tx,
            "acl_probe_hits_pre": acl_probe_hits_pre,
            "acl_probe_hits_post": acl_probe_hits_post,
            "acl_hits_pre1": acl_hits_pre1 if handle.is_lapis else None,
            "acl_hits_post0": acl_hits_post0,
            "benign_drop_spike": benign_drop_spike,
            "killed_pids": killed_pids,
            "nominal_schedule": dict(sched),
            "executed_schedule": executed_schedule,
            "schedule_cap_s": cap_s,
            "schedule_cap_reason": "bounded_chaos_window_no_dilution",
            "s10_scope": "deterministic_and_bpffs_adoption_only",
        },
        "executed_schedule": executed_schedule,
        "extra_measurements": {"oob": oob},
        "attack_offered": atk_offered,
        "attack_onset_s": 0.0,
        "attack_stop_s": float(atk_dur),
        "expected_chaos_restart": True,
    }



class S10ChaosRecoveryExecutor(ScenarioExecutor):
    scenario_id = "S10"

    def execute(self, ctx: RunContext) -> dict:
        return _exec_s10(
            ctx.protocol, ctx.run, ctx.handle, ctx.cfg, ctx.runner, ctx.work_dir,
            monotonic=ctx.monotonic,
        )

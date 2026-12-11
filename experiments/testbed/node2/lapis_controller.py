#!/usr/bin/env python3
"""LAPIS campaign controller: runs plan jobs through the three lab nodes. Run it on Node2.

Automatically loads default host/interface/MAC/path settings from `experiments/testbed/config.env`
(or `--env PATH`), while allowing any CLI argument to override them.
"""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "common"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "node1"))
import env
import lapis_campaign
import attack_profiles as suite
from labutil import read_proc_tree_stats, save, summarize_host_delta

HERE = Path(__file__).resolve().parent
HOST_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}")
PATH_RE = re.compile(r"/[A-Za-z0-9_./+-]{1,200}")
IFACE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}")
MAC_RE = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")
DNS_FAMILY = set((*suite.DNS_ARMS, *suite.CHALLENGE_DNS_ARMS))


class Runner:
    """Thin subprocess layer. Tests and --dry-run swap it for a fake that records the commands."""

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

    SSH_OPTS = ("-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
                "-o", "ControlMaster=auto", "-o", "ControlPath=/tmp/lapis-ssh-%C", "-o", "ControlPersist=60")

    def ssh(self, host, argv, timeout=120):
        return self.run(["ssh", *self.SSH_OPTS, "--", host, shlex.join(argv)], timeout)

    def put(self, host, local, remote):
        return self.run(["scp", "-q", *self.SSH_OPTS, "--", str(local), f"{host}:{remote}"])

    def get(self, host, remote, local):
        return self.run(["scp", "-q", *self.SSH_OPTS, "--", f"{host}:{remote}", str(local)])

    def sleep(self, seconds):
        time.sleep(seconds)


class DryRunner(Runner):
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


def validate_cfg(cfg):
    checks = (("node1", HOST_RE), ("node3", HOST_RE), ("node1_iface", IFACE_RE), ("outside", IFACE_RE),
              ("inside", IFACE_RE), ("dst_mac", MAC_RE), ("remote_dir", PATH_RE), ("lapis_obj", PATH_RE),
              ("lapis_run", PATH_RE), ("node3_state", PATH_RE))
    for key, rx in checks:
        if not isinstance(cfg.get(key), str) or not rx.fullmatch(cfg[key]):
            raise ValueError(f"invalid or missing config value: {key}")
    if cfg["outside"] == cfg["inside"]:
        raise ValueError("outside and inside interfaces must differ")
    return cfg


def arm_kind(job):
    arm = suite.MORE_ARMS.get(job["arm"], job["arm"])
    if arm in (*suite.CONTROLS, *suite.SUPPLEMENTAL_CONTROLS, *suite.CHALLENGE_CONTROLS):
        return "control"
    return "dns" if arm in DNS_FAMILY else "stimulus"


def node1_command(cfg, job, remote_job, remote_out):
    kind = arm_kind(job)
    if kind == "control" and cfg.get("with_benign"):
        return benign_command(cfg, remote_job, remote_out)
    cmd = ["python3", f"{cfg['remote_dir']}/node1_gen.py", "dns" if kind == "dns" else "run",
           "--job", remote_job, "--out", remote_out, "--isolated-confirmed"]
    if kind == "stimulus":
        cmd += ["--iface", cfg["node1_iface"], "--dst-mac", cfg["dst_mac"]]
    return cmd


def benign_command(cfg, remote_job, remote_out):
    cmd = ["python3", f"{cfg['remote_dir']}/node1_gen.py", "benign",
           "--job", remote_job, "--out", remote_out, "--isolated-confirmed"]
    if cfg.get("benign_cfg"):
        cmd += ["--benign-cfg", cfg["benign_cfg"]]
    return cmd


def record_command(cfg, job, phase, run_dir, seconds):
    cmd = [sys.executable, str(HERE / "node2_recorder.py"), "record", "--run-dir", str(run_dir),
           "--ingress", cfg["outside"], "--egress", cfg["inside"], "--profile", job["profile"],
           "--seconds", str(seconds), "--phase", phase]
    if cfg.get("with_benign"):
        cmd.append("--include-benign")
    return cmd


def dns_probe_command(cfg, seconds, rate=10, seed=1001):
    return ["python3", f"{cfg['remote_dir']}/reflector.py", "probe",
            "--seconds", str(max(1, min(90, int(round(seconds))))),
            "--rate", str(rate), "--seed", str(int(seed))]


def lapis_command(cfg, job, log):
    cmd = ["sudo", "-n", cfg["lapis_run"], cfg["lapis_obj"], cfg["outside"], cfg["inside"], str(log)]
    if job["enforce"]:
        cmd.append("--enforce")
    if cfg.get("require_native"):
        cmd.append("--require-native")
    model = job.get("model") or cfg.get("model")
    if model:
        cmd += ["--model", str(model)]
    window_ms = job.get("window_ms") if job.get("window_ms") is not None else cfg.get("window_ms")
    if window_ms is not None:
        cmd += ["--window-ms", str(int(window_ms))]
    return cmd


def wait_for(predicate, timeout, runner, step=0.1):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        runner.sleep(step)
    return predicate()


def read_json(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None


def node3_sample(cfg, runner, dest):
    runner.sleep(cfg.get("settle_s", 1.5))
    res = runner.get(cfg["node3"], cfg["node3_state"], dest)
    return res.returncode == 0 and read_json(dest) is not None


def recover_between_passes(cfg, runner, cooldown_s=None):
    """Sanitize Node 2 kernel state (nf_conntrack & unresolved ARP), reset Node 3 counters, and pause."""
    wait_s = float(cfg.get("cooldown_s", 2.0) if cooldown_s is None else cooldown_s)
    if not isinstance(runner, DryRunner):
        if runner.run(["sudo", "-n", "true"], timeout=5).returncode == 0:
            runner.run([
                "sudo", "-n", sys.executable, str(HERE / "node2_recorder.py"), "recover",
                "--outside", cfg["outside"], "--inside", cfg["inside"],
            ], timeout=15)
        node3_ssh = cfg.get("node3")
        if node3_ssh:
            n3_script = str(Path(cfg.get("remote_dir", str(HERE.parent / "node1"))).parent / "node3" / "node3_service.py")
            reset_cmd = (
                f"sudo -n /usr/bin/python3 {shlex.quote(n3_script)} --reset 2>/dev/null "
                f"|| sudo -n pkill -USR2 -f node3_service.py 2>/dev/null || true"
            )
            runner.run(["ssh", "-o", "BatchMode=yes", "--", node3_ssh, reset_cmd], timeout=8)
    if wait_s > 0:
        runner.sleep(wait_s)


def prune_run_pcaps(run_dir):
    """Remove raw PCAP files after verify/compare complete while keeping all JSON evidence."""
    removed = 0
    for pcap in Path(run_dir).rglob("*.pcap"):
        try:
            pcap.unlink()
            removed += 1
        except OSError:
            pass
    return removed


def load_resumable_result(runs_dir, run_id):
    """Return completed PASS/PARTIAL result for --resume, or clean up incomplete run dir."""
    run_dir = Path(runs_dir) / run_id
    res = read_json(run_dir / "result.json")
    if isinstance(res, dict) and res.get("status") in ("PASS", "PARTIAL"):
        return res
    if run_dir.exists():
        shutil.rmtree(run_dir, ignore_errors=True)
    return None


def _dict_delta(before, after):
    if not isinstance(before, dict) or not isinstance(after, dict):
        return None
    out = {}
    for k, v in after.items():
        if isinstance(v, (int, float)) and isinstance(before.get(k), (int, float)):
            out[k] = v - before[k]
    return out


def summarize_impact(run_dir, phase):
    d = Path(run_dir)
    n3_b = read_json(d / f"{phase}-node3-before.json")
    n3_a = read_json(d / f"{phase}-node3-after.json")
    manifest = read_json(d / phase / "manifest.json")
    client = read_json(d / f"{phase}-client.json")
    benign = read_json(d / f"{phase}-benign.json")
    impact = {}
    if n3_b and n3_a:
        impact["node3_udp_drops_delta"] = _dict_delta(n3_b.get("kernel_udp_drops"), n3_a.get("kernel_udp_drops"))
        impact["node3_tcp_stats_delta"] = _dict_delta(n3_b.get("kernel_tcp_stats"), n3_a.get("kernel_tcp_stats"))
        n3_host = summarize_host_delta(n3_b, n3_a)
        if n3_host:
            if isinstance(n3_a.get("service_proc"), dict):
                n3_host["service_rss_mb"] = round(n3_a["service_proc"].get("rss_kb", 0) / 1024.0, 2)
                n3_host["service_hwm_mb"] = round(n3_a["service_proc"].get("hwm_kb", 0) / 1024.0, 2)
            impact["node3_host"] = n3_host
    n1_src = client if (isinstance(client, dict) and isinstance(client.get("host_stats"), dict)) else (
        benign if (isinstance(benign, dict) and isinstance(benign.get("host_stats"), dict)) else None
    )
    if n1_src:
        n1_hs = n1_src["host_stats"]
        n1_host = summarize_host_delta(n1_hs.get("before"), n1_hs.get("after"))
        if n1_host:
            if isinstance(n1_hs.get("self_proc"), dict):
                n1_host["gen_hwm_mb"] = round(n1_hs["self_proc"].get("hwm_kb", 0) / 1024.0, 2)
            impact["node1_host"] = n1_host
    dtot = 0
    if manifest and isinstance(manifest.get("host_stats"), dict):
        hb = manifest["host_stats"].get("before") or {}
        ha = manifest["host_stats"].get("after") or {}
        impact["node2_arp_cache_delta"] = _dict_delta(hb.get("arp_cache"), ha.get("arp_cache"))
        impact["node2_softnet_delta"] = _dict_delta(hb.get("softnet"), ha.get("softnet"))
        impact["node2_nic_delta"] = _dict_delta(hb.get("nic"), ha.get("nic"))
        impact["node2_neigh_states_after"] = ha.get("neigh_states")
        cpu_b, cpu_a = hb.get("cpu"), ha.get("cpu")
        if isinstance(cpu_b, dict) and isinstance(cpu_a, dict):
            dtot = cpu_a.get("total", 0) - cpu_b.get("total", 0)
            impact["node2_cpu_delta"] = _dict_delta(cpu_b, cpu_a)
            if dtot > 0:
                impact["node2_cpu_util_pct"] = round(100.0 * (cpu_a.get("active", 0) - cpu_b.get("active", 0)) / dtot, 3)
                impact["node2_softirq_pct"] = round(100.0 * (cpu_a.get("softirq", 0) - cpu_b.get("softirq", 0)) / dtot, 3)
                impact["node2_steal_pct"] = round(100.0 * (cpu_a.get("steal", 0) - cpu_b.get("steal", 0)) / dtot, 3)
        n2_host = summarize_host_delta(hb, ha)
        if n2_host:
            for k in ("mem_total_mb", "mem_used_mb_before", "mem_used_mb_after",
                      "mem_used_pct_after", "mem_avail_delta_mb", "load1_before", "load1_after"):
                if k in n2_host:
                    impact[f"node2_{k}"] = n2_host[k]
    proc_path = (d / "lapis-proc.json") if phase == "lapis" else ((d / "baseline-cfg" / "engine-proc.json") if phase == "baseline" else None)
    if proc_path is not None:
        pstats = read_json(proc_path)
        if isinstance(pstats, dict):
            ep = {
                "rss_mb": round(pstats.get("rss_kb", 0) / 1024.0, 2),
                "hwm_mb": round(pstats.get("hwm_kb", 0) / 1024.0, 2),
                "cpu_ticks": pstats.get("cpu_ticks", 0),
            }
            if dtot > 0:
                ep["proc_cpu_pct"] = round(100.0 * pstats.get("cpu_ticks", 0) / dtot, 3)
            impact["engine_proc"] = ep
    if benign and isinstance(benign.get("protocols"), dict):
        impact["benign_probes"] = {
            proto: data.get("during") for proto, data in benign["protocols"].items()
        }
    return impact


def run_pass(cfg, job, phase, run_dir, runner, plan_remote):
    kind = arm_kind(job)
    seconds = job["phase_seconds"] + cfg.get("record_margin_s", 8)
    d = Path(run_dir) / phase
    if not isinstance(runner, DryRunner):
        d.parent.mkdir(parents=True, exist_ok=True)
    out = dict(phase=phase, node3_before=node3_sample(cfg, runner, d.parent / f"{phase}-node3-before.json"))
    lapis_proc = log = rec = benign_thread = dns_probe_thread = None
    try:
        if phase == "lapis":
            log = Path(run_dir) / "lapis-events.jsonl"
            lapis_proc = runner.popen(lapis_command(cfg, job, log), stderr_path=d.parent / "lapis-stderr.txt")
            started = lapis_proc is None or wait_for(
                lambda: log.exists() and '"ev":"start"' in log.read_text().replace(" ", ""), 20, runner)
            if lapis_proc is not None and lapis_proc.poll() is not None:
                started = False
            out["lapis_started"] = bool(started)
            if not started:
                return out
        rec = runner.popen(record_command(cfg, job, phase, d, seconds), stderr_path=d.parent / f"{phase}-recorder-stderr.txt")
        out["recorder_ready"] = rec is None or wait_for((d / "ready.json").exists, 15, runner)
        if not out["recorder_ready"]:
            return out
        benign_holder = {}
        benign_thread = None
        if cfg.get("with_benign") and kind != "control":
            remote_benign = f"{plan_remote}.{phase}.benign.json"
            def _run_benign():
                benign_holder["res"] = runner.ssh(
                    cfg["node1"], benign_command(cfg, plan_remote, remote_benign),
                    timeout=job["phase_seconds"] + 60,
                )
            benign_thread = threading.Thread(target=_run_benign, daemon=True)
            benign_thread.start()
        dns_probe_holder = {}
        dns_probe_thread = None
        if cfg.get("with_benign") and cfg.get("node3"):
            def _run_dns_probe():
                dns_probe_holder["res"] = runner.ssh(
                    cfg["node3"], dns_probe_command(cfg, job["phase_seconds"], rate=10, seed=job.get("seed", 1001)),
                    timeout=job["phase_seconds"] + 60,
                )
            dns_probe_thread = threading.Thread(target=_run_dns_probe, daemon=True)
            dns_probe_thread.start()
        if kind != "control" or cfg.get("with_benign"):
            remote_out = f"{plan_remote}.{phase}.out.json"
            res = runner.ssh(cfg["node1"], node1_command(cfg, job, plan_remote, remote_out), timeout=job["phase_seconds"] + 60)
            out["node1_exit"] = res.returncode
            if res.returncode != 0 and res.stderr:
                out["node1_stderr"] = res.stderr.strip()[-400:]
            client = d.parent / f"{phase}-client.json"
            got = runner.get(cfg["node1"], remote_out, client)
            out["client_fetched"] = got.returncode == 0
            out["client"] = str(client)
        else:
            runner.sleep(job["phase_seconds"])
        if benign_thread is not None:
            benign_thread.join(timeout=job["phase_seconds"] + 60)
            b_res = benign_holder.get("res")
            out["benign_exit"] = b_res.returncode if b_res is not None else -1
            if b_res is not None and b_res.returncode != 0 and b_res.stderr:
                out["benign_stderr"] = b_res.stderr.strip()[-400:]
            b_local = d.parent / f"{phase}-benign.json"
            b_got = runner.get(cfg["node1"], f"{plan_remote}.{phase}.benign.json", b_local)
            out["benign_fetched"] = b_got.returncode == 0
        if dns_probe_thread is not None:
            dns_probe_thread.join(timeout=job["phase_seconds"] + 60)
            dp_res = dns_probe_holder.get("res")
            out["dns_probe_exit"] = dp_res.returncode if dp_res is not None else -1
            if dp_res is not None and dp_res.returncode == 0 and (dp_res.stdout or "").strip():
                try:
                    rows = json.loads(dp_res.stdout)
                    if isinstance(rows, list):
                        out["dns_probe_total"] = len(rows)
                        out["dns_probe_ok"] = sum(1 for r in rows if r.get("outcome") == "success")
                except json.JSONDecodeError:
                    pass
            elif dp_res is not None and dp_res.returncode != 0 and dp_res.stderr:
                out["dns_probe_stderr"] = dp_res.stderr.strip()[-400:]
        if rec is not None:
            out["recorder_exit"] = rec.wait(timeout=seconds + 30)
        out["node3_after"] = node3_sample(cfg, runner, d.parent / f"{phase}-node3-after.json")
    finally:
        for th in (benign_thread, dns_probe_thread):
            if th is not None and th.is_alive():
                th.join(timeout=5)
        if rec is not None and rec.poll() is None:
            rec.terminate()
            try:
                rec.wait(timeout=10)
            except subprocess.TimeoutExpired:
                rec.kill()
        if lapis_proc is not None:
            pid = getattr(lapis_proc, "pid", None)
            if not isinstance(runner, DryRunner) and isinstance(pid, int) and pid > 0:
                pstats = read_proc_tree_stats(pid)
                if pstats:
                    save(d.parent / "lapis-proc.json", pstats)
            if lapis_proc.poll() is None:
                try:
                    lapis_proc.terminate()
                except PermissionError:
                    if isinstance(pid, int) and pid > 0:
                        runner.run(["sudo", "-n", "pkill", "-TERM", "-P", str(pid)], timeout=10)
                        runner.run(["sudo", "-n", "kill", "-TERM", str(pid)], timeout=10)
            try:
                out["lapis_exit"] = lapis_proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                try:
                    lapis_proc.kill()
                except PermissionError:
                    if isinstance(pid, int) and pid > 0:
                        runner.run(["sudo", "-n", "pkill", "-KILL", "-P", str(pid)], timeout=10)
                        runner.run(["sudo", "-n", "kill", "-KILL", str(pid)], timeout=10)
                out["lapis_exit"] = "killed"
    out["log"] = str(log) if log else None
    if not isinstance(runner, DryRunner):
        out["impact"] = summarize_impact(d.parent, phase)
    return out


def timing_ok(client_path):
    report = read_json(client_path) if client_path else None
    if not report:
        return False
    if "reflection" in report:
        refl = report["reflection"]
        return refl.get("send_errors") == 0 and refl.get("query_tx") == refl.get("scheduled_queries")
    return bool(report.get("timing_ok")) and bool(report.get("complete"))


def job_eligible(result):
    required = ("calibrate_complete", "lapis_complete", "stimulus_complete", "lapis_log_valid", "node3_sampled")
    if not all(result.get(k) is True for k in required):
        return "FAIL"
    if result.get("arrival_proof") == "PASS" and result.get("compare") == "PASS":
        return "PASS"
    if result.get("arrival_proof") == "not_applicable":
        return "PARTIAL"
    return "FAIL"


def run_job(cfg, job, runs_dir, runner, plan_path, *, attempt=1):
    run_id = f"{job['id']}-r{attempt}"
    run_dir = Path(runs_dir) / run_id
    if cfg.get("resume") and not isinstance(runner, DryRunner):
        existing = load_resumable_result(runs_dir, run_id)
        if existing is not None:
            return existing
    kind = arm_kind(job)
    plan_remote = f"/tmp/lapis-job-{run_id}.json"
    if not isinstance(runner, DryRunner):
        run_dir.mkdir(parents=True, exist_ok=False)
    job_file = run_dir / "job.json"
    if not isinstance(runner, DryRunner):
        save(job_file, job)
    runner.put(cfg["node1"], job_file, plan_remote)
    result = dict(id=job["id"], run_id=run_id, arm=job["arm"], profile=job["profile"], kind=kind,
                  enforce=job["enforce"], started=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                  counter_scope="attachment_all_ingress")
    clock = runner.run([sys.executable, str(HERE / "node2_recorder.py"), "clock", "--node1", cfg["node1"]])
    offset = json.loads(clock.stdout) if clock.returncode == 0 and clock.stdout.strip() else None
    result["clock"] = offset
    recover_between_passes(cfg, runner, cooldown_s=0.0)
    cal = run_pass(cfg, job, "calibrate", run_dir, runner, plan_remote)
    recover_between_passes(cfg, runner)
    lap = run_pass(cfg, job, "lapis", run_dir, runner, plan_remote)
    recover_between_passes(cfg, runner, cooldown_s=0.0)
    result["passes"] = dict(calibrate=cal, lapis=lap)
    cal_ok = cal.get("recorder_exit") in (0, None) and cal.get("recorder_ready") is not False
    lap_ok = (lap.get("recorder_exit") in (0, None) and lap.get("lapis_started") is True
              and lap.get("lapis_exit") in (0, None))
    result["calibrate_complete"], result["lapis_complete"] = bool(cal_ok), bool(lap_ok)
    result["node3_sampled"] = all(p.get(k) is True for p in (cal, lap) for k in ("node3_before", "node3_after"))
    if kind == "control":
        if cfg.get("with_benign"):
            sent = all(p.get("node1_exit") == 0 and p.get("client_fetched") for p in (cal, lap))
            result["stimulus_complete"] = bool(sent and timing_ok(cal.get("client")) and timing_ok(lap.get("client")))
        else:
            result["stimulus_complete"] = True
        result["arrival_proof"], result["compare"] = "not_applicable", "not_applicable"
    else:
        sent = all(p.get("node1_exit") == 0 and p.get("client_fetched") for p in (cal, lap))
        result["stimulus_complete"] = bool(sent and timing_ok(cal.get("client")) and timing_ok(lap.get("client")))
        if kind == "dns" and not cfg.get("verify_dns"):
            result["arrival_proof"] = "not_applicable"
            if sent and not isinstance(runner, DryRunner):
                cmp_ = runner.run([sys.executable, str(HERE / "node2_recorder.py"), "compare", "--calibrate-dir", str(run_dir / "calibrate"),
                                   "--lapis-dir", str(run_dir / "lapis"), "--client-json", lap["client"],
                                   "--out", str(run_dir / "compare.json")])
                result["compare"] = "PASS" if cmp_.returncode == 0 else "not_applicable"
            else:
                result["compare"] = "not_applicable"
        elif offset is None or not sent:
            result["arrival_proof"] = result["compare"] = "FAIL"
        else:
            ver = runner.run([sys.executable, str(HERE / "node2_recorder.py"), "verify", "--run-dir", str(run_dir / "calibrate"),
                              "--client-json", cal["client"], "--offset-ns", str(offset["offset_ns"]),
                              "--bound-ns", str(offset["bound_ns"])])
            result["arrival_proof"] = "PASS" if ver.returncode == 0 else "FAIL"
            cmp_ = runner.run([sys.executable, str(HERE / "node2_recorder.py"), "compare", "--calibrate-dir", str(run_dir / "calibrate"),
                               "--lapis-dir", str(run_dir / "lapis"), "--client-json", lap["client"],
                               "--out", str(run_dir / "compare.json")])
            result["compare"] = "PASS" if cmp_.returncode == 0 else "FAIL"
    log = lap.get("log")
    if isinstance(runner, DryRunner):
        result["lapis_log_valid"] = True
    else:
        try:
            summary = lapis_campaign.parse_lapis_jsonl(log) if log else None
        except (OSError, ValueError) as exc:
            summary = None
            result["lapis_log_error"] = str(exc)
        result["lapis_log_valid"] = bool(summary and summary["evidence_valid"] and summary["enforce"] is bool(job["enforce"]))
        if summary:
            result["lapis_verdict_totals"] = summary["verdict_totals"]
            if summary.get("class_totals"):
                result["lapis_class_totals"] = summary["class_totals"]
    if isinstance(runner, DryRunner):
        result["status"] = "DRY_RUN"
    else:
        result["status"] = job_eligible(result)
        save(run_dir / "result.json", result)
        if cfg.get("prune_pcaps"):
            prune_run_pcaps(run_dir)
    return result


def select_jobs(plan, ids, run_all):
    jobs = plan["jobs"]
    if run_all:
        return jobs
    wanted = {j["id"]: j for j in jobs}
    missing = [i for i in ids if i not in wanted]
    if not ids or missing:
        raise ValueError(f"select jobs with --job-id (unknown: {missing}) or --all")
    return [wanted[i] for i in ids]


def cmd_check(cfg, runner):
    problems = []
    for name in ("node1", "node3"):
        if runner.ssh(cfg[name], ["true"], timeout=15).returncode != 0:
            problems.append(f"{name}: ssh failed")
    if runner.ssh(cfg["node3"], ["test", "-r", cfg["node3_state"]], timeout=15).returncode != 0:
        problems.append("node3: counter file not readable (is node3_service.py running?)")
    if runner.ssh(cfg["node1"], ["test", "-r", f"{cfg['remote_dir']}/node1_gen.py"], timeout=15).returncode != 0:
        problems.append("node1: node1_gen.py missing in --remote-dir")
    for rel in (cfg["lapis_obj"], cfg["lapis_run"]):
        if not isinstance(runner, DryRunner) and not Path(rel).exists():
            problems.append(f"node2: {rel} missing")
    print(json.dumps(dict(ok=not problems, problems=problems)))
    return 0 if not problems else 1


def build_parser():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("action", choices=("check", "run", "summarize"))
    p.add_argument("--env", default=None, help="optional path to custom config.env file")
    p.add_argument("--node1", default=env.get_env("LAPIS_NODE1_SSH"))
    p.add_argument("--node3", default=env.get_env("LAPIS_NODE3_SSH"))
    p.add_argument("--node1-iface", dest="node1_iface", default=env.get_env("LAPIS_NODE1_IFACE"))
    p.add_argument("--outside", default=env.get_env("LAPIS_NODE2_OUTSIDE_IF"))
    p.add_argument("--inside", default=env.get_env("LAPIS_NODE2_INSIDE_IF"))
    p.add_argument("--dst-mac", dest="dst_mac", default=env.get_env("LAPIS_NODE2_OUTSIDE_MAC"),
                   help="MAC of Node2's outside interface")
    p.add_argument("--remote-dir", dest="remote_dir", default=env.get_env("LAPIS_REMOTE_DIR"),
                   help="absolute path of testbed/node1 on Node1")
    p.add_argument("--lapis-obj", dest="lapis_obj", default=env.get_env("LAPIS_OBJ"))
    p.add_argument("--lapis-run", dest="lapis_run", default=env.get_env("LAPIS_RUN_BIN"))
    p.add_argument("--node3-state", dest="node3_state", default=env.get_env("LAPIS_NODE3_STATE", "/run/lapis-node3.json"))
    p.add_argument("--require-native", action="store_true",
                   default=bool(env.get_env_int("LAPIS_REQUIRE_NATIVE", 0)))
    p.add_argument("--with-benign", action="store_true", help="run benign probes concurrently during passes")
    p.add_argument("--benign-cfg", default=None, help="remote JSON path on Node1 for benign probe credentials")
    p.add_argument("--verify-dns", action="store_true", help="run PCAP reflection verification on DNS arms")
    p.add_argument("--model", choices=("r", "dt", "rf", "mlp", "prop-dt", "prop-rf", "prop-mlp"), default=None,
                   help="override LAPIS detection model passed to lapis_run")
    p.add_argument("--window-ms", type=int, default=None,
                   help="override LAPIS window_ns in milliseconds (100..60000)")
    p.add_argument("--cooldown-s", type=float, default=2.0,
                   help="recovery pause in seconds between passes (0..300, default: 2.0)")
    p.add_argument("--prune-pcaps", action="store_true",
                   help="delete raw .pcap captures after verify/compare complete (keeps JSON evidence)")
    p.add_argument("--resume", action="store_true",
                   help="skip runs already completed with PASS/PARTIAL and clean up partial failed dirs")
    p.add_argument("--fail-fast", action="store_true",
                   help="stop immediately if LAPIS fails to start or exits non-zero on any job")
    p.add_argument("--plan", type=Path)
    p.add_argument("--job-id", action="append", default=[])
    p.add_argument("--all", action="store_true")
    p.add_argument("--runs-dir", type=Path)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--isolated-confirmed", action="store_true")
    return p


def summarize(runs_dir):
    rows = []
    pcap_index = []
    for path in sorted(Path(runs_dir).glob("*/result.json")):
        r = json.loads(path.read_text())
        rows.append({k: r.get(k) for k in ("id", "run_id", "status", "arrival_proof", "compare", "lapis_log_valid")})
        run_folder = path.parent
        for phase in ("calibrate", "lapis"):
            m_path = run_folder / phase / "manifest.json"
            if m_path.is_file():
                try:
                    m = json.loads(m_path.read_text())
                    pcap_index.append(dict(run_id=r.get("run_id"), phase=phase, profile=m.get("profile"),
                                           complete=m.get("complete"), captures=m.get("captures")))
                except (OSError, ValueError):
                    pass
    counts = {}
    for r in rows:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    out = dict(counts=counts, runs=rows)
    if pcap_index:
        out["pcap_index"] = pcap_index
    return out


def fail_fast_reason(cfg, job, res):
    """Return failure reason when a job breaks execution or benign data-quality invariants."""
    if res.get("status") == "DRY_RUN":
        return None
    passes = res.get("passes") or {}
    lap = passes.get("lapis") or {}
    cal = passes.get("calibrate") or {}
    if lap.get("lapis_started") is not True or lap.get("lapis_exit") != 0:
        return f"lapis_started={lap.get('lapis_started')}, lapis_exit={lap.get('lapis_exit')}"
    if not res.get("lapis_log_valid"):
        return "lapis_log_valid=False"
    if res.get("status") not in ("PASS", "PARTIAL"):
        return f"status={res.get('status')}"
    if cfg.get("with_benign") and cfg.get("node3"):
        exp_probe = max(1, min(90, int(round(job["phase_seconds"])))) * 10
        min_probe_ok = int(round(exp_probe * 0.9))
        for pname, p in (("calibrate", cal), ("lapis", lap)):
            if p.get("dns_probe_exit") != 0:
                return f"{pname} dns_probe_exit={p.get('dns_probe_exit')}"
            if p.get("dns_probe_total") != exp_probe:
                return f"{pname} dns_probe_total={p.get('dns_probe_total')} != {exp_probe}"
            if (p.get("dns_probe_ok") or 0) < min_probe_ok:
                return f"{pname} dns_probe_ok={p.get('dns_probe_ok')} < {min_probe_ok}"
        cls4_pkts = ((res.get("lapis_class_totals") or {}).get("dns") or {}).get("off_pkts")
        if cls4_pkts is None or cls4_pkts < min_probe_ok:
            return f"lapis cls4(dns) off_pkts={cls4_pkts} < {min_probe_ok}"
    return None


def main(argv=None, runner=None):
    args = build_parser().parse_args(argv)
    if args.env:
        env.load_env(args.env, override=True)
    if args.action == "summarize":
        print(json.dumps(summarize(args.runs_dir), indent=2))
        return 0
    cfg = validate_cfg({k: getattr(args, k) for k in ("node1", "node3", "node1_iface", "outside", "inside", "dst_mac",
                                                      "remote_dir", "lapis_obj", "lapis_run", "node3_state")})
    if args.window_ms is not None and not 100 <= args.window_ms <= 60000:
        raise SystemExit("--window-ms must be 100..60000")
    if not 0.0 <= args.cooldown_s <= 300.0:
        raise SystemExit("--cooldown-s must be 0..300")
    cfg["require_native"] = args.require_native
    cfg["with_benign"] = args.with_benign
    cfg["benign_cfg"] = args.benign_cfg
    cfg["verify_dns"] = args.verify_dns
    cfg["model"] = args.model
    cfg["window_ms"] = args.window_ms
    cfg["cooldown_s"] = args.cooldown_s
    cfg["prune_pcaps"] = args.prune_pcaps
    cfg["resume"] = args.resume
    cfg["fail_fast"] = args.fail_fast
    runner = runner or (DryRunner() if args.dry_run else Runner())
    if args.action == "check":
        return cmd_check(cfg, runner)
    if not args.isolated_confirmed:
        raise SystemExit("Refusing to transmit without --isolated-confirmed (operator confirms the lab is isolated)")
    if not args.plan or not args.runs_dir:
        raise SystemExit("--plan and --runs-dir are required for `run`")
    plan = json.loads(args.plan.read_text())
    if plan.get("abi") != 10:
        raise SystemExit("plan ABI must be 10")
    if cfg["model"] is None and plan.get("model"):
        cfg["model"] = plan["model"]
    if cfg["window_ms"] is None and plan.get("window_ms") is not None:
        cfg["window_ms"] = plan["window_ms"]
    jobs = select_jobs(plan, args.job_id, args.all)
    results = []
    for job in jobs:
        res = run_job(cfg, job, args.runs_dir, runner, args.plan)
        results.append(res)
        print(json.dumps({k: res[k] for k in ("id", "run_id", "status", "arrival_proof", "compare", "lapis_log_valid")}))
        reason = fail_fast_reason(cfg, job, res) if args.fail_fast else None
        if reason:
            print(f"FAIL-FAST: stopping campaign after {res.get('run_id')} ({reason})",
                  file=sys.stderr)
            return 1
    return 0 if all(r["status"] in ("PASS", "PARTIAL", "DRY_RUN") for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())

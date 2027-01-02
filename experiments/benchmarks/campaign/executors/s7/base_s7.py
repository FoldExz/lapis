"""Base executor for S7 CGNAT and low-rate pulsing ablation scenarios."""

from __future__ import annotations

import json
import shlex
import time

from ..base import (
    RunContext,
    ScenarioExecutor,
    _abort_remote_popen,
    _run_node1_script,
    _ssh_popen_opts,
)
from ..runtime import (
    _extract_daemon_window_records,
    _is_macro_only_engine,
    _read_jsonl_lines,
    fetch_all_ddos_sources,
    parse_ddos_status,
    read_verified_host_count,
    run_lapisctl,
    wait_for,
)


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
        t_warmup_start = monotonic()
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

            ready_ok = wait_for(_check_ready, timeout=float(warmup_limit_s), runner=runner, step=0.5)
            if ready_ok and run["engine"].startswith("lapis-two-tier-"):
                # AUD-S71-WARMUP-SETTLE: Ensure >=12s clean benign warmup after pop_ready_obs>=128
                # so population mu/mad and LODA base_hist stabilize across normal+power-user cycles
                # (eliminating premature 6s boundary seed variance without altering thresholds).
                rem_warm = min(12.0, float(warmup_limit_s)) - (monotonic() - t_warmup_start)
                if rem_warm > 0.0:
                    runner.sleep(rem_warm)
                    _check_ready()
            elif is_macro_only and ready_ok:
                # AUD-S7-02: Give macro-only symmetric ~10s warmup matching comparators so macro normalizer warms.
                runner.sleep(min(8.0, float(warmup_limit_s)))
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
            _abort_remote_popen(runner, cfg, gen_proc, remote_out)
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

    # Build real per-source classification from actual per-IP telemetry + inspect ddos sources.
    # Separate enforcement (`block`) per-source predictions (`block_fpr`, primary micro_source.fpr)
    # from duration-unbiased per-source-epoch transient `probation` occupancy so long 300s sustain
    # windows do not accumulate ever-probation noise into micro_source.fpr.
    raw_tel_lines = _read_jsonl_lines(handle.log_path, runner=runner) if handle.is_lapis else []
    records = _extract_daemon_window_records(raw_tel_lines) if handle.is_lapis else []
    timed = [rec for rec in records if rec["t"] is not None]
    sustain_win_epochs = sorted({
        int(rec["epoch"])
        for rec in timed
        if rec.get("epoch") is not None and t_sustain_start <= float(rec["t"]) <= t_sustain_end
    })
    flagged_by_ip = {row["ip"]: dict(row) for row in ddos_sources_sustain if "ip" in row}
    _act_rank = {"pass": 0, "probation": 1, "block": 2}
    pre_sustain_state: dict[str, str] = {}
    sustain_transitions: dict[str, list[tuple[int, float, str, str]]] = {}
    for raw in raw_tel_lines:
        try:
            entry = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(entry, dict) or entry.get("ev") != "v5_src":
            continue
        ip = str(entry.get("src_ip") or "").strip()
        act = str(entry.get("src_action") or "").strip()
        prev_act = str(entry.get("prev_src_action") or "").strip()
        if not ip or act not in _act_rank:
            continue
        ts = entry.get("t")
        ep_raw = entry.get("epoch")
        ep_val = int(ep_raw) if isinstance(ep_raw, (int, float)) else None
        if isinstance(ts, (int, float)):
            ts_f = float(ts)
            if ts_f < t_sustain_start:
                pre_sustain_state[ip] = act
                continue
            if ts_f > t_sustain_end:
                continue
        else:
            ts_f = t_sustain_start
        if ep_val is not None:
            sustain_transitions.setdefault(ip, []).append((ep_val, ts_f, act, prev_act))
        if act not in {"probation", "block"}:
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

    def _source_epoch_occupancy(ip: str) -> tuple[int, int]:
        """Count (probation_epochs, block_epochs) for `ip` across sustain_win_epochs."""
        if not sustain_win_epochs:
            return 0, 0
        trans = sorted(sustain_transitions.get(ip) or (), key=lambda item: (item[0], item[1]))
        if not trans:
            state = pre_sustain_state.get(ip, "pass")
            if state == "probation":
                return len(sustain_win_epochs), 0
            if state == "block":
                return 0, len(sustain_win_epochs)
            return 0, 0
        state = pre_sustain_state.get(ip)
        if state not in _act_rank:
            first_prev = trans[0][3]
            state = first_prev if first_prev in _act_rank else "pass"
        prob_ep = 0
        blk_ep = 0
        idx = 0
        n_trans = len(trans)
        for ep in sustain_win_epochs:
            while idx < n_trans and trans[idx][0] <= ep:
                state = trans[idx][2]
                idx += 1
            if state == "probation":
                prob_ep += 1
            elif state == "block":
                blk_ep += 1
        return prob_ep, blk_ep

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
    benign_prob_epochs = 0
    benign_block_epochs = 0
    bot_prob_epochs = 0
    bot_block_epochs = 0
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
        p_ep, b_ep = _source_epoch_occupancy(ip)
        benign_prob_epochs += p_ep
        benign_block_epochs += b_ep
        # Primary micro prediction reflects enforcement (`block`) only, separating transient probation.
        src_preds.append(1 if act == "block" else 0)
        src_scores.append(float(flagged["loda_score"]) / 1000.0 if flagged and "loda_score" in flagged else 0.0)
    for ip, st in sorted(bot_per_ip.items()):
        src_labels.append(1)
        flagged = flagged_by_ip.get(ip)
        act = str(flagged.get("action") or "pass") if flagged else "pass"
        if act == "block":
            enforced_bot_blocked += 1
        elif act == "probation":
            enforced_bot_probation += 1
        p_ep, b_ep = _source_epoch_occupancy(ip)
        bot_prob_epochs += p_ep
        bot_block_epochs += b_ep
        # Primary micro prediction reflects enforcement (`block`) only, separating transient probation.
        src_preds.append(1 if act == "block" else 0)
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
        if not timed:
            raise RuntimeError(f"{scenario} missing timestamped daemon telemetry for macro classification")
        n_cgnat = len(cgnat_per_ip)
        n_bots = len(bot_per_ip)
        n_sustain_ep = len(sustain_win_epochs)
        benign_src_ep = n_cgnat * n_sustain_ep
        bot_src_ep = n_bots * n_sustain_ep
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
                "block_fpr": (collateral_blocked / n_cgnat) if n_cgnat > 0 else None,
                "ever_probation_fpr": (collateral_probation / n_cgnat) if n_cgnat > 0 else None,
                "any_flag_ever_fpr": ((collateral_blocked + collateral_probation) / n_cgnat) if n_cgnat > 0 else None,
                "probation_source_epoch_fpr": (benign_prob_epochs / benign_src_ep) if benign_src_ep > 0 else None,
                "block_source_epoch_fpr": (benign_block_epochs / benign_src_ep) if benign_src_ep > 0 else None,
                "benign_probation_epochs": benign_prob_epochs,
                "benign_block_epochs": benign_block_epochs,
                "benign_source_epochs": benign_src_ep,
                "bot_probation_epochs": bot_prob_epochs,
                "bot_block_epochs": bot_block_epochs,
                "bot_source_epochs": bot_src_ep,
                "sustain_epochs": n_sustain_ep,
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



class BaseS7Executor(ScenarioExecutor):
    check_ml_ready_post = True

    def execute(self, ctx: RunContext) -> dict:
        return _exec_s7(
            ctx.protocol, ctx.run, ctx.handle, ctx.cfg, ctx.runner, ctx.work_dir,
            monotonic=ctx.monotonic,
        )

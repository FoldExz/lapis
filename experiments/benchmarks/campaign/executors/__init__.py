"""Live S1-S11 scenario executor package (Clean Architecture + GoF Template Method)."""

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

from .base import (
    RunContext,
    ScenarioExecutor,
    _RemoteProbeHandle,
    _abort_remote_popen,
    _abort_remote_probe_loop,
    _build_remote_probe_argv,
    _collect_security_timing,
    _finish_remote_probe_loop,
    _parse_probe_output,
    _record_generator_output_text,
    _record_generator_report,
    _require_iperf_report,
    _require_service_latency,
    _run_node1_script,
    _run_node1_traffic,
    _run_remote_probe_loop,
    _ssh_popen_opts,
    _start_remote_probe_loop,
    _wait_lapis_ml_warmup,
    remote_probe_loop,
)
from .runtime import (
    _BURST_MAX_DRIFT_PCT,
    _BURST_MAX_SEND_ERR_FRAC,
    _CLS_INDEX,
    _CLS_NAMES,
    _COMMON_DIR,
    _KV_INT_RE,
    _KV_STR_RE,
    _MACRO_ENGINE_INDEX,
    _MACRO_REPORT_NAMES,
    _MODE_NUM_TO_STATE,
    _MORPH_MAX_DRIFT_PCT,
    _SEEDED_GENERATORS,
    _TC_DROP_RE,
    _TRAFFIC_UNSEEDED_MODES,
    _TSTATE_WINDOW_GEN_OFFSET,
    _MICRO_MAX_MAD,
    _MICRO_POP_NORM_STRUCT,
    _XDP_FILTER_DISJOINT_V4_SCENARIOS,
    _XDP_FILTER_DISJOINT_V6_SCENARIOS,
    DEFAULT_ATTACKER_IPS,
    DEFAULT_BENCHMARK_HISTORY,
    DEFAULT_CGROUP_PATH,
    DEFAULT_CONFIG_PATH,
    DEFAULT_PIN_DIR,
    DEFAULT_WEBUI_HEALTH,
    IFACE_RE,
    SETUP_SCRIPT,
    DryRunner,
    EngineHandle,
    LapisCtlError,
    Runner,
    _build_disjoint_attacker_pool,
    _build_disjoint_attacker_pool_v6,
    _build_micro_source_classification,
    _cleanup_orphan_baselines,
    _cleanup_orphan_lapis_run,
    _commit_and_confirm,
    _extract_cb_jsonl_lines,
    _extract_daemon_epochs,
    _extract_daemon_window_records,
    _extract_generator_attacker_ips,
    _extract_tx_packets,
    _find_child_pids,
    _find_lapis_pids_by_socket,
    _hook,
    _hw_spec,
    _hw_tx_threads,
    _is_macro_only_engine,
    _kill_lapis_process_hard,
    _max_core_steal,
    _max_core_utilization,
    _parse_driver_stats,
    _parse_int_lines,
    _parse_int_lines_strict,
    _parse_json_stdout,
    _parse_ok_json,
    _parse_proc_snmp_ip,
    _parse_proc_synproxy,
    _parse_tc_qdisc_drops,
    _read_jsonl_lines,
    _recover_between_passes_fn,
    _reset_work_dir,
    _source_ip_ground_truth,
    _summarize_lapis_telemetry,
    _udp_queue_drops,
    _xdp_filter_attacker_ips,
    activate_engine,
    align_lapis_runtime,
    bpf_metrics,
    build_lapis_command,
    build_packet_reconciliation,
    capture_boundary_snapshots,
    capture_ethtool_k,
    capture_nic_provenance,
    detach_stale_xdp,
    ensure_static_neighbors,
    fetch_all_ddos_sources,
    is_lapis_engine,
    lab_env,
    labutil,
    lapisctl_cmd,
    load_testbed_config,
    parse_acl_policy_rule_count,
    parse_acl_stats,
    parse_ddos_sources,
    parse_ddos_sources_page,
    parse_ddos_sources_with_meta,
    parse_ddos_status,
    prepare_node1_known_hosts,
    probe_oob_management,
    read_node1_tx_snapshot,
    read_node2_snapshot,
    read_node3_snapshot,
    read_oob_service_telemetry,
    read_macro_baseline,
    read_macro_baseline_state,
    read_micro_pop_norm,
    read_ml_window_gen_id,
    read_verified_host_count,
    recover_between_passes,
    reset_bpf_pin_dir,
    resolve_binary,
    resolve_bpf_object,
    restore_system_lapisd,
    run_lapisctl,
    run_preflight_check,
    runner_util,
    stop_system_lapisd,
    switch_testbed_topology,
    sync_node1_bundle,
    target_saturation,
    terminate_process,
    verify_benign_probes_preflight,
    wait_for,
)
from .s1 import EXECUTORS as _S1_EXECUTORS, _exec_s1_1, _exec_s1_2, _exec_s1_3
from .s2 import EXECUTORS as _S2_EXECUTORS, _exec_s2
from .s3 import EXECUTORS as _S3_EXECUTORS, LegacyS33Executor, _exec_s3, _reflectors_active
from .s4 import (
    EXECUTORS as _S4_EXECUTORS,
    _count_tcpdump_oversize,
    _exec_s4,
    _measure_s4_gro_pass,
    _parse_ethtool_gro_coalesced,
)
from .s5 import EXECUTORS as _S5_EXECUTORS, _exec_s5
from .s6 import (
    EXECUTORS as _S6_EXECUTORS,
    _exec_s6,
    _measure_acl_matrix,
    _preload_lapis_s6_2_rules,
    _probe_acl_matrix,
)
from .s7 import EXECUTORS as _S7_EXECUTORS, _exec_s7
from .s8 import (
    EXECUTORS as _S8_EXECUTORS,
    _audit_spoofed_attack_micro_na,
    _classification_from_layer1_summary,
    _exec_s8,
    _s8_benign_roster,
)
from .s9 import EXECUTORS as _S9_EXECUTORS, _exec_s9_2, _parse_sock_ops_established
from .s10 import EXECUTORS as _S10_EXECUTORS, _exec_s10
from .s11 import (
    EXECUTORS as _S11_EXECUTORS,
    _exec_s11,
    _sample_map_entries,
    _sample_process_resources,
)

REGISTRY: dict[str, ScenarioExecutor] = {
    **_S1_EXECUTORS,
    **_S2_EXECUTORS,
    **_S3_EXECUTORS,
    **_S4_EXECUTORS,
    **_S5_EXECUTORS,
    **_S6_EXECUTORS,
    **_S7_EXECUTORS,
    **_S8_EXECUTORS,
    **_S9_EXECUTORS,
    **_S10_EXECUTORS,
    **_S11_EXECUTORS,
}

_LEGACY_S33_EXECUTOR = LegacyS33Executor()


def get_executor(scenario: str) -> ScenarioExecutor:
    """Lookup the registered ScenarioExecutor for a scenario ID (with legacy S3.3 handling)."""
    executor = REGISTRY.get(scenario)
    if executor is not None:
        return executor
    if scenario == "S3.3":
        return _LEGACY_S33_EXECUTOR
    raise ValueError(f"unsupported live scenario: {scenario}")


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

    executor = get_executor(scenario)
    ctx = RunContext(
        protocol=protocol,
        run=run,
        cfg=cfg,
        runner=runner,
        work_dir=work_dir,
        hardware_profile=hardware_profile,
        monotonic=monotonic,
        soak_options=soak_options,
        topology=topology,
        is_lapis=is_lapis,
    )
    switched_to_host = False
    try:
        if topology == "host":
            # Mark BEFORE invoking switch_testbed_topology so even a mid-switch timeout/SIGTERM
            # guarantees finally: restores inline-3vm (never stranding node2 with ens20 DOWN).
            switched_to_host = True
            sw = _hook("switch_testbed_topology", switch_testbed_topology)(runner, cfg, "host-2vm")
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
            _hook("prepare_node1_known_hosts", prepare_node1_known_hosts)(runner, cfg, topology="host")

        cooldown_report: dict | None = None
        if topology != "offline":
            _hook("_cleanup_orphan_lapis_run", _cleanup_orphan_lapis_run)(runner, cfg)
            _hook("_cleanup_orphan_baselines", _cleanup_orphan_baselines)(runner)
            _hook("detach_stale_xdp", detach_stale_xdp)(runner, cfg, topology=topology)
            default_cooldown = 20.0 if hardware_profile == "bare_metal_multi_queue" else 10.0
            raw_cooldown = cfg.get("inter_run_cooldown_s")
            cooldown_s = float(default_cooldown if raw_cooldown is None else raw_cooldown)
            quiescence_cfg_overrides = {
                k: cfg[k]
                for k in (
                    "quiescence_poll_s",
                    "quiescence_max_idle_pps",
                    "quiescence_max_cpu_busy_pct",
                    "quiescence_max_softirq_pct",
                    "quiescence_max_steal_pct",
                    "quiescence_max_time_wait",
                    "quiescence_max_syn_recv",
                )
                if cfg.get(k) is not None
            }
            cooldown_report = _recover_between_passes_fn()(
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
                    **quiescence_cfg_overrides,
                },
                runner,
            )

        preflight = _hook("run_preflight_check", run_preflight_check)(runner, cfg, topology)
        if not preflight["ok"] and topology != "offline" and not isinstance(runner, DryRunner):
            target_mode = "host-2vm" if topology == "host" else "inline-3vm"
            initial_err = preflight.get("stderr", "")
            sw_heal = _hook("switch_testbed_topology", switch_testbed_topology)(runner, cfg, target_mode)
            if sw_heal.returncode == 0:
                _hook("prepare_node1_known_hosts", prepare_node1_known_hosts)(runner, cfg, topology=topology)
                healed_pf = _hook("run_preflight_check", run_preflight_check)(runner, cfg, topology)
                preflight = {
                    **healed_pf,
                    "preflight_recovered": bool(healed_pf["ok"]),
                    "preflight_heal_attempted": True,
                    "initial_preflight_stderr": initial_err,
                }
            else:
                preflight = {
                    **preflight,
                    "preflight_recovered": False,
                    "preflight_heal_attempted": True,
                    "preflight_heal_rc": sw_heal.returncode,
                }
        ethtool_k = _hook("capture_ethtool_k", capture_ethtool_k)(runner, cfg, topology) if preflight["ok"] else {}
        nic_config = _hook("capture_nic_provenance", capture_nic_provenance)(runner, cfg, topology) if preflight["ok"] else {}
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
        ctx.ethtool_k = ethtool_k

        try:
            executor.pre_activate(ctx)
            suricata_before: dict = {}
            ml_warmup_info: dict | None = None
            final_pop_ready_obs = 0
            orch_cpu_t0 = time.process_time()
            with activate_engine(protocol, run, work_dir=work_dir, cfg=cfg, runner=runner) as handle:
                ctx.handle = handle
                lapis_log_path = handle.log_path
                if (
                    executor.needs_ml_warmup
                    and is_lapis
                    and run["engine"].startswith("lapis-two-tier-")
                    and topology != "offline"
                ):
                    ml_warmup_info = _wait_lapis_ml_warmup(
                        runner, cfg, handle, run["engine"], work_dir=work_dir,
                    )
                if topology != "offline" and not executor.skip_static_neighbors:
                    ensure_static_neighbors(runner, cfg, topology)
                # AUD-S41-MLDV2-SETTLE: wait symmetrically after engine attach so virtio/TAP
                # multicast (MLDv2) reports emitted at t~+0.1..0.8s settle before n2_b.
                post_attach_settle_s = float(cfg.get("post_attach_settle_s", 1.2))
                if topology != "offline" and post_attach_settle_s > 0:
                    runner.sleep(post_attach_settle_s)
                executor.pre_snapshot(ctx)
                t_cpu_b = monotonic()
                n1_b, n2_b, n3_b = capture_boundary_snapshots(
                    runner, cfg, is_lapis=is_lapis, topology=topology,
                )
                if run["engine"] in {"suricata", "suricata-tuned"} and topology != "offline":
                    suricata_before = baselines.read_suricata_stats(work_dir)
                t_start = monotonic()
                payload = executor.execute(ctx)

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
                t_cpu_a = monotonic()
                executor.post_snapshot(ctx, payload)
        finally:
            executor.cleanup(ctx)

        elapsed = max(0.001, t_work_end - t_start)
        cpu_elapsed = (t_cpu_a - t_cpu_b) if t_cpu_a > t_cpu_b else elapsed
        orch_cpu_pct = round(100.0 * max(0.0, time.process_time() - orch_cpu_t0) / elapsed, 3)
        baseline_diag = (
            None if is_lapis or topology == "offline"
            else baselines.collect_baseline_diag(
                run["engine"], work_dir,
                before_diag={"suricata_stats": suricata_before} if suricata_before else None,
            )
        )
        measurements = dict(payload.get("extra_measurements") or {})
        active_attack_s = None
        if payload.get("attack_sustain_s") is not None and float(payload["attack_sustain_s"]) > 0.5:
            active_attack_s = float(payload["attack_sustain_s"])
        elif payload.get("attack_onset_s") is not None and payload.get("attack_stop_s") is not None:
            _dur = float(payload["attack_stop_s"]) - float(payload["attack_onset_s"])
            if _dur > 0.5:
                active_attack_s = _dur
        def _node_elapsed(nb: dict, na: dict) -> float:
            tb, ta = nb.get("proc_stat_ts"), na.get("proc_stat_ts")
            return (ta - tb) if (tb is not None and ta is not None and ta > tb) else cpu_elapsed

        calibration = {
            **target_saturation(
                n2_b, n2_a, n3_b, n3_a, topology=topology, n1_before=n1_b, n1_after=n1_a,
                seconds=elapsed,
                node2_seconds=_node_elapsed(n2_b, n2_a),
                node3_seconds=_node_elapsed(n3_b, n3_a),
                active_s=active_attack_s,
            ),
            "unexpected_crash": engine_crash,
        }

        if topology != "offline":
            pkt_args, gen_cal = build_packet_reconciliation(
                n1_b, n1_a, n2_b, n2_a, n3_b, n3_a,
                seconds=elapsed, topology=topology, is_lapis=is_lapis, baseline_diag=baseline_diag,
                layer_comparable=executor.layer_comparable,
                segmentation_note=executor.segmentation_note,
            )
            calibration["generator"] = gen_cal
            calibration["generator_reports"] = list(cfg.pop("_gen_reports", []))
            probe_payload = payload.get("probe") if isinstance(payload.get("probe"), dict) else {}
            calibration["probe_client_config_errors"] = int(probe_payload.get("client_config_errors", 0) or 0)
            calibration["probe_generator_misses"] = int(probe_payload.get("generator_misses", 0) or 0)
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
                if executor.l2_local_scenario and int(payload.get("attack_offered", 0)) > 0:
                    arp_rx_est = None if not executor.l2_use_why_arp else d_arp
                    if arp_rx_est is None:
                        rx_frac = min(1.0, pkt_args["rx"] / pkt_args["offered"]) if pkt_args["offered"] > 0 else 1.0
                        if executor.l2_local_arp_fraction is not None:
                            arp_rx_est = min(pkt_args["rx"], int(round(int(payload["attack_offered"]) * executor.l2_local_arp_fraction * rx_frac)))
                        elif int(payload.get("arp_offered", 0) or 0) > 0:
                            arp_rx_est = min(pkt_args["rx"], int(round(int(payload["arp_offered"]) * rx_frac)))
                    if arp_rx_est is not None:
                        pkt_args["l2_local_offered"] = arp_rx_est
                        # L3/L4-only engines (all non-LAPIS comparators incl. xdpfw/xdp-filter) never drop L2 ARP.
                        if not is_lapis:
                            pkt_args["l2_dropped_explicit"] = 0
                        elif is_lapis and executor.l2_use_why_arp and isinstance(n2_b.get("why"), dict) and isinstance(n2_a.get("why"), dict):
                            arp_b = sum(
                                int(v) for k, v in (n2_b["why"].get("arp") or {}).items()
                                if k in bpf_metrics.DROP_WHY_NAMES
                            )
                            arp_a = sum(
                                int(v) for k, v in (n2_a["why"].get("arp") or {}).items()
                                if k in bpf_metrics.DROP_WHY_NAMES
                            )
                            if arp_a >= arp_b:
                                pkt_args["l2_dropped_explicit"] = min(pkt_args["dut_dropped"], arp_a - arp_b)
                elif executor.check_parasitic_arp and d_arp is not None and d_arp > 200:
                    calibration["parasitic_arp_leak"] = True
                if executor.rfc_kernel_drop_fraction is not None and int(payload.get("attack_offered", 0)) > 0:
                    # Attribute RFC-mandated IPv6 kernel drops (e.g. S5.2 RH0 RFC 5095 + ::1 RFC 4291)
                    # separately from L2 local multicast so they are never charged to dut_overload_loss_excl_l2.
                    snmp6_b = n2_b.get("ip6_snmp") if isinstance(n2_b.get("ip6_snmp"), dict) else {}
                    snmp6_a = n2_a.get("ip6_snmp") if isinstance(n2_a.get("ip6_snmp"), dict) else {}
                    rfc_drops = None
                    rfc_src = None
                    if ("Ip6InHdrErrors" in snmp6_b and "Ip6InHdrErrors" in snmp6_a
                            and "Ip6InAddrErrors" in snmp6_b and "Ip6InAddrErrors" in snmp6_a):
                        d_hdr = int(snmp6_a["Ip6InHdrErrors"]) - int(snmp6_b["Ip6InHdrErrors"])
                        d_addr = int(snmp6_a["Ip6InAddrErrors"]) - int(snmp6_b["Ip6InAddrErrors"])
                        if d_hdr >= 0 and d_addr >= 0:
                            rfc_drops = min(pkt_args["rx"], d_hdr + d_addr)
                            rfc_src = "node2.snmp6.Ip6InHdrErrors+Ip6InAddrErrors"
                            prov = pkt_args.get("counter_provenance")
                            if isinstance(prov, dict):
                                prov["node2_ip6_in_hdr_errors"] = d_hdr
                                prov["node2_ip6_in_addr_errors"] = d_addr
                    if rfc_drops is None and not is_lapis:
                        rx_frac = min(1.0, pkt_args["rx"] / pkt_args["offered"]) if pkt_args["offered"] > 0 else 1.0
                        rfc_drops = min(
                            pkt_args["rx"],
                            int(round(int(payload["attack_offered"]) * executor.rfc_kernel_drop_fraction * rx_frac)),
                        )
                        rfc_src = "scenario_rfc_fraction"
                    if rfc_drops is not None:
                        pkt_args["rfc_kernel_drops"] = int(pkt_args.get("rfc_kernel_drops", 0) or 0) + rfc_drops
                        prov = pkt_args.get("counter_provenance")
                        if isinstance(prov, dict) and rfc_src:
                            prov["rfc_kernel_drops_source"] = rfc_src
                measurements.setdefault("packet", pkt_args)
                if not payload.get("omit_default_security"):
                    probe = payload.get("probe") or {}
                    benign_ok = int(probe.get("completed", 0))
                    benign_att = int(probe.get("attempted", 0))
                    if benign_att <= 0:
                        raise RuntimeError("zero benign probe attempts recorded (zero-fabrication gate)")
                    atk_off = int(payload.get("attack_offered", 0))
                    atk_drop = min(atk_off, pkt_args["dut_dropped"]) if atk_off > 0 else 0
                    vfrag_off = int(payload.get("valid_frag_offered", 0) or 0)
                    if vfrag_off > 0 and payload.get("valid_frag_dropped") is not None:
                        vfrag_drop = min(vfrag_off, max(0, int(payload["valid_frag_dropped"])))
                    else:
                        vfrag_drop = min(vfrag_off, pkt_args["dut_dropped"]) if vfrag_off > 0 else 0
                    sec_entry = {
                        "pure_benign": [benign_ok, benign_att],
                        "cgnat_benign": [0, 0],
                        "attack": [atk_drop, atk_off],
                        "collateral": [vfrag_drop, vfrag_off] if vfrag_off > 0 else [0, 0],
                    }
                    if vfrag_off > 0:
                        payload.setdefault("observations", {}).update({
                            "valid_frag_offered": vfrag_off,
                            "valid_frag_dropped": vfrag_drop,
                            "valid_frag_survival_pct": round(100.0 * (vfrag_off - vfrag_drop) / vfrag_off, 2),
                        })
                    if atk_off > 0:
                        sec_entry["attack_attribution"] = "pooled_diagnostic"
                        why_b_ok = bool((n2_b.get("_meta") or {}).get("why_ok"))
                        why_a_ok = bool((n2_a.get("_meta") or {}).get("why_ok"))
                        if (is_lapis and why_b_ok and why_a_ok
                                and isinstance(n2_b.get("why"), dict)
                                and isinstance(n2_a.get("why"), dict)):
                            ch_b = int(((n2_b["why"].get("tcp") or {}).get("W_CHALLENGE_TX", 0)) or 0)
                            ch_a = int(((n2_a["why"].get("tcp") or {}).get("W_CHALLENGE_TX", 0)) or 0)
                            sec_entry["challenged_tx"] = max(0, ch_a - ch_b)
                            payload.setdefault("observations", {})["challenged_tx_source"] = "why_cnt_W_CHALLENGE_TX_delta"
                            payload.setdefault("observations", {})["challenged_tx_why_bounds"] = {
                                "before": ch_b, "after": ch_a, "delta": max(0, ch_a - ch_b),
                            }
                        else:
                            sec_entry["challenged_tx"] = int(pkt_args.get("dut_tx", 0) or 0)
                            payload.setdefault("observations", {})["challenged_tx_source"] = "dut_tx_all_xdp_tx"
                        sched = run["schedule"]
                        onset_s = float(payload.get("attack_onset_s", sched.get("baseline_s", 0)))
                        stop_s = float(payload.get("attack_stop_s", onset_s + max(1.0, float(sched.get("sustain_s", 1)))))
                        sustain_buckets = [
                            b for b in (probe.get("buckets") or [])
                            if isinstance(b, dict) and onset_s <= float(b.get("time_s", -1.0)) < stop_s
                        ]
                        if sustain_buckets:
                            sus_ok = sum(int(b.get("completed", 0)) for b in sustain_buckets)
                            sus_att = sum(int(b.get("attempted", 0)) for b in sustain_buckets)
                            if sus_att > 0:
                                sec_entry["sustain_benign"] = [sus_ok, sus_att]
                        sustain_dur = max(1.0, float(payload.get("attack_sustain_s") or (stop_s - onset_s)))
                        payload.setdefault("observations", {})["active_sustain_pps"] = round(atk_off / sustain_dur, 1)
                        payload.setdefault("observations", {})["pps_basis"] = "full_boundary_snapshot_incl_probes"
                        burst_reps = [
                            gr for gr in (calibration.get("generator_reports") or [])
                            if isinstance(gr, dict) and str(gr.get("script", "")).startswith("burst_sender.py")
                            and isinstance(gr.get("achieved_pps"), (int, float))
                        ]
                        if len(burst_reps) == 1:
                            payload.setdefault("observations", {})["burst_achieved_pps"] = float(burst_reps[0]["achieved_pps"])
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
                cpu_entry = {"node2": {"before": n2_b["proc_stat"], "after": n2_a["proc_stat"], "seconds": _node_elapsed(n2_b, n2_a)}}
                if n3_b.get("proc_stat") and n3_a.get("proc_stat"):
                    cpu_entry["node3"] = {"before": n3_b["proc_stat"], "after": n3_a["proc_stat"], "seconds": _node_elapsed(n3_b, n3_a)}
                if n1_b.get("proc_stat") and n1_a.get("proc_stat"):
                    cpu_entry["node1"] = {"before": n1_b["proc_stat"], "after": n1_a["proc_stat"], "seconds": _node_elapsed(n1_b, n1_a)}
                measurements.setdefault("cpu", cpu_entry)

        obs_out = dict(payload.get("observations") or {})
        obs_out["orchestrator_cpu_pct"] = orch_cpu_pct
        if is_lapis and lapis_log_path is not None:
            lapis_summary = _summarize_lapis_telemetry(lapis_log_path, runner=runner)
            obs_pop_candidates = [
                int(v) for v in (
                    lapis_summary.get("max_pop_ready_obs"),
                    final_pop_ready_obs,
                    (ml_warmup_info or {}).get("pop_ready_obs"),
                    obs_out.get("population_observations"),
                    obs_out.get("warmup_population_observations"),
                ) if isinstance(v, int) and not isinstance(v, bool)
            ]
            lapis_summary["max_pop_ready_obs"] = max(obs_pop_candidates) if obs_pop_candidates else None
            obs_out["lapis_telemetry_summary"] = lapis_summary
            obs_out["micro_loda_ready_observed"] = bool(int(lapis_summary.get("ml_ready_windows", 0) or 0) > 0)
        if ml_warmup_info is not None:
            obs_out["ml_warmup"] = ml_warmup_info
            if not ml_warmup_info.get("ml_ready"):
                calibration["ml_not_ready"] = True
        if executor.check_ml_ready_post and run["engine"].startswith("lapis-two-tier-"):
            if not obs_out.get("ml_ready"):
                calibration["ml_not_ready"] = True
        probe_out = payload.get("probe") if isinstance(payload.get("probe"), dict) else None
        if probe_out and isinstance(probe_out.get("per_family"), dict) and "per_family_bsr" not in obs_out:
            obs_out["per_family_bsr"] = probe_out["per_family"]

        eff_family = run.get("family") or scenarios.family_stratum(run)
        eff_cd_s = cooldown_report.get("cooldown_s") if isinstance(cooldown_report, dict) else None
        eff_q_thr = (
            cooldown_report.get("thresholds") or cooldown_report.get("quiescence_thresholds")
            if isinstance(cooldown_report, dict) else None
        )
        exec_sched = payload.get("executed_schedule") if isinstance(payload.get("executed_schedule"), dict) else None
        eff_sched = exec_sched if exec_sched is not None else (run.get("schedule") or {})
        eff_wf = scenarios.workload_fingerprint(
            scenario=run["scenario"],
            variant=run["variant"],
            family=eff_family,
            seed=run["seed"],
            target_pps=run.get("target_pps"),
            schedule=eff_sched,
            cooldown_s=eff_cd_s,
            quiescence_thresholds=eff_q_thr,
        )
        return {
            "run_id": run["run_id"],
            "seed": run["seed"],
            "engine": run["engine"],
            "family": eff_family,
            **({"block_id": run["block_id"]} if run.get("block_id") is not None else {}),
            **({"block_order": run["block_order"]} if run.get("block_order") is not None else {}),
            **({"executed_schedule": exec_sched} if exec_sched is not None else {}),
            "workload_fingerprint": eff_wf,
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
            restore = _hook("switch_testbed_topology", switch_testbed_topology)(runner, cfg, "inline-3vm")
            if restore.returncode != 0:
                raise RuntimeError(f"failed to restore inline testbed: {(restore.stderr or '').strip()}")
            _hook("prepare_node1_known_hosts", prepare_node1_known_hosts)(runner, cfg, topology="inline")



def run_live_campaign(protocol: dict, plans: list[dict], *, out_dir: Path, resume: bool,
                      config_path: Path | None = None, hardware_profile: str = "virtio_single_queue",
                      ssh_user: str | None = None, ssh_key: Path | None = None,
                      benign_ssh_key: Path | None = None,
                      evidence_dir: Path | None = None, runner: Runner | None = None,
                      monotonic=time.monotonic, soak_options: dict | None = None,
                      in_domain_manifest: Path | None = None, ood_pcap_manifest: Path | None = None,
                      comparison_plan=None, steal_block_retries: int | None = None) -> int:
    """Execute ready runs live, archive evidence JSON, evaluate via analyze_run(), and compute statistics."""
    from experiments.benchmarks.campaign import orchestrator

    runner = runner or Runner()
    if steal_block_retries is None:
        steal_block_retries = 0 if isinstance(runner, DryRunner) else 1
    digest = orchestrator.protocol_digest(protocol)
    analyzer_head = manifest.git_head()
    cfg = load_testbed_config(config_path, ssh_user=ssh_user, ssh_key=ssh_key, benign_ssh_key=benign_ssh_key)
    cfg.update(hardware_profile=hardware_profile, in_domain_manifest=in_domain_manifest,
               ood_pcap_manifest=ood_pcap_manifest)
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
            lapisd_was_active = _hook("stop_system_lapisd", stop_system_lapisd)(runner)
            if not isinstance(runner, DryRunner):
                _hook("_cleanup_orphan_lapis_run", _cleanup_orphan_lapis_run)(runner, cfg)
                _hook("_cleanup_orphan_baselines", _cleanup_orphan_baselines)(runner)
            _hook("detach_stale_xdp", detach_stale_xdp)(runner, cfg, topology="inline")
            if any(r["topology"] == "inline" for r in pending_live):
                init_pf = _hook("run_preflight_check", run_preflight_check)(runner, cfg, "inline")
                if not init_pf["ok"]:
                    sw = _hook("switch_testbed_topology", switch_testbed_topology)(runner, cfg, "inline-3vm")
                    if sw.returncode != 0:
                        detail = (sw.stderr or sw.stdout or "").strip()[-400:]
                        raise RuntimeError(
                            f"failed to bootstrap inline-3vm testbed before campaign (rc={sw.returncode})"
                            + (f": {detail}" if detail else "")
                        )
                    init_pf = _hook("run_preflight_check", run_preflight_check)(runner, cfg, "inline")
                    if not init_pf["ok"]:
                        detail = (init_pf.get("stderr") or init_pf.get("stdout") or "").strip()[-400:]
                        raise RuntimeError(
                            f"inline-3vm preflight failed after bootstrap (rc={init_pf['returncode']})"
                            + (f": {detail}" if detail else "")
                        )
            _hook("sync_node1_bundle", sync_node1_bundle)(runner, cfg)
            _hook("prepare_node1_known_hosts", prepare_node1_known_hosts)(runner, cfg)
            if any(r["topology"] == "inline" for r in pending_live):
                if not isinstance(runner, DryRunner):
                    init_cd = _recover_between_passes_fn()(
                        {
                            "outside": cfg["outside_if"],
                            "inside": cfg["inside_if"],
                            "node1": cfg["node1_ssh"],
                            "node1_if": cfg["node1_if"],
                            "node3": cfg["node3_ssh"],
                            "node3_if": cfg["node3_if"],
                            "remote_dir": cfg["remote_node1_dir"],
                            "topology": "inline",
                            "hardware_profile": hardware_profile,
                            "cooldown_s": 2.0,
                            "quiescence_timeout_s": float(cfg.get("quiescence_timeout_s", 70.0)),
                            "reset_services": bool(cfg.get("reset_bench_services", True)),
                        },
                        runner,
                    )
                    if not init_cd.get("quiescence_ok", True):
                        raise RuntimeError(
                            f"initial inline-3vm quiescence failed before campaign start: "
                            f"reasons={init_cd.get('fail_reasons')} checks={init_cd.get('checks')}"
                        )
                _hook("verify_benign_probes_preflight", verify_benign_probes_preflight)(runner, cfg)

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
                evidence = _hook("execute_live_run", execute_live_run)(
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
        _hook("restore_system_lapisd", restore_system_lapisd)(runner, lapisd_was_active)

    rows = orchestrator.comparison_rows(
        rows, comparison_plan, out_dir=out_dir, digest=digest,
        hardware_profile=hardware_profile, expected_git_head=analyzer_head,
    )
    expected_pairs = orchestrator.expected_pairs_for_plan(protocol, comparison_plan or plans)
    comparisons = orchestrator.build_comparisons(
        rows, protocol=protocol, planned_runs=comparison_plan or plans, expected_pairs=expected_pairs,
    )
    manifest.write_json(out_dir / "analysis.json", {
        "completed": completed, "resumed": skipped, "invalid": invalid, "comparisons": comparisons,
    })
    print(f"Live campaign completed: {completed} valid, {skipped} resumed, {invalid} invalid.")
    return int(bool(invalid))


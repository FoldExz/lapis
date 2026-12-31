"""Shared S6 ACL functional and scale helpers."""

from __future__ import annotations

import time
from contextlib import suppress

from experiments.benchmarks import baselines
from experiments.benchmarks.campaign import manifest, scenarios, traffic

from ..base import (
    _abort_remote_probe_loop,
    _finish_remote_probe_loop,
    _require_service_latency,
    _run_node1_traffic,
    _run_remote_probe_loop,
    _start_remote_probe_loop,
)
from ..runtime import (
    LapisCtlError,
    _commit_and_confirm,
    _extract_tx_packets,
    _hook,
    _hw_spec,
    _parse_json_stdout,
    parse_acl_stats,
    read_node2_snapshot,
    run_lapisctl,
    wait_for,
)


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



def _preload_lapis_s6_2_rules(runner, cfg, target_rules: int) -> None:
    """Install S6.2 scale ACL ruleset before boundary snapshots so LAPIS & nftables CPU windows match."""
    run_lapisctl(runner, cfg, "tx", "discard", check=True)
    run_lapisctl(runner, cfg, "acl", "clear", check=True)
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



def _exec_s6(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic, *, s6_2_preloaded=False):
    scenario = run["scenario"]
    families = scenarios.supported_families(run)
    observations = {"loaded_rules": 0}
    schedule = run["schedule"]
    duration = schedule["baseline_s"] + schedule["sustain_s"] + schedule["recovery_s"]
    nft_scale = scenario == "S6.2" and run["engine"] in {"nftables", "nftables-tuned"}
    try:
        if handle.is_lapis:
            if scenario == "S6.1":
                run_lapisctl(runner, cfg, "tx", "discard", check=True)
                run_lapisctl(runner, cfg, "acl", "clear", check=True)
                cases = traffic.acl_service_cases(cfg["http_port"], cfg["https_port"], cfg["udp_echo_ports"])
                baseline = _probe_acl_matrix(runner, cfg)
                if baseline != {str(seq): "delivered" for seq, *_ in cases}:
                    raise RuntimeError(f"S6.1 baseline requires reachable services: {baseline}")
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
                    # AUD-S61-DUALSTACK-POST: Install matching stage=post sentinel counter rules (acl=2)
                    # for permit-inspect & permit-bypass to causally prove permit-inspect traverses the
                    # full DDoS+post-ACL pipeline (post_hits>0) while permit-bypass skips it (post_hits==0).
                    if action in {"permit-inspect", "permit-bypass"}:
                        post_extra = ["l3=ipv6"] if ipv6 else []
                        run_lapisctl(
                            runner, cfg, "acl", "rule", "add", f"seq={seq + 100}", "acl=2",
                            "dir=ingress", "stage=post", "if=outside", "act=permit-inspect",
                            f"src={source}/{width}", f"dst={target}/{width}", f"proto={proto}", f"dport={port}",
                            *post_extra, check=True,
                        )
                run_lapisctl(runner, cfg, "acl", "attach", "set", "dir=ingress", "hook=xdp",
                             "stage=pre", "if=outside", "acls=1", check=True)
                run_lapisctl(runner, cfg, "acl", "attach", "set", "dir=ingress", "hook=xdp",
                             "stage=post", "if=outside", "acls=2", check=True)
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
                if not s6_2_preloaded:
                    _preload_lapis_s6_2_rules(runner, cfg, target_rules)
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
        if scenario == "S6.2" and int(run["variant"]) > 0:
            # AUD-S6-01: Run worst-case hit-path lookup CONCURRENTLY during sustain_s of probe_loop
            # so latency probes see hit-path ACL lookup load and all variants share identical duration.
            scale_rules = list(baselines.acl_scale_matches(int(run["variant"])))
            last_acl, last_seq, last_src_cidr, last_vlan = scale_rules[-1]
            hit_src_v4 = last_src_cidr.replace(".0/24", ".10")
            hw_spec = _hw_spec(protocol, cfg)
            hit_pps = int(hw_spec.get("acl_hit_probe_pps", 1000))
            hit_dur = max(1, int(schedule["sustain_s"]))
            baseline_s = max(0, int(schedule["baseline_s"]))
            recovery_s = max(0, int(schedule["recovery_s"]))
            probe_h = _start_remote_probe_loop(runner, cfg, families, float(duration), run["seed"], work_dir, scenario)
            probe = None
            try:
                if baseline_s > 0:
                    runner.sleep(baseline_s)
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
                if recovery_s > 0:
                    runner.sleep(recovery_s)
                probe = _finish_remote_probe_loop(runner, cfg, probe_h)
            finally:
                if probe is None:
                    _abort_remote_probe_loop(runner, cfg, probe_h)
        else:
            probe = _run_remote_probe_loop(runner, cfg, families, duration, run["seed"], work_dir, scenario)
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
        verdict = _hook("read_node2_snapshot", read_node2_snapshot)(runner, cfg, is_lapis=True, topology=topology)["verdict"]
        pre_counts = {int(row["seq"]): int(row["pkts"]) for row in acl["rules"] if int(row["acl_id"]) == 1}
        post_counts = {int(row["seq"]): int(row["pkts"]) for row in acl["rules"] if int(row["acl_id"]) == 2}
        return acl["header"].get("counter_epoch"), pre_counts, post_counts, verdict.get("outside", {}).get("redirect", 0)

    before_epoch, before_hits, before_post, before_redirects = snapshot()
    outcomes = _probe_acl_matrix(runner, cfg)
    after_epoch, after_hits, after_post, after_redirects = snapshot()
    if before_epoch is None or before_epoch != after_epoch:
        raise RuntimeError("S6.1 ACL counters reset during measurement")
    redirects = after_redirects - before_redirects
    actions, hits, post_hits = set(), {}, {}
    expected = {"permit-inspect": "delivered", "permit-bypass": "delivered",
                "drop": "timeout", "reject": "refused"}
    redir_hits_total = 0
    for seq, _, _, _, action in cases:
        if seq not in before_hits or seq not in after_hits:
            continue
        count = after_hits[seq] - before_hits[seq]
        hits[str(seq)] = count
        if action in {"permit-inspect", "permit-bypass"} and (seq + 100) in before_post and (seq + 100) in after_post:
            post_hits[str(seq + 100)] = after_post[seq + 100] - before_post[seq + 100]
        if action == "redirect":
            redir_hits_total += count
    for seq, _, _, _, action in cases:
        count = hits.get(str(seq), 0)
        outcome = outcomes.get(str(seq))
        if action == "redirect":
            matches = redirects >= redir_hits_total > 0 and outcome in {"timeout", "delivered"}
        elif action == "permit-inspect":
            matches = outcome == expected[action] and post_hits.get(str(seq + 100), 0) > 0
        elif action == "permit-bypass":
            matches = outcome == expected[action] and post_hits.get(str(seq + 100), -1) == 0
        else:
            matches = outcome == expected[action]
        if count > 0 and matches:
            actions.add(action)
    return {
        "actions": sorted(actions),
        "rule_hit_deltas": hits,
        "post_stage_hit_deltas": post_hits,
        "service_probe_outcomes": outcomes,
        "redirect_verdict_delta": redirects,
    }


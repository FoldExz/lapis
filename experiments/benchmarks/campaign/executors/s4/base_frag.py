"""Base executor for S4.1-S4.3 fragmentation scenarios."""

from __future__ import annotations

import time

from experiments.benchmarks.campaign import scenarios

from ..base import (
    RunContext,
    ScenarioExecutor,
    _abort_remote_probe_loop,
    _finish_remote_probe_loop,
    _run_node1_traffic,
    _start_remote_probe_loop,
)
from ..runtime import _extract_tx_packets, _hw_spec, _parse_proc_snmp_ip


def _parse_proc_snmp_proto(text: str, prefix: str) -> dict[str, int]:
    """Parse a two-line /proc/net/snmp section (e.g. 'Udp:')."""
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip().startswith(prefix)]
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


def _snapshot_node3_reasm(runner, cfg) -> dict[str, int]:
    """Read IPv4/IPv6 reassembly and UDP delivery counters on node3.

    AUD-S41-V6-ORACLE: On kernels with nf_defrag_ipv6 active (e.g. nftables ct state
    untracked), nf_ct_frag6_gather bypasses /proc/net/snmp6 Ip6Reasm*, leaving
    v6_reqds/v6_oks at 0 even when all IPv6 fragments reassemble cleanly. Snapshot
    Udp/Udp6 InDatagrams and OutDatagrams alongside Reasm* as an end-to-end oracle.
    """
    if not cfg.get("node3_ssh"):
        return {}
    res = runner.ssh(
        cfg["node3_ssh"],
        [
            "sh", "-c",
            "cat /proc/net/snmp; echo '---SNMP6---'; "
            "grep -E '^(Ip6Reasm(Reqds|OKs|Fails)|Udp6(In|Out)Datagrams)\\b' /proc/net/snmp6 || true",
        ],
        timeout=10,
    )
    if res.returncode != 0 or not res.stdout:
        return {}
    parts = res.stdout.split("---SNMP6---", 1)
    ip4 = _parse_proc_snmp_ip(parts[0])
    udp4 = _parse_proc_snmp_proto(parts[0], "Udp:")
    out: dict[str, int] = {}
    for k_src, k_dst in (("ReasmReqds", "v4_reqds"), ("ReasmOKs", "v4_oks"), ("ReasmFails", "v4_fails")):
        if k_src in ip4:
            out[k_dst] = int(ip4[k_src])
    for k_src, k_dst in (("InDatagrams", "v4_udp_in"), ("OutDatagrams", "v4_udp_out")):
        if k_src in udp4:
            out[k_dst] = int(udp4[k_src])
    if len(parts) == 2:
        key_map = {
            "Ip6ReasmReqds": "v6_reqds",
            "Ip6ReasmOKs": "v6_oks",
            "Ip6ReasmFails": "v6_fails",
            "Udp6InDatagrams": "v6_udp_in",
            "Udp6OutDatagrams": "v6_udp_out",
        }
        for line in parts[1].splitlines():
            toks = line.split()
            if len(toks) == 2 and toks[1].isdigit() and toks[0] in key_map:
                out[key_map[toks[0]]] = int(toks[1])
    return out


def _exec_s4(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    scenario = run["scenario"]
    sched = run["schedule"]
    hw_spec = _hw_spec(protocol, cfg)
    baseline_s = max(0, int(sched["baseline_s"]))
    sustain_s = max(1, int(sched["sustain_s"]))
    recovery_s = max(0, int(sched["recovery_s"]))
    total_s = max(1, baseline_s + sustain_s + recovery_s + 4)
    families = scenarios.supported_families(run)
    subcase_map = {"S4.1": "valid", "S4.2": "torture", "S4.3": "flood"}
    subcase = subcase_map[scenario]
    if subcase == "flood":
        frag_pps = int(hw_spec.get("frag_flood_pps", 2000))
    elif subcase == "torture":
        frag_pps = int(hw_spec.get("frag_torture_pps", hw_spec.get("frag_valid_pps", 400)))
    else:
        frag_pps = int(hw_spec.get("frag_valid_pps", 40))
    observations = {"subcase": subcase, "sustain_s": sustain_s, "pps": frag_pps, "families": list(families)}

    reasm_before = _snapshot_node3_reasm(runner, cfg) if scenario == "S4.1" else {}
    probe_h = _start_remote_probe_loop(runner, cfg, families, float(total_s), run["seed"], work_dir, scenario)
    probe = None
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
        observations["tx_sent"] = tx_sent
        if recovery_s > 0:
            runner.sleep(recovery_s)
        probe = _finish_remote_probe_loop(runner, cfg, probe_h)
    finally:
        if probe is None:
            _abort_remote_probe_loop(runner, cfg, probe_h)
    out = {"probe": probe, "observations": observations, "attack_offered": 0 if scenario == "S4.1" else tx_sent}
    if scenario == "S4.1" and reasm_before:
        reasm_after = _snapshot_node3_reasm(runner, cfg)
        if reasm_after:
            reasm_delta = {
                k: max(0, reasm_after[k] - reasm_before[k])
                for k in reasm_before
                if k in reasm_after
            }
            observations["node3_reasm"] = reasm_delta
            probe_udp_dns = {"ipv4": 0, "ipv6": 0}
            for bucket in (probe or {}).get("buckets") or []:
                for row in (bucket.get("rows") if isinstance(bucket, dict) else []) or []:
                    if isinstance(row, dict) and row.get("service") in {"udp_echo", "dns"}:
                        fam = row.get("family")
                        if fam in probe_udp_dns:
                            probe_udp_dns[fam] += int(row.get("completed", 0) or 0)
            if families and tx_sent > 0 and tx_sent % (2 * len(families)) == 0:
                exp_per_fam = tx_sent // (2 * len(families))
                delivery: dict[str, object] = {
                    "expected_datagrams_per_family": exp_per_fam,
                    "probe_udp_dns_ok": dict(probe_udp_dns),
                    "v6_snmp6_note": "nf_defrag_ipv6 bypasses Ip6Reasm* in /proc/net/snmp6",
                }
                lost_dgrams = 0
                oracle_complete = True
                for fam, pfx in (("ipv4", "v4"), ("ipv6", "v6")):
                    if fam not in families:
                        continue
                    ukey = f"{pfx}_udp_in"
                    if ukey not in reasm_delta:
                        oracle_complete = False
                        continue
                    est = max(0, reasm_delta[ukey] - probe_udp_dns[fam])
                    delivery[f"{pfx}_udp_in_delta"] = reasm_delta[ukey]
                    delivery[f"{pfx}_frag_dgrams_est"] = est
                    lost_dgrams += max(0, exp_per_fam - min(exp_per_fam, est))
                if oracle_complete:
                    delivery["frag_datagrams_lost"] = lost_dgrams
                    out["valid_frag_dropped"] = min(tx_sent, lost_dgrams * 2)
                observations["node3_frag_delivery"] = delivery
    if scenario == "S4.1":
        out["valid_frag_offered"] = tx_sent
    return out



class BaseFragExecutor(ScenarioExecutor):
    def execute(self, ctx: RunContext) -> dict:
        return _exec_s4(
            ctx.protocol, ctx.run, ctx.handle, ctx.cfg, ctx.runner, ctx.work_dir,
            monotonic=ctx.monotonic,
        )

"""S4.4 GRO + xdp.frags non-linear buffer ACL parity executor."""

from __future__ import annotations

import re
from pathlib import Path

from experiments.benchmarks.campaign import manifest, scenarios

from ..base import RunContext, ScenarioExecutor
from ..runtime import (
    _commit_and_confirm,
    _hook,
    _parse_json_stdout,
    activate_engine,
    parse_acl_stats,
    read_node2_snapshot,
    run_lapisctl,
    terminate_process,
)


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
                before = _hook("read_node2_snapshot", read_node2_snapshot)(runner, cfg, is_lapis=handle.is_lapis, topology=run["topology"])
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
                after = _hook("read_node2_snapshot", read_node2_snapshot)(runner, cfg, is_lapis=handle.is_lapis, topology=run["topology"])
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



def _set_gro(ctx: RunContext, state: str) -> None:
    if ctx.extra_state.get("current_gro") == state:
        return
    changed = ctx.runner.run(
        ["sudo", "-n", "ethtool", "-K", ctx.cfg["outside_if"], "gro", state],
        timeout=15,
    )
    if changed.returncode != 0:
        raise RuntimeError(f"S4.4 could not set GRO {state} while XDP was detached")
    ctx.extra_state["current_gro"] = state


class S44GroFragsExecutor(ScenarioExecutor):
    scenario_id = "S4.4"
    layer_comparable = False
    segmentation_note = "node1_tso_gso_on_vs_node2_mtu_1500"

    def pre_activate(self, ctx: RunContext) -> None:
        if ctx.topology == "offline":
            return
        offloads = ctx.ethtool_k.get(f"node2:{ctx.cfg['outside_if']}", "")
        gro = re.search(r"^generic-receive-offload:\s+(on|off)\b", offloads, re.MULTILINE)
        if gro is None:
            raise RuntimeError("S4.4 could not read the original GRO setting")
        ctx.extra_state["original_gro"] = gro[1]
        ctx.extra_state["current_gro"] = gro[1]
        _set_gro(ctx, "off")
        linear_dir = ctx.work_dir / "gro_off"
        with activate_engine(ctx.protocol, ctx.run, work_dir=linear_dir, cfg=ctx.cfg, runner=ctx.runner) as linear_handle:
            ctx.linear_pass = _measure_s4_gro_pass(
                ctx.run, linear_handle, ctx.cfg, ctx.runner, linear_dir, gro_on=False,
            )
            if not linear_handle.check_alive():
                raise RuntimeError("S4.4 engine exited during the GRO-off pass")
        s44_drain_s = float(ctx.cfg.get("step_drain_s", 2.0))
        if s44_drain_s > 0:
            ctx.runner.sleep(s44_drain_s)
        _set_gro(ctx, "on")

    def execute(self, ctx: RunContext) -> dict:
        gro_pass = _measure_s4_gro_pass(
            ctx.run, ctx.handle, ctx.cfg, ctx.runner, ctx.work_dir, gro_on=True,
        )
        completed = len(gro_pass["families"])
        s4_obs = {
            "subcase": "gro_acl",
            "gro": True,
            "gro_off_pass": ctx.linear_pass,
            "gro_on_pass": gro_pass,
        }
        return {
            "probe": {"attempted": completed, "completed": completed},
            "observations": s4_obs,
            "attack_offered": 0,
        }

    def post_snapshot(self, ctx: RunContext, payload: dict) -> None:
        # AUD-S4-PARITY: Run offline kernel xdp.frags buffer-parity verifier AFTER boundary
        # snapshots so kern_test CPU never inflates node2 dataplane CPU utilization.
        if not ctx.handle.is_lapis:
            return
        kern_bin = manifest.ROOT / "build" / "kern_test"
        kern_obj = manifest.ROOT / "build" / "lapis.test.bpf.o"
        parity_res = ctx.runner.run(
            ["sudo", "-n", str(kern_bin), str(kern_obj), "--xdp-buffer-parity-json"],
            timeout=60,
        )
        if parity_res.returncode != 0:
            raise RuntimeError(
                f"S4.4 kernel xdp.frags buffer parity failed (rc={parity_res.returncode})"
            )
        parity = _parse_json_stdout(parity_res.stdout, "S4.4 kernel xdp.frags parity")
        payload["observations"].update({
            "acl_path": str(parity["acl_path"]),
            "non_linear_frames": int(parity["non_linear_frames"]),
            "comparable_acl_frames": int(parity["comparable_acl_frames"]),
            "acl_verdict_mismatches": int(parity["acl_verdict_mismatches"]),
            "kernel_xdp_frags_parity": parity,
        })

    def cleanup(self, ctx: RunContext) -> None:
        original_gro = ctx.extra_state.get("original_gro")
        if original_gro is not None:
            _set_gro(ctx, original_gro)

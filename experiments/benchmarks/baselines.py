#!/usr/bin/env python3
"""Backward-compatible facade for modular comparators under experiments/benchmarks/comparators/."""

from __future__ import annotations

import sys
from contextlib import contextmanager
from pathlib import Path

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from experiments.benchmarks.comparators import (  # noqa: E402,F401
    ACL_SCALE_TABLE,
    BASELINE_CAPABILITIES,
    BENCH_VIP_V4,
    BENCH_VIP_V6,
    COMPARATORS,
    IFACE_RE,
    SEARCH_PATH,
    SNORT_VER_RE,
    XDPFW_BPF_OBJ_PATH,
    RuntimeDeps,
    _cidr_24_for_ip,
    _detect_snort_major,
    _kill_proc_tree,
    _parse_snort3_stdout_stats,
    _parse_suricata_stats_log,
    _parse_xdp_filter_status,
    _popen_runner,
    _protected_ipv6,
    _read_stderr_tail,
    _read_xdpfw_map_stats,
    _render_ids_rules,
    _render_nftables_family,
    _validate_hook,
    _which_bin,
    acl_scale_matches,
    activate_baseline as _activate_baseline,
    activate_nft_acl_scale,
    collect_baseline_diag,
    detect_nic_rx_queues,
    detect_tools,
    effective_queue_count,
    ensure_node2_raw_notrack,
    get_comparator,
    main,
    parse_nftables_table_counters,
    read_nfnetlink_queue_stats,
    read_nft_acl_scale,
    read_nftables_table_counters,
    read_proc_tree_stats,
    read_suricata_stats,
    read_xdp_attach_mode,
    render_ids_rules,
    render_nfq_queue_ruleset,
    render_nft_acl_scale,
    render_nftables_ruleset,
    render_nftables_tuned_ruleset,
    render_node2_raw_notrack_ruleset,
    render_snort2_conf,
    render_snort3_lua,
    render_suricata_yaml,
    resolve_nfq_queue_count,
    save,
    suricata_stats_delta,
    write_baseline_configs,
)


@contextmanager
def activate_baseline(engine, work_dir, outside_if, inside_if, runner, protected_ip=BENCH_VIP_V4,
                      ips_mode="nfq", queue_num=0, dry_run=False, hook="forward", duration_s=None,
                      xdp_filter_mode="oracle", queue_count=None, fail_open=False,
                      *, protected_ip6=None, attacker_source_ips=(), require_native=False, enforce=True):
    """Inject facade module globals into RuntimeDeps so monkeypatches on baselines.* propagate."""
    deps = RuntimeDeps(
        detect_tools=detect_tools,
        read_nft_counters=read_nftables_table_counters,
        xdpfw_bpf_obj_path=XDPFW_BPF_OBJ_PATH,
    )
    with _activate_baseline(
        engine, work_dir, outside_if, inside_if, runner, protected_ip=protected_ip,
        ips_mode=ips_mode, queue_num=queue_num, dry_run=dry_run, hook=hook, duration_s=duration_s,
        xdp_filter_mode=xdp_filter_mode, queue_count=queue_count, fail_open=fail_open,
        protected_ip6=protected_ip6, attacker_source_ips=attacker_source_ips,
        require_native=require_native, enforce=enforce, deps=deps,
    ) as files:
        yield files


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Registry and public exports for modular inline & host comparative baselines."""
from __future__ import annotations

from .base import (
    BENCH_VIP_V4,
    BENCH_VIP_V6,
    IFACE_RE,
    REPO_ROOT,
    SEARCH_PATH,
    SNORT_VER_RE,
    ComparatorBase,
    ComparatorContext,
    RuntimeDeps,
    XdpComparator,
    XdpDaemonComparator,
    _detect_snort_major,
    _kill_proc_tree,
    _popen_runner,
    _protected_ipv6,
    _read_stderr_tail,
    _validate_hook,
    _which_bin,
    activate_baseline,
    collect_baseline_diag,
    detect_tools,
    effective_queue_count,
    main,
    parse_nftables_table_counters,
    read_nftables_table_counters,
    read_proc_tree_stats,
    read_xdp_attach_mode,
    save,
    stop_managed_proc,
    write_baseline_configs,
)
from .ebpf_firewall import EbpfFirewallComparator
from .nfq import (
    NfqIpsComparator,
    _cidr_24_for_ip,
    _render_ids_rules,
    detect_nic_rx_queues,
    read_nfnetlink_queue_stats,
    render_ids_rules,
    render_nfq_queue_ruleset,
    resolve_nfq_queue_count,
)
from .nftables import (
    ACL_SCALE_TABLE,
    NftablesBase,
    NftablesComparator,
    NftablesTunedComparator,
    _render_nftables_family,
    acl_scale_matches,
    activate_nft_acl_scale,
    ensure_node2_raw_notrack,
    read_nft_acl_scale,
    render_nft_acl_scale,
    render_nftables_ruleset,
    render_nftables_tuned_ruleset,
    render_node2_raw_notrack_ruleset,
)
from .none import NoneComparator
from .snort3 import (
    Snort2Comparator,
    Snort3Comparator,
    Snort3TunedComparator,
    _parse_snort3_stdout_stats,
    render_snort2_conf,
    render_snort3_lua,
)
from .suricata import (
    SuricataComparator,
    SuricataTunedComparator,
    _parse_suricata_stats_log,
    read_suricata_stats,
    render_suricata_yaml,
    suricata_stats_delta,
)
from .xdp_filter import XdpFilterComparator, _parse_xdp_filter_status
from .xdpfw import XDPFW_BPF_OBJ_PATH, XdpfwComparator, _read_xdpfw_map_stats

_ALL_COMPARATORS: tuple[ComparatorBase, ...] = (
    NoneComparator(),
    NftablesComparator(),
    NftablesTunedComparator(),
    XdpfwComparator(),
    XdpFilterComparator(),
    EbpfFirewallComparator(),
    SuricataComparator(),
    SuricataTunedComparator(),
    Snort3Comparator(),
    Snort3TunedComparator(),
    Snort2Comparator(),  # legacy (`public=False`); excluded from BASELINE_CAPABILITIES
)

COMPARATORS: dict[str, ComparatorBase] = {comp.name: comp for comp in _ALL_COMPARATORS}

BASELINE_CAPABILITIES: dict[str, dict[str, bool]] = {
    comp.name: dict(comp.capabilities)
    for comp in _ALL_COMPARATORS
    if comp.public
}


def get_comparator(engine: str) -> ComparatorBase:
    """Return the registered comparator instance for `engine`, or raise ValueError."""
    comp = COMPARATORS.get(engine)
    if comp is None:
        raise ValueError(f"unsupported baseline engine: {engine}")
    return comp


__all__ = [
    "ACL_SCALE_TABLE",
    "BASELINE_CAPABILITIES",
    "BENCH_VIP_V4",
    "BENCH_VIP_V6",
    "COMPARATORS",
    "IFACE_RE",
    "REPO_ROOT",
    "SEARCH_PATH",
    "SNORT_VER_RE",
    "XDPFW_BPF_OBJ_PATH",
    "ComparatorBase",
    "ComparatorContext",
    "EbpfFirewallComparator",
    "NfqIpsComparator",
    "NftablesBase",
    "NftablesComparator",
    "NftablesTunedComparator",
    "NoneComparator",
    "RuntimeDeps",
    "Snort2Comparator",
    "Snort3Comparator",
    "Snort3TunedComparator",
    "SuricataComparator",
    "SuricataTunedComparator",
    "XdpComparator",
    "XdpDaemonComparator",
    "XdpFilterComparator",
    "XdpfwComparator",
    "_cidr_24_for_ip",
    "_detect_snort_major",
    "_kill_proc_tree",
    "_parse_snort3_stdout_stats",
    "_parse_suricata_stats_log",
    "_parse_xdp_filter_status",
    "_popen_runner",
    "_protected_ipv6",
    "_read_stderr_tail",
    "_read_xdpfw_map_stats",
    "_render_ids_rules",
    "_render_nftables_family",
    "_validate_hook",
    "_which_bin",
    "acl_scale_matches",
    "activate_baseline",
    "activate_nft_acl_scale",
    "collect_baseline_diag",
    "detect_nic_rx_queues",
    "detect_tools",
    "effective_queue_count",
    "ensure_node2_raw_notrack",
    "get_comparator",
    "main",
    "parse_nftables_table_counters",
    "read_nfnetlink_queue_stats",
    "read_nft_acl_scale",
    "read_nftables_table_counters",
    "read_proc_tree_stats",
    "read_suricata_stats",
    "read_xdp_attach_mode",
    "render_ids_rules",
    "render_nfq_queue_ruleset",
    "render_nft_acl_scale",
    "render_nftables_ruleset",
    "render_nftables_tuned_ruleset",
    "render_node2_raw_notrack_ruleset",
    "render_snort2_conf",
    "render_snort3_lua",
    "render_suricata_yaml",
    "resolve_nfq_queue_count",
    "save",
    "stop_managed_proc",
    "suricata_stats_delta",
    "write_baseline_configs",
]

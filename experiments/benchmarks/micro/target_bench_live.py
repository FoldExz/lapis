"""Compatibility shim for retired legacy micro-benchmark runner.

The legacy live benchmark runner was retired in favor of the dual-stack
production target stack (Blueprint §4 & §6). Pure BPF map parsers, latency
statistics, and gate evaluators live in `experiments/testbed/common/bpf_metrics.py`
and are re-exported here strictly for backwards compatibility with retained unit
tests under `tests/unit/test_profile_bench.py`.
"""

from pathlib import Path
import sys

_COMMON = Path(__file__).resolve().parents[2] / "testbed" / "common"
if str(_COMMON) not in sys.path:
    sys.path.insert(0, str(_COMMON))

from bpf_metrics import (  # noqa: E402, F401
    CLS_NAMES,
    DROP_WHY_NAMES,
    MODE_PRESETS,
    SERVER_PORT,
    WHY_NAMES,
    _hex_bytes_to_bytes,
    _summarize_txn_group,
    _write_raw_csv,
    build_rechallenge_proof,
    build_separated_metrics,
    compute_latency_stats,
    evaluate_run_gates,
    parse_verdict_dump,
    parse_verified_dump,
    parse_why_lookup,
    percentile,
    utc_now_iso,
    why_get,
)

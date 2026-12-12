#!/usr/bin/env python3
"""Lightweight zero-dependency Prometheus exporter for LAPIS eBPF/XDP JSONL telemetry.

Supports three input modes:
  1. --watch-dir DIR : automatically tails the newest `lapis-events.jsonl` under DIR
  2. --jsonl FILE    : tails a single live `lapis-events.jsonl`
  3. --replay FILE   : replays a recorded `lapis-events.jsonl` epoch-by-epoch (with optional --loop)

Also reads lightweight Node 2 host stats (/proc/stat, /proc/meminfo, nf_conntrack_count, NIC sysfs)
so no separate node_exporter installation is required during live benchmarks.
"""
import json  # noqa: F401
import pathlib
import signal
import socketserver  # noqa: F401
import sys
import time  # noqa: F401

_EXPORTER_DIR = str(pathlib.Path(__file__).resolve().parent)
if _EXPORTER_DIR not in sys.path:
    sys.path.insert(0, _EXPORTER_DIR)

from lapis_exporter_lib import (  # noqa: E402, F401
    ACTIONS,
    CLASSES,
    DEFAULT_WATCH_PATTERN,
    DELTA_ACTIONS,
    ENGINE_DISPLAY_MAP,
    MODEL_NAMES,
    MODES,
    NODE_ROLES,
    RAW_FEATURE_INDEX,
    SUITE_META,
    SUMMARY_FILENAMES,
    LapisMetricsState,
    ReusableThreadingHTTPServer,
    _bounded_glob,
    _decode_event,
    _find_latest_jsonl,
    _find_summary_files,
    _finite_json_number,
    _fmt_labels,
    _load_run_compare_detail,
    _normalize_eval_run,
    _parse_meminfo_lines,
    _parse_proc_cpu_line,
    _poll_remote_node,
    _prom_escape,
    _read_conntrack,
    _read_mem_used_ratio,
    _read_nic_counters,
    _read_proc_cpu_sample,
    _read_tail_checkpoint,
    _read_tail_chunk,
    _save_tail_checkpoint,
    _tail_anchor,
    _terminate,
    build_parser,
    collect_eval_dataset,
    main,
    make_handler,
    remote_host_worker,
    replay_worker,
    tail_worker,
)

if __name__ == "__main__":
    signal.signal(signal.SIGTERM, _terminate)
    sys.exit(main())

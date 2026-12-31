"""S8 generalization, OOD, and drift executors."""

from __future__ import annotations

import time

from .s8_1_domain_shift import (
    S81DomainShiftExecutor,
    S81bInDomainRetrainExecutor,
    _audit_spoofed_attack_micro_na,
    _exec_s8_1,
    _exec_s8_1b,
    _s8_benign_roster,
)
from .s8_2_offline_ood import (
    S82OfflineOodExecutor,
    _classification_from_layer1_summary,
    _exec_s8_2,
)
from .s8_3_boiling_frog import S83BoilingFrogExecutor, _exec_s8_3


def _exec_s8(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    scenario = run["scenario"]
    if scenario == "S8.1b":
        return _exec_s8_1b(protocol, run, handle, cfg, runner, work_dir, monotonic=monotonic)
    if scenario == "S8.2":
        return _exec_s8_2(protocol, run, handle, cfg, runner, work_dir, monotonic=monotonic)
    if scenario == "S8.1":
        return _exec_s8_1(protocol, run, handle, cfg, runner, work_dir, monotonic=monotonic)
    if scenario != "S8.3":
        raise ValueError(f"unsupported live S8 scenario {scenario!r} (S8.4 is covered_by S3.2/S11)")
    return _exec_s8_3(protocol, run, handle, cfg, runner, work_dir, monotonic=monotonic)


EXECUTORS = {
    "S8.1": S81DomainShiftExecutor(),
    "S8.1b": S81bInDomainRetrainExecutor(),
    "S8.2": S82OfflineOodExecutor(),
    "S8.3": S83BoilingFrogExecutor(),
}

__all__ = [
    "EXECUTORS",
    "S81DomainShiftExecutor",
    "S81bInDomainRetrainExecutor",
    "S82OfflineOodExecutor",
    "S83BoilingFrogExecutor",
    "_audit_spoofed_attack_micro_na",
    "_classification_from_layer1_summary",
    "_exec_s8",
    "_exec_s8_1",
    "_exec_s8_1b",
    "_exec_s8_2",
    "_exec_s8_3",
    "_s8_benign_roster",
]

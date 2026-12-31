"""S1 scenario executors."""

from .s1_1_benign import S11BenignExecutor, _exec_s1_1
from .s1_2_frame_sweep import S12FrameSweepExecutor, _exec_s1_2
from .s1_3_breaking_point import S13BreakingPointExecutor, _exec_s1_3

EXECUTORS = {
    "S1.1": S11BenignExecutor(),
    "S1.2": S12FrameSweepExecutor(),
    "S1.3": S13BreakingPointExecutor(),
}

__all__ = [
    "EXECUTORS",
    "S11BenignExecutor",
    "S12FrameSweepExecutor",
    "S13BreakingPointExecutor",
    "_exec_s1_1",
    "_exec_s1_2",
    "_exec_s1_3",
]

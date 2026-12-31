"""S7 ablation executors."""

from .base_s7 import BaseS7Executor, _exec_s7
from .s7_1_cgnat import S71CgnatExecutor
from .s7_2_pulsing import S72PulsingExecutor

EXECUTORS = {
    "S7.1": S71CgnatExecutor(),
    "S7.2": S72PulsingExecutor(),
}

__all__ = [
    "EXECUTORS",
    "BaseS7Executor",
    "S71CgnatExecutor",
    "S72PulsingExecutor",
    "_exec_s7",
]

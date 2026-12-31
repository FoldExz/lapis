"""S7.2 low-rate pulsing ablation executor."""

from .base_s7 import BaseS7Executor


class S72PulsingExecutor(BaseS7Executor):
    scenario_id = "S7.2"

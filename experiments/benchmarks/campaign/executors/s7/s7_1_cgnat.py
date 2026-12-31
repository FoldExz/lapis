"""S7.1 shared /24 CGNAT collateral ablation executor."""

from .base_s7 import BaseS7Executor


class S71CgnatExecutor(BaseS7Executor):
    scenario_id = "S7.1"

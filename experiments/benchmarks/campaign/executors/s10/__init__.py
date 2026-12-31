"""S10 chaos-recovery executors."""

from .s10_chaos_recovery import S10ChaosRecoveryExecutor, _exec_s10

EXECUTORS = {
    "S10": S10ChaosRecoveryExecutor(),
}

__all__ = [
    "EXECUTORS",
    "S10ChaosRecoveryExecutor",
    "_exec_s10",
]

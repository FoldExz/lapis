"""S3 multi-vector & adaptive executors."""

from .base_s3 import BaseS3Executor, LegacyS33Executor, _exec_s3, _reflectors_active
from .s3_1_multivector import S31MultivectorExecutor
from .s3_2_adaptive import S32AdaptiveExecutor

EXECUTORS = {
    "S3.1": S31MultivectorExecutor(),
    "S3.2": S32AdaptiveExecutor(),
}

__all__ = [
    "EXECUTORS",
    "BaseS3Executor",
    "LegacyS33Executor",
    "S31MultivectorExecutor",
    "S32AdaptiveExecutor",
    "_exec_s3",
    "_reflectors_active",
]

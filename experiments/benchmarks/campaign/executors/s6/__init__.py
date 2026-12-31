"""S6 ACL executors."""

from ._acl_common import _exec_s6, _measure_acl_matrix, _preload_lapis_s6_2_rules, _probe_acl_matrix
from .s6_1_acl_functional import S61AclFunctionalExecutor
from .s6_2_acl_scale import S62AclScaleExecutor

EXECUTORS = {
    "S6.1": S61AclFunctionalExecutor(),
    "S6.2": S62AclScaleExecutor(),
}

__all__ = [
    "EXECUTORS",
    "S61AclFunctionalExecutor",
    "S62AclScaleExecutor",
    "_exec_s6",
    "_measure_acl_matrix",
    "_preload_lapis_s6_2_rules",
    "_probe_acl_matrix",
]

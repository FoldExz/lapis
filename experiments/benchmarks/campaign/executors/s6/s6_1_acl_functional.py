"""S6.1 ACL functional matrix executor."""

from ..base import RunContext, ScenarioExecutor
from ._acl_common import _exec_s6


class S61AclFunctionalExecutor(ScenarioExecutor):
    scenario_id = "S6.1"

    def execute(self, ctx: RunContext) -> dict:
        return _exec_s6(
            ctx.protocol, ctx.run, ctx.handle, ctx.cfg, ctx.runner, ctx.work_dir,
            monotonic=ctx.monotonic,
            s6_2_preloaded=ctx.s6_2_preloaded,
        )

"""S6.2 ACL rule-scale executor."""

from ..base import RunContext, ScenarioExecutor
from ._acl_common import _exec_s6, _preload_lapis_s6_2_rules


class S62AclScaleExecutor(ScenarioExecutor):
    scenario_id = "S6.2"

    def pre_snapshot(self, ctx: RunContext) -> None:
        # AUD-S6-PRELOAD: Install LAPIS S6.2 scale ruleset BEFORE boundary snapshots,
        # matching nftables rule installation during start_baseline_engine.
        if ctx.is_lapis and ctx.topology != "offline":
            _preload_lapis_s6_2_rules(ctx.runner, ctx.cfg, int(ctx.run["variant"]))
            ctx.s6_2_preloaded = True

    def execute(self, ctx: RunContext) -> dict:
        return _exec_s6(
            ctx.protocol, ctx.run, ctx.handle, ctx.cfg, ctx.runner, ctx.work_dir,
            monotonic=ctx.monotonic,
            s6_2_preloaded=ctx.s6_2_preloaded,
        )

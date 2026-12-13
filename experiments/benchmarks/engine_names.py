"""Canonical LAPIS benchmark engine selectors and legacy-name normalization."""

import warnings

LAPIS_ENGINE_SPECS = {
    "lapis-macro-only-rule": ("macro-only", "rule"),
    "lapis-two-tier-rule": ("two-tier", "rule"),
    "lapis-shadow-rule": ("shadow", "rule"),
    "lapis-macro-only-hst": ("macro-only", "hst"),
    "lapis-macro-only-loda": ("macro-only", "loda"),
    "lapis-two-tier-hst": ("two-tier", "hst"),
    "lapis-two-tier-loda": ("two-tier", "loda"),
    "lapis-macro-only-dt": ("macro-only", "dt"),
    "lapis-macro-only-rf": ("macro-only", "rf"),
    "lapis-macro-only-mlp": ("macro-only", "mlp"),
    "lapis-two-tier-dt": ("two-tier", "dt"),
    "lapis-two-tier-rf": ("two-tier", "rf"),
    "lapis-two-tier-mlp": ("two-tier", "mlp"),
}

SUPERVISED_LAPIS_ENGINES: frozenset[str] = frozenset(
    name for name, (_mode, model) in LAPIS_ENGINE_SPECS.items()
    if model in ("dt", "rf", "mlp")
)

LAPIS_ENGINE_TRACKS: dict[str, str] = {
    name: (
        "supervised_reference_ml" if name in SUPERVISED_LAPIS_ENGINES
        else "deterministic" if model == "rule" and mode != "two-tier"
        else "adaptive_inline_ml"
    )
    for name, (mode, model) in LAPIS_ENGINE_SPECS.items()
}

LEGACY_LAPIS_ENGINE_ALIASES = {
    "lapis-v5-macro": "lapis-macro-only-rule",
    "lapis-v5-twotier": "lapis-two-tier-rule",
    "lapis-v5-shadow": "lapis-shadow-rule",
    "lapis-v5-macro-hst": "lapis-macro-only-hst",
    "lapis-v5-macro-loda": "lapis-macro-only-loda",
    "lapis-v5-twotier-hst": "lapis-two-tier-hst",
    "lapis-v5-twotier-loda": "lapis-two-tier-loda",
}

LAPIS_ENGINE_SPECS_WITH_ALIASES = {
    **LAPIS_ENGINE_SPECS,
    **{
        alias: LAPIS_ENGINE_SPECS[canonical]
        for alias, canonical in LEGACY_LAPIS_ENGINE_ALIASES.items()
    },
}

TWOTIER_READINESS_ENGINES = tuple(
    name for name, (mode, _model) in LAPIS_ENGINE_SPECS.items()
    if mode in ("two-tier", "shadow")
)


def normalize_lapis_engine_name(name: str) -> str:
    canonical = canonical_lapis_engine_name(name)
    if canonical == name:
        return canonical
    warnings.warn(
        f"Engine selector {name!r} is deprecated; use {canonical!r}.",
        FutureWarning,
        stacklevel=2,
    )
    return canonical


def canonical_lapis_engine_name(name: str) -> str:
    return LEGACY_LAPIS_ENGINE_ALIASES.get(name, name)


def canonicalize_lapis_run_id(run_id: str) -> str:
    for alias, canonical in sorted(
        LEGACY_LAPIS_ENGINE_ALIASES.items(),
        key=lambda item: len(item[0]),
        reverse=True,
    ):
        run_id = run_id.replace(alias, canonical)
    return run_id

#!/usr/bin/env python3
"""ZIPIA v7 feature-flag helpers.

The six v7 upgrades are ON by default and run automatically. Each one can be
switched off independently so legacy behaviour can be compared with v7
behaviour on the same target:

    ZIPIA_V7=0                      disable all six upgrades (advanced/benchmark use)
    ZIPIA_V7_BRAIN=0                disable token-efficient AI brain
    ZIPIA_V7_TESTABILITY=0          disable Test / Skip / Defer intelligence
    ZIPIA_V7_COVERAGE=0             disable persistent active coverage ledger
    ZIPIA_V7_DISCOVERY=0            disable deep / hidden / rogue discovery
    ZIPIA_V7_SCHEDULER=0            disable adaptive exploration + chain scheduler
    ZIPIA_V7_EVIDENCE=0             disable evidence & outcome intelligence

Per-feature variables override the master switch. Explicit `=1` values keep
working too. When no relevant variable is set, everything defaults to ON.
"""
from __future__ import annotations

import os
from typing import Any, Dict, Iterable, Optional

FEATURES = ("brain", "testability", "coverage", "discovery", "scheduler", "evidence")
TRUTHY = ("1", "true", "yes", "on", "enabled")
FALSY = ("0", "false", "no", "off", "disabled")


def _env_bool(name: str) -> Optional[bool]:
    raw = os.environ.get(name)
    if raw is None:
        return None
    val = str(raw).strip().lower()
    if val in TRUTHY:
        return True
    if val in FALSY:
        return False
    return None


def v7_enabled(feature: Optional[str] = None) -> bool:
    """Return True when v7 (or a specific v7 feature) is enabled.

    Precedence: per-feature env var > master env var > default ON.
    """
    master = _env_bool("ZIPIA_V7")
    master_on = True if master is None else bool(master)
    if not feature:
        return master_on
    feat = str(feature).strip().lower()
    per = _env_bool(f"ZIPIA_V7_{feat.upper()}")
    if per is not None:
        return per
    return master_on


def v7_flags() -> Dict[str, Any]:
    """Serializable snapshot of v7 switches (for reports/telemetry)."""
    return {
        "master": v7_enabled(),
        "features": {feat: v7_enabled(feat) for feat in FEATURES},
        "env": {
            "ZIPIA_V7": os.environ.get("ZIPIA_V7", ""),
            **{f"ZIPIA_V7_{f.upper()}": os.environ.get(f"ZIPIA_V7_{f.upper()}", "") for f in FEATURES},
        },
    }


def add_v7_options(ap: Any) -> None:
    """Compatibility no-op.

    ZIPIA v7 is always automatic now. There are no --v7 or --no-v7 CLI flags.
    Use the ZIPIA_V7 env var only for advanced benchmark/legacy comparisons.
    """
    return None


def apply_cli_flags(args: Any) -> Dict[str, bool]:
    """Compatibility helper returning the current env-resolved feature snapshot."""
    return {feat: v7_enabled(feat) for feat in FEATURES}


__all__ = ["FEATURES", "v7_enabled", "v7_flags", "add_v7_options", "apply_cli_flags"]

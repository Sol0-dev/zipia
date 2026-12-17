#!/usr/bin/env python3
"""ZIPIA v7 feature-flag helpers.

The six v7 upgrades are independently toggleable so legacy behaviour can be
compared with v7 behaviour on the same target:

    ZIPIA_V7=1                      enable all six upgrades
    ZIPIA_V7_BRAIN=1                token-efficient AI brain
    ZIPIA_V7_TESTABILITY=1          Test / Skip / Defer intelligence
    ZIPIA_V7_COVERAGE=1             persistent active coverage ledger
    ZIPIA_V7_DISCOVERY=1            deep / hidden / rogue discovery
    ZIPIA_V7_SCHEDULER=1            adaptive exploration + chain scheduler
    ZIPIA_V7_EVIDENCE=1             evidence & outcome intelligence

Per-feature variables override the master switch.  Defaults are intentionally
OFF (opt-in) so existing runs/tests keep legacy behaviour unless v7 is enabled.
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
    """Return True when v7 (or a specific v7 feature) is enabled."""
    master = _env_bool("ZIPIA_V7")
    if not feature:
        return bool(master)
    feat = str(feature).strip().lower()
    per = _env_bool(f"ZIPIA_V7_{feat.upper()}")
    if per is not None:
        return per
    return bool(master)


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
    """Add optional CLI flags to an argparse parser/group (discoverable v7 flags)."""
    g = ap.add_argument_group("v7 upgrades (default: off; env ZIPIA_V7 / ZIPIA_V7_<FEATURE>)")
    g.add_argument(
        "--v7",
        dest="v7",
        action="store_true",
        default=None,
        help="enable all ZIPIA v7 upgrades (equivalent to ZIPIA_V7=1)",
    )
    g.add_argument(
        "--no-v7",
        dest="v7",
        action="store_false",
        help="disable all ZIPIA v7 upgrades (legacy behaviour)",
    )
    g.add_argument(
        "--v7-features",
        default=None,
        metavar="LIST",
        help="comma-separated v7 upgrades: brain,testability,coverage,discovery,scheduler,evidence",
    )


def apply_cli_flags(args: Any) -> Dict[str, bool]:
    """Translate parsed --v7 / --v7-features flags into env overrides.

    Only explicit CLI values are applied; untouched flags leave environment
    configuration intact. Returns the effective per-feature snapshot.
    """
    v7_val = getattr(args, "v7", None)
    if v7_val is True:
        os.environ["ZIPIA_V7"] = "1"
    elif v7_val is False:
        os.environ["ZIPIA_V7"] = "0"
        for feat in FEATURES:
            os.environ[f"ZIPIA_V7_{feat.upper()}"] = "0"
    raw_features = getattr(args, "v7_features", None)
    if raw_features:
        items = raw_features if isinstance(raw_features, (list, tuple)) else str(raw_features).split(",")
        for item in items:
            feat = str(item).strip().lower()
            if feat in FEATURES:
                os.environ[f"ZIPIA_V7_{feat.upper()}"] = "1"
    return {feat: v7_enabled(feat) for feat in FEATURES}


__all__ = ["FEATURES", "v7_enabled", "v7_flags", "add_v7_options", "apply_cli_flags"]

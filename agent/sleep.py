"""Interruptible sleep tool and helpers (ported from ARTEX/Norma Sleep).

The agent-facing ``sleep`` tool waits N seconds (clamped to 1-3600), is
read-only/concurrent, and returns ``slept Ns`` once the wait finishes or
``sleep interrupted`` when its cancellation signal fires.  A task/worker stop
event is the cancellation signal, so a pause, timeout or Ctrl+C wakes at once
instead of blocking out the requested duration.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional, Union

MIN_SLEEP_SECONDS = 1
MAX_SLEEP_SECONDS = 3600

SLEEP_TOOL_NAME = "sleep"
SLEEP_TOOL_DESCRIPTION = (
    "Waits for N seconds, then returns. Use to let a backgrounded command make "
    "progress before reading its partial output with TaskOutput. Interrupted "
    "immediately if the run is paused or stopped."
)
SLEEP_TOOL_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "seconds": {
            "type": "integer",
            "description": "Seconds to wait, 1-3600.",
            "minimum": MIN_SLEEP_SECONDS,
            "maximum": MAX_SLEEP_SECONDS,
        }
    },
    "required": ["seconds"],
}

CancelSignal = Union[None, threading.Event, Callable[[], bool], Any]


def _cancelled(cancel: CancelSignal) -> bool:
    if cancel is None:
        return False
    try:
        if isinstance(cancel, threading.Event):
            return cancel.is_set()
        if callable(cancel):
            return bool(cancel())
        is_set = getattr(cancel, "is_set", None)
        if callable(is_set):
            return bool(is_set())
    except Exception:
        return False
    return False


def clamp_sleep_seconds(value: Any) -> int:
    """Coerce a requested duration to the 1..3600 second tool contract.

    Missing/non-numeric values become 1, matching the reference implementation
    where a zero-value request waits one second.  Values outside the range are
    clamped rather than rejected.
    """
    try:
        seconds = int(float(value))
    except (TypeError, ValueError):
        seconds = 0
    if seconds < MIN_SLEEP_SECONDS:
        return MIN_SLEEP_SECONDS
    if seconds > MAX_SLEEP_SECONDS:
        return MAX_SLEEP_SECONDS
    return seconds


def wait_interruptible(seconds: float, cancel: CancelSignal = None) -> bool:
    """Wait up to ``seconds``; return True when the full wait elapsed.

    Returns False as soon as ``cancel`` is set.  Works with ``threading.Event``
    (native wait), callables or any object exposing ``is_set()``.
    """
    try:
        duration = max(0.0, float(seconds or 0.0))
    except (TypeError, ValueError):
        duration = 0.0
    if duration <= 0:
        return not _cancelled(cancel)
    if _cancelled(cancel):
        return False
    if isinstance(cancel, threading.Event):
        return not cancel.wait(duration)
    deadline = time.monotonic() + duration
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return not _cancelled(cancel)
        if _cancelled(cancel):
            return False
        time.sleep(min(0.05, remaining))


def run_sleep(seconds: Any = 1, cancel: CancelSignal = None) -> str:
    """Port of Norma's Sleep tool: return ``slept Ns`` or ``sleep interrupted``."""
    wait_seconds = clamp_sleep_seconds(seconds)
    if wait_interruptible(wait_seconds, cancel):
        return f"slept {wait_seconds}s"
    return "sleep interrupted"


@dataclass
class SleepTool:
    """Tool descriptor/callable matching the ``sleep`` built-in contract."""

    name: str = SLEEP_TOOL_NAME
    description: str = SLEEP_TOOL_DESCRIPTION
    input_schema: Dict[str, Any] = None  # type: ignore[assignment]
    read_only: bool = True
    concurrent: bool = True

    def __post_init__(self) -> None:
        if self.input_schema is None:
            self.input_schema = SLEEP_TOOL_SCHEMA

    def call(self, payload: Any = None, cancel: CancelSignal = None, **kwargs: Any) -> str:
        if isinstance(payload, dict):
            seconds = payload.get("seconds", kwargs.get("seconds", 1))
        elif payload is None:
            seconds = kwargs.get("seconds", 1)
        else:
            seconds = payload
        return run_sleep(seconds, cancel)

    def is_read_only(self) -> bool:
        return True

    def is_concurrent(self) -> bool:
        return True

    def spec(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": self.input_schema,
            "read_only": self.read_only,
            "concurrent": self.concurrent,
        }


def sleep_tool_spec() -> Dict[str, Any]:
    return SleepTool().spec()


def new_sleep_tool() -> SleepTool:
    return SleepTool()

#!/usr/bin/env python3
"""ZIPIA v7 shared persistent state layer.

This module is intentionally standalone and stdlib-only.  It provides:

* atomic JSON reads/writes (unique temp file + fsync + ``os.replace`` + an
  advisory cross-process lock),
* :class:`StateStore`, a convenience wrapper around a state directory (or a
  mapping of explicit artifact paths) for the five canonical v7 artifacts:

  - ``testability.json``
  - ``coverage_ledger.json``
  - ``outcome_ledger.json``
  - ``novelty_cache.json``
  - ``task_state.json``

* checkpoint / interrupted-task tracking and stale ``in_progress`` recovery,
* backfill/migration helpers from legacy filenames (``testability_ledger.json``,
  ``findings/outcome_feedback.json``, ``brain/decision_cache.json``, ...).

All timestamps are UTC ISO-8601 strings.  Callers may inject ``now`` into task
recovery helpers for deterministic behavior in tests.
"""
from __future__ import annotations

import copy
import datetime as _dt
import json
import os
import tempfile
import threading
import uuid
from contextlib import contextmanager
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

try:  # pragma: no cover - fcntl is available on Linux/macOS
    import fcntl as _fcntl
except Exception:  # pragma: no cover
    _fcntl = None  # type: ignore

SCHEMA_VERSION = 1

ARTIFACT_FILENAMES: Dict[str, str] = {
    "testability": "testability.json",
    "coverage_ledger": "coverage_ledger.json",
    "outcome_ledger": "outcome_ledger.json",
    "novelty_cache": "novelty_cache.json",
    "task_state": "task_state.json",
}

ARTIFACTS: Tuple[str, ...] = tuple(ARTIFACT_FILENAMES.keys())

ARTIFACT_ALIASES: Dict[str, str] = {
    "coverage": "coverage_ledger",
    "coverage_json": "coverage_ledger",
    "outcomes": "outcome_ledger",
    "outcome": "outcome_ledger",
    "outcome_feedback": "outcome_ledger",
    "novelty": "novelty_cache",
    "decision_cache": "novelty_cache",
    "tasks": "task_state",
    "task": "task_state",
}

# Legacy -> canonical migration candidates, resolved relative to state/legacy
# root in deterministic order.
LEGACY_SOURCES: Dict[str, Tuple[str, ...]] = {
    "testability": (
        "testability_ledger.json",
        "state/testability_ledger.json",
        "ledgers/testability_ledger.json",
    ),
    "coverage_ledger": (
        "ledgers/coverage_ledger.json",
        "coverage/coverage_ledger.json",
        "hits/coverage_ledger.json",
        "state/coverage_ledger.json",
    ),
    "outcome_ledger": (
        "findings/outcome_feedback.json",
        "outcome_feedback.json",
        "outcomes/outcome_feedback.json",
        "ledgers/outcome_feedback.json",
    ),
    "novelty_cache": (
        "brain/decision_cache.json",
        "decision_cache.json",
        "brain/novelty_cache.json",
        "novelty/novelty_cache.json",
    ),
    "task_state": (
        "tasks.json",
        "checkpoint.json",
        "agent/task_state.json",
        "task/task_state.json",
    ),
}

_THREAD_LOCKS: Dict[str, threading.RLock] = {}
_THREAD_LOCKS_GUARD = threading.Lock()


def _utcnow_iso(now: Any = None) -> str:
    if now is None:
        return _dt.datetime.now(_dt.timezone.utc).isoformat()
    if isinstance(now, _dt.datetime):
        if now.tzinfo is None:
            now = now.replace(tzinfo=_dt.timezone.utc)
        return now.astimezone(_dt.timezone.utc).isoformat()
    if isinstance(now, (int, float)):
        return _dt.datetime.fromtimestamp(float(now), tz=_dt.timezone.utc).isoformat()
    text = str(now).strip()
    if not text:
        return _dt.datetime.now(_dt.timezone.utc).isoformat()
    # Allow numeric epoch strings as well as ISO strings.
    try:
        return _dt.datetime.fromtimestamp(float(text), tz=_dt.timezone.utc).isoformat()
    except Exception:
        return text


def _parse_ts(value: Any) -> Optional[float]:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        try:
            return float(value)
        except Exception:
            return None
    text = str(value).strip()
    if not text:
        return None
    try:
        return float(text)
    except Exception:
        pass
    try:
        iso = text[:-1] + "+00:00" if text.endswith("Z") else text
        parsed = _dt.datetime.fromisoformat(iso)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=_dt.timezone.utc)
        return parsed.timestamp()
    except Exception:
        return None


def _resolve_path(path: Any) -> str:
    return os.path.abspath(os.path.expanduser(str(path)))


def _thread_lock_for(path: str) -> threading.RLock:
    key = _resolve_path(path)
    with _THREAD_LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _THREAD_LOCKS[key] = lock
        return lock


@contextmanager
def file_lock(path: Any):
    """Advisory cross-process + in-process exclusive lock for ``path``."""
    absolute = _resolve_path(path)
    parent = os.path.dirname(absolute) or "."
    try:
        os.makedirs(parent, exist_ok=True)
    except Exception:
        pass
    lock = _thread_lock_for(absolute)
    fd: Optional[int] = None
    with lock:
        if _fcntl is not None:
            try:
                lock_path = absolute + ".lock"
                fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
                _fcntl.flock(fd, _fcntl.LOCK_EX)
            except Exception:
                if fd is not None:
                    try:
                        os.close(fd)
                    except Exception:
                        pass
                fd = None
        try:
            yield
        finally:
            if fd is not None:
                try:
                    _fcntl.flock(fd, _fcntl.LOCK_UN)  # type: ignore[union-attr]
                except Exception:
                    pass
                try:
                    os.close(fd)
                except Exception:
                    pass


def atomic_write_json(
    path: Any,
    data: Any,
    *,
    indent: int = 2,
    use_lock: bool = True,
    schema_version: Optional[int] = None,
) -> str:
    """Atomically write ``data`` as JSON to ``path``.

    Uses a unique temp file in the destination directory, flushes/fsyncs it,
    then swaps via ``os.replace`` so readers never observe a partial file.
    Raises on I/O failure.
    """
    absolute = _resolve_path(path)
    parent = os.path.dirname(absolute) or "."
    os.makedirs(parent, exist_ok=True)
    payload = data
    if schema_version is not None and isinstance(payload, dict):
        payload = dict(payload)
        payload.setdefault("schema_version", int(schema_version))

    @contextmanager
    def _maybe_lock():
        if use_lock:
            with file_lock(absolute):
                yield
        else:
            yield

    tmp_path = ""
    try:
        with _maybe_lock():
            fd, tmp_path = tempfile.mkstemp(
                prefix=f".{os.path.basename(absolute)}.",
                suffix=".tmp",
                dir=parent,
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(payload, fh, ensure_ascii=False, indent=indent, sort_keys=True)
                    fh.write("\n")
                    fh.flush()
                    try:
                        os.fsync(fh.fileno())
                    except Exception:
                        pass
                os.replace(tmp_path, absolute)
                tmp_path = ""
                try:
                    dir_fd = os.open(parent, os.O_RDONLY)
                    try:
                        os.fsync(dir_fd)
                    finally:
                        os.close(dir_fd)
                except Exception:
                    pass
            finally:
                if tmp_path:
                    try:
                        os.unlink(tmp_path)
                    except Exception:
                        pass
        return absolute
    except Exception:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except Exception:
                pass
        raise


def atomic_read_json(path: Any, default: Any = None) -> Any:
    """Read JSON from ``path``; return a deep copy of ``default`` on error."""
    if not path:
        return copy.deepcopy(default)
    absolute = _resolve_path(path)
    try:
        with open(absolute, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return copy.deepcopy(default)


def _normalize_artifact(name: str) -> str:
    key = str(name or "").strip().lower()
    if key in ARTIFACT_FILENAMES:
        return key
    if key in ARTIFACT_ALIASES:
        return ARTIFACT_ALIASES[key]
    # Also accept canonical filenames as logical names.
    for artifact, filename in ARTIFACT_FILENAMES.items():
        if key == filename.lower():
            return artifact
    raise KeyError(f"unknown state artifact: {name!r}")


def default_artifact(name: str) -> Dict[str, Any]:
    """Return a fresh minimal default payload for a canonical artifact."""
    key = _normalize_artifact(name)
    now = _utcnow_iso()
    if key == "testability":
        return {
            "schema_version": SCHEMA_VERSION,
            "kind": "zipia_testability_ledger",
            "decisions": [],
            "deferred": [],
        }
    if key == "coverage_ledger":
        return {
            "schema_version": SCHEMA_VERSION,
            "kind": "zipia_coverage_ledger",
            "target": "",
            "created_at": now,
            "updated_at": now,
            "endpoints": {},
            "parameters": {},
            "headers": {},
            "cookies": {},
            "categories": {},
            "auth_contexts": {},
            "history": [],
            "tasks": {},
        }
    if key == "outcome_ledger":
        return {
            "schema_version": SCHEMA_VERSION,
            "kind": "zipia_outcome_ledger",
            "records": [],
        }
    if key == "novelty_cache":
        return {
            "schema_version": SCHEMA_VERSION,
            "kind": "zipia_novelty_cache",
            "entries": {},
            "seen": [],
            "hashes": [],
        }
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "zipia_task_state",
        "tasks": {},
        "interrupted": [],
        "recovered": [],
        "history": [],
        "checkpoint_history": [],
    }


class StateStore:
    """Persistent state store over a state directory or explicit artifact paths.

    Parameters
    ----------
    state_dir:
        Directory containing the five canonical state artifacts.
    paths:
        Optional mapping of artifact name (or canonical filename) to explicit
        path.  Explicit entries override the directory-derived path.
    schema_version:
        Default schema_version written for dictionary artifacts.
    auto_migrate:
        If True, legacy artifacts are backfilled during construction.
    """

    def __init__(
        self,
        state_dir: Optional[str] = None,
        *,
        paths: Optional[Mapping[str, str]] = None,
        schema_version: int = SCHEMA_VERSION,
        auto_migrate: bool = False,
    ) -> None:
        self.state_dir = _resolve_path(state_dir) if state_dir else ""
        self.schema_version = int(schema_version)
        self._explicit_paths: Dict[str, str] = {}
        for raw_name, raw_path in (paths or {}).items():
            if not raw_path:
                continue
            try:
                name = _normalize_artifact(str(raw_name))
            except KeyError:
                # Accept explicit unknown keys as raw filenames? Keep only known
                # artifacts to avoid surprising writes; ignore unknown.
                continue
            self._explicit_paths[name] = _resolve_path(raw_path)
        if auto_migrate:
            self.migrate()

    # -- paths ------------------------------------------------------------
    def artifact_path(self, name: str) -> str:
        key = _normalize_artifact(name)
        if key in self._explicit_paths:
            return self._explicit_paths[key]
        if self.state_dir:
            return os.path.join(self.state_dir, ARTIFACT_FILENAMES[key])
        return ""

    # Backwards/forwards friendly aliases and properties.
    def path_for(self, name: str) -> str:
        return self.artifact_path(name)

    @property
    def testability_path(self) -> str:
        return self.artifact_path("testability")

    @property
    def coverage_ledger_path(self) -> str:
        return self.artifact_path("coverage_ledger")

    @property
    def coverage_path(self) -> str:
        return self.coverage_ledger_path

    @property
    def outcome_ledger_path(self) -> str:
        return self.artifact_path("outcome_ledger")

    @property
    def outcomes_path(self) -> str:
        return self.outcome_ledger_path

    @property
    def novelty_cache_path(self) -> str:
        return self.artifact_path("novelty_cache")

    @property
    def novelty_path(self) -> str:
        return self.novelty_cache_path

    @property
    def task_state_path(self) -> str:
        return self.artifact_path("task_state")

    @property
    def tasks_path(self) -> str:
        return self.task_state_path

    def ensure_dir(self) -> None:
        if self.state_dir:
            os.makedirs(self.state_dir, exist_ok=True)
        for path in self._explicit_paths.values():
            parent = os.path.dirname(path)
            if parent:
                os.makedirs(parent, exist_ok=True)

    def exists(self, name: str) -> bool:
        path = self.artifact_path(name)
        return bool(path and os.path.exists(path))

    # -- generic load/save ------------------------------------------------
    def load_artifact(self, name: str, default: Any = None) -> Any:
        key = _normalize_artifact(name)
        path = self.artifact_path(key)
        fallback = copy.deepcopy(default) if default is not None else default_artifact(key)
        if not path or not os.path.exists(path):
            return fallback
        data = atomic_read_json(path, default=None)
        if data is None:
            return fallback
        if isinstance(data, list) and isinstance(fallback, dict) and key == "outcome_ledger":
            fallback["records"] = list(data)
            return fallback
        if isinstance(data, dict):
            if isinstance(fallback, dict):
                merged = copy.deepcopy(fallback)
                merged.update(data)
                merged.setdefault("schema_version", self.schema_version)
                return merged
            return data
        return fallback

    def save_artifact(self, name: str, data: Any, *, strict: bool = False) -> bool:
        key = _normalize_artifact(name)
        path = self.artifact_path(key)
        if not path:
            return False
        payload = copy.deepcopy(data)
        if isinstance(payload, dict):
            payload.setdefault("schema_version", self.schema_version)
        try:
            atomic_write_json(path, payload, use_lock=True)
            return True
        except Exception:
            if strict:
                raise
            return False

    # Short aliases used by callers/tests.
    def load(self, name: str, default: Any = None) -> Any:
        return self.load_artifact(name, default=default)

    def save(self, name: str, data: Any, *, strict: bool = False) -> bool:
        return self.save_artifact(name, data, strict=strict)

    # -- five artifact accessors -----------------------------------------
    def testability(self, default: Any = None) -> Any:
        return self.load_artifact("testability", default=default)

    def coverage_ledger(self, default: Any = None) -> Any:
        return self.load_artifact("coverage_ledger", default=default)

    def coverage(self, default: Any = None) -> Any:
        return self.coverage_ledger(default=default)

    def outcome_ledger(self, default: Any = None) -> Any:
        return self.load_artifact("outcome_ledger", default=default)

    def outcomes(self, default: Any = None) -> Any:
        return self.outcome_ledger(default=default)

    def novelty_cache(self, default: Any = None) -> Any:
        return self.load_artifact("novelty_cache", default=default)

    def novelty(self, default: Any = None) -> Any:
        return self.novelty_cache(default=default)

    def task_state(self, default: Any = None) -> Any:
        return self.load_artifact("task_state", default=default)

    def tasks(self, default: Any = None) -> Any:
        return self.task_state(default=default)

    def save_testability(self, data: Any, *, strict: bool = False) -> bool:
        return self.save_artifact("testability", data, strict=strict)

    def save_coverage_ledger(self, data: Any, *, strict: bool = False) -> bool:
        return self.save_artifact("coverage_ledger", data, strict=strict)

    def save_coverage(self, data: Any, *, strict: bool = False) -> bool:
        return self.save_coverage_ledger(data, strict=strict)

    def save_outcome_ledger(self, data: Any, *, strict: bool = False) -> bool:
        return self.save_artifact("outcome_ledger", data, strict=strict)

    def save_outcomes(self, data: Any, *, strict: bool = False) -> bool:
        return self.save_outcome_ledger(data, strict=strict)

    def save_novelty_cache(self, data: Any, *, strict: bool = False) -> bool:
        return self.save_artifact("novelty_cache", data, strict=strict)

    def save_novelty(self, data: Any, *, strict: bool = False) -> bool:
        return self.save_novelty_cache(data, strict=strict)

    def save_task_state(self, data: Any, *, strict: bool = False) -> bool:
        return self.save_artifact("task_state", data, strict=strict)

    def save_tasks(self, data: Any, *, strict: bool = False) -> bool:
        return self.save_task_state(data, strict=strict)

    # -- task checkpoint / recovery --------------------------------------
    @staticmethod
    def _tasks_map(data: Dict[str, Any]) -> Dict[str, Any]:
        tasks = data.get("tasks")
        if not isinstance(tasks, dict):
            tasks = {}
            data["tasks"] = tasks
        return tasks

    def _append_bounded(self, data: Dict[str, Any], key: str, entry: Dict[str, Any], limit: int = 500) -> None:
        bucket = data.get(key)
        if not isinstance(bucket, list):
            bucket = []
            data[key] = bucket
        bucket.append(entry)
        if len(bucket) > limit:
            del bucket[: len(bucket) - limit]

    def _mutate_task_state(self, mutator: Callable[[Dict[str, Any]], Any]) -> Any:
        path = self.task_state_path
        if not path:
            data = self.task_state()
            if not isinstance(data, dict):
                data = default_artifact("task_state")
            return mutator(data)
        # Hold the cross-process lock across the whole read-modify-write cycle
        # so concurrent workers cannot lose each other's checkpoint updates.
        with file_lock(path):
            raw = atomic_read_json(path, default=None)
            data = raw if isinstance(raw, dict) else default_artifact("task_state")
            if not isinstance(data.get("tasks"), dict):
                data["tasks"] = {}
            result = mutator(data)
            data.setdefault("schema_version", self.schema_version)
            atomic_write_json(path, data, use_lock=False)
        return result

    def checkpoint_task(
        self,
        task_id: str,
        *,
        status: str = "in_progress",
        phase: str = "",
        progress: Any = None,
        intent: Optional[Any] = None,
        metadata: Optional[Mapping[str, Any]] = None,
        result: Optional[Any] = None,
        reason: str = "",
        now: Any = None,
    ) -> Dict[str, Any]:
        """Create/update a task checkpoint in ``task_state.json``."""
        tid = str(task_id or "").strip() or f"task-{uuid.uuid4().hex[:12]}"
        ts = _utcnow_iso(now)

        def mut(data: Dict[str, Any]) -> Dict[str, Any]:
            tasks = self._tasks_map(data)
            entry = tasks.get(tid)
            if not isinstance(entry, dict):
                entry = {
                    "task_id": tid,
                    "created_at": ts,
                    "attempts": 0,
                    "resume_count": 0,
                    "checkpoints": 0,
                }
                tasks[tid] = entry
            entry["task_id"] = tid
            entry["status"] = str(status or "in_progress")
            entry["updated_at"] = ts
            entry["checkpoints"] = int(entry.get("checkpoints") or 0) + 1
            if phase or "phase" not in entry:
                entry["phase"] = str(phase or "")
            if progress is not None:
                entry["progress"] = progress
            if intent is not None:
                entry["intent"] = copy.deepcopy(intent)
            if metadata is not None:
                meta = entry.get("metadata")
                if not isinstance(meta, dict):
                    meta = {}
                meta.update(copy.deepcopy(dict(metadata)))
                entry["metadata"] = meta
            if result is not None:
                entry["result"] = copy.deepcopy(result)
            if reason:
                entry["reason"] = str(reason)[:240]
            if entry["status"] in ("in_progress", "running") and not entry.get("started_at"):
                entry["started_at"] = ts
            if entry["status"] in ("completed", "failed", "cancelled", "done"):
                entry["completed_at"] = ts
            if entry["status"] == "interrupted":
                entry["interrupted_at"] = ts
            self._append_bounded(
                data,
                "checkpoint_history",
                {"task_id": tid, "status": entry["status"], "phase": entry.get("phase") or "", "at": ts},
                limit=500,
            )
            data["updated_at"] = ts
            return copy.deepcopy(entry)

        return self._mutate_task_state(mut)

    # Alias with succinct naming.
    checkpoint = checkpoint_task

    def get_task(self, task_id: str) -> Optional[Dict[str, Any]]:
        data = self.task_state()
        tasks = self._tasks_map(data)
        entry = tasks.get(str(task_id))
        return copy.deepcopy(entry) if isinstance(entry, dict) else None

    def list_tasks(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        data = self.task_state()
        tasks = self._tasks_map(data)
        wanted = str(status).lower() if status else None
        out: List[Dict[str, Any]] = []
        for tid in sorted(tasks.keys()):
            entry = tasks.get(tid)
            if not isinstance(entry, dict):
                continue
            if wanted and str(entry.get("status") or "").lower() != wanted:
                continue
            out.append(copy.deepcopy(entry))
        return out

    def complete_task(
        self,
        task_id: str,
        *,
        status: str = "completed",
        result: Optional[Any] = None,
        metrics: Optional[Mapping[str, Any]] = None,
        now: Any = None,
    ) -> Dict[str, Any]:
        return self.checkpoint_task(
            task_id,
            status=status,
            result=result,
            metadata=dict(metrics or {}),
            now=now,
        )

    def record_interrupted_task(
        self,
        task_id: str,
        *,
        reason: str = "interrupted",
        details: Optional[Mapping[str, Any]] = None,
        now: Any = None,
    ) -> Dict[str, Any]:
        """Mark one task as interrupted and append it to the interrupted log."""
        tid = str(task_id or "").strip()
        ts = _utcnow_iso(now)

        def mut(data: Dict[str, Any]) -> Dict[str, Any]:
            tasks = self._tasks_map(data)
            entry = tasks.get(tid)
            if not isinstance(entry, dict):
                entry = {
                    "task_id": tid,
                    "created_at": ts,
                    "attempts": 0,
                    "resume_count": 0,
                    "checkpoints": 0,
                }
                tasks[tid] = entry
            previous = str(entry.get("status") or "pending")
            entry["previous_status"] = previous
            entry["status"] = "interrupted"
            entry["reason"] = str(reason or "interrupted")[:240]
            entry["interrupted_at"] = ts
            entry["updated_at"] = ts
            entry["resumable"] = True
            self._append_bounded(
                data,
                "interrupted",
                {
                    "task_id": tid,
                    "at": ts,
                    "reason": entry["reason"],
                    "previous_status": previous,
                    "phase": entry.get("phase") or "",
                    "details": copy.deepcopy(dict(details or {})),
                },
                limit=500,
            )
            self._append_bounded(
                data,
                "history",
                {"at": ts, "event": "interrupted", "task_id": tid, "reason": entry["reason"]},
                limit=1000,
            )
            data["updated_at"] = ts
            return copy.deepcopy(entry)

        return self._mutate_task_state(mut)

    def record_interrupted_tasks(
        self,
        task_ids: Optional[Iterable[str]] = None,
        *,
        reason: str = "interrupted",
        details: Optional[Mapping[str, Any]] = None,
        now: Any = None,
    ) -> List[Dict[str, Any]]:
        """Mark selected (or all active) tasks as interrupted.

        If ``task_ids`` is omitted, all tasks currently ``in_progress`` (or
        ``running``) are recorded as interrupted.
        """
        data = self.task_state()
        tasks = self._tasks_map(data)
        if task_ids is None:
            ids = [
                tid
                for tid in sorted(tasks.keys())
                if isinstance(tasks.get(tid), dict)
                and str((tasks.get(tid) or {}).get("status") or "").lower() in ("in_progress", "running", "issued")
            ]
        else:
            ids = [str(t) for t in task_ids if str(t or "").strip()]
        out: List[Dict[str, Any]] = []
        for tid in ids:
            out.append(self.record_interrupted_task(tid, reason=reason, details=details, now=now))
        return out

    # Singular alias (some callers use the plural-free helper name).
    def mark_task_interrupted(
        self,
        task_id: str,
        *,
        reason: str = "interrupted",
        details: Optional[Mapping[str, Any]] = None,
        now: Any = None,
    ) -> Dict[str, Any]:
        return self.record_interrupted_task(task_id, reason=reason, details=details, now=now)

    def resume_stale_tasks(
        self,
        *,
        max_age_seconds: float = 0.0,
        now: Any = None,
        task_ids: Optional[Iterable[str]] = None,
        statuses: Iterable[str] = ("in_progress", "running", "issued"),
        include_interrupted: bool = True,
        mark_status: str = "pending",
    ) -> List[Dict[str, Any]]:
        """Resume stale in-progress (and optionally interrupted) tasks.

        With ``max_age_seconds <= 0`` every matching task is considered stale.
        Returns deep copies of the resumed task records.
        """
        ts = _utcnow_iso(now)
        now_epoch = _parse_ts(now if now is not None else ts) or _parse_ts(ts) or 0.0
        wanted_statuses = {str(s).lower() for s in (statuses or [])}
        if include_interrupted:
            wanted_statuses.add("interrupted")
        wanted_ids = {str(t) for t in task_ids} if task_ids is not None else None
        cutoff = now_epoch - float(max_age_seconds or 0.0)
        stale_after = float(max_age_seconds or 0.0)

        def mut(data: Dict[str, Any]) -> List[Dict[str, Any]]:
            tasks = self._tasks_map(data)
            resumed: List[Dict[str, Any]] = []
            for tid in sorted(tasks.keys()):
                entry = tasks.get(tid)
                if not isinstance(entry, dict):
                    continue
                if wanted_ids is not None and tid not in wanted_ids:
                    continue
                current = str(entry.get("status") or "").lower()
                if current not in wanted_statuses:
                    continue
                stamp = (
                    _parse_ts(entry.get("updated_at"))
                    or _parse_ts(entry.get("interrupted_at"))
                    or _parse_ts(entry.get("started_at"))
                    or _parse_ts(entry.get("created_at"))
                )
                if stale_after > 0 and stamp is not None and stamp > cutoff:
                    continue
                entry["previous_status"] = entry.get("status")
                entry["status"] = str(mark_status or "pending")
                entry["resumed"] = True
                entry["recovered"] = True
                entry["resumed_at"] = ts
                entry["updated_at"] = ts
                entry["resume_count"] = int(entry.get("resume_count") or 0) + 1
                entry["attempts"] = int(entry.get("attempts") or 0) + 1
                entry.pop("resumable", None)
                self._append_bounded(
                    data,
                    "recovered",
                    {
                        "task_id": tid,
                        "at": ts,
                        "previous_status": entry["previous_status"],
                        "resume_count": entry["resume_count"],
                    },
                    limit=500,
                )
                self._append_bounded(
                    data,
                    "history",
                    {
                        "at": ts,
                        "event": "resumed",
                        "task_id": tid,
                        "previous_status": entry["previous_status"],
                    },
                    limit=1000,
                )
                resumed.append(copy.deepcopy(entry))
            if resumed:
                data["updated_at"] = ts
            return resumed

        return self._mutate_task_state(mut)

    # Clearer aliases for callers.
    recover_interrupted_tasks = resume_stale_tasks
    recover_tasks = resume_stale_tasks

    # -- migration / backfill --------------------------------------------
    def _legacy_root(self, legacy_root: Optional[str] = None) -> str:
        if legacy_root:
            return _resolve_path(legacy_root)
        if self.state_dir:
            return self.state_dir
        for path in self._explicit_paths.values():
            parent = os.path.dirname(os.path.dirname(path))
            if parent:
                return parent
        return os.getcwd()

    @staticmethod
    def _canonicalize_migrated(name: str, data: Any, source_path: str) -> Optional[Dict[str, Any]]:
        if isinstance(data, list):
            if name == "outcome_ledger":
                data = {"records": data}
            else:
                return None
        if not isinstance(data, dict):
            return None
        out = copy.deepcopy(data)
        out.setdefault("schema_version", SCHEMA_VERSION)
        out["migrated_from"] = os.path.basename(source_path)
        if name == "outcome_ledger":
            out.setdefault("records", [])
            out["kind"] = "zipia_outcome_ledger"
            if not isinstance(out.get("records"), list):
                out["records"] = []
        elif name == "novelty_cache":
            entries = out.get("entries")
            if not isinstance(entries, dict):
                entries = {}
                out["entries"] = entries
            out.setdefault("seen", [])
            out.setdefault("hashes", [])
            out["kind"] = "zipia_novelty_cache"
            if not isinstance(out.get("seen"), list):
                out["seen"] = []
            if not isinstance(out.get("hashes"), list):
                out["hashes"] = []
        elif name == "testability":
            out.setdefault("decisions", [])
            out.setdefault("deferred", [])
            out["kind"] = "zipia_testability_ledger"
        elif name == "coverage_ledger":
            out.setdefault("endpoints", {})
            out.setdefault("parameters", {})
            out.setdefault("headers", {})
            out.setdefault("cookies", {})
            out.setdefault("categories", {})
            out.setdefault("auth_contexts", {})
            out.setdefault("history", [])
            out["kind"] = "zipia_coverage_ledger"
        elif name == "task_state":
            out.setdefault("tasks", {})
            out.setdefault("interrupted", [])
            out.setdefault("recovered", [])
            out.setdefault("history", [])
            out["kind"] = "zipia_task_state"
        return out

    def migrate(
        self,
        *,
        legacy_root: Optional[str] = None,
        force: bool = False,
        artifact: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Backfill canonical artifacts from legacy filenames.

        Existing canonical artifacts are left untouched unless ``force=True``.
        Legacy files are copied (not deleted).  Returns a deterministic report:
        ``{"migrated": {...}, "skipped": {...}, "errors": {...}}``.
        """
        root = self._legacy_root(legacy_root)
        if artifact is not None:
            names = [_normalize_artifact(artifact)]
        else:
            names = list(ARTIFACTS)
        report: Dict[str, Any] = {"migrated": {}, "skipped": {}, "errors": {}}
        for name in names:
            dest = self.artifact_path(name)
            if not dest:
                report["skipped"][name] = {"reason": "no_destination_path"}
                continue
            if os.path.exists(dest) and not force:
                report["skipped"][name] = {"reason": "destination_exists", "path": dest}
                continue
            source = ""
            for rel in LEGACY_SOURCES.get(name, ()):
                cand = os.path.join(root, rel)
                if os.path.exists(cand) and os.path.isfile(cand):
                    source = cand
                    break
            if not source:
                report["skipped"][name] = {"reason": "no_legacy_source"}
                continue
            raw = atomic_read_json(source, default=None)
            if raw is None:
                report["errors"][name] = {"reason": "invalid_json", "source": source}
                continue
            canonical = self._canonicalize_migrated(name, raw, source)
            if canonical is None:
                report["errors"][name] = {"reason": "unsupported_legacy_shape", "source": source}
                continue
            try:
                atomic_write_json(dest, canonical, use_lock=True)
            except Exception as exc:  # pragma: no cover - defensive
                report["errors"][name] = {"reason": "write_failed", "source": source, "error": str(exc)}
                continue
            report["migrated"][name] = {
                "source": source,
                "destination": dest,
                "kind": canonical.get("kind"),
            }
        return report


def migrate_state(
    state_dir: Optional[str] = None,
    *,
    store: Optional[StateStore] = None,
    paths: Optional[Mapping[str, str]] = None,
    legacy_root: Optional[str] = None,
    force: bool = False,
    artifact: Optional[str] = None,
) -> Dict[str, Any]:
    """Convenience standalone wrapper around :meth:`StateStore.migrate`."""
    target = store or StateStore(state_dir, paths=paths)
    return target.migrate(legacy_root=legacy_root, force=force, artifact=artifact)


# Friendly alias.
backfill_legacy_state = migrate_state


__all__ = [
    "SCHEMA_VERSION",
    "ARTIFACTS",
    "ARTIFACT_FILENAMES",
    "ARTIFACT_ALIASES",
    "LEGACY_SOURCES",
    "StateStore",
    "default_artifact",
    "file_lock",
    "atomic_read_json",
    "atomic_write_json",
    "migrate_state",
    "backfill_legacy_state",
]

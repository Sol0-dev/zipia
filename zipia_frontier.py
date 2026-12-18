#!/usr/bin/env python3
"""Active-SLAM-style coverage frontier for Zipia (stdlib-only).

Cells are addressed by ``(risk_class, surface, actor)`` and carry an explicit
state plus evidence/reason metadata:

* ``open`` / ``claimed`` - work still available (or leased),
* ``verified_clean`` - exercised with bound evidence and no signal,
* ``vulnerable`` - bound evidence backs a finding,
* ``blocked`` / ``terminal`` - bounded-retry exhaustion or explicit terminal
  reason; these cells are never reissued.

The frontier is deliberately small and deterministic: it does not replace the
planner/worker architecture, it provides anti-poll intent suppression,
fail-loop detection and an explicit contract that verified/terminal states
require a reason (and evidence for verified_cells).
"""
from __future__ import annotations

import copy
import hashlib
import json
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

CELL_STATES = (
    "open",
    "claimed",
    "verified_clean",
    "vulnerable",
    "blocked",
    "terminal",
)
TERMINAL_STATES = ("verified_clean", "vulnerable", "blocked", "terminal")


def _fingerprint(*parts: Any) -> str:
    blob = json.dumps(parts, sort_keys=True, default=str, ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8", "replace")).hexdigest()[:24]


def _evidence_present(evidence: Any) -> bool:
    if not isinstance(evidence, Mapping):
        return bool(evidence)
    if not evidence:
        return False
    req = evidence.get("request")
    resp = evidence.get("response")
    if isinstance(req, Mapping) and isinstance(resp, Mapping):
        url = str(req.get("url") or "")
        status = resp.get("status")
        try:
            status_i = int(status or 0)
        except Exception:
            status_i = 0
        return bool(url and status_i > 0 and status_i not in (404, 410))
    return bool(evidence.get("evidence_id") or evidence.get("finding_id") or evidence.get("evidence_refs"))


class CoverageFrontier:
    def __init__(self, *, max_attempts: int = 3) -> None:
        self.max_attempts = max(1, int(max_attempts or 3))
        self.cells: Dict[str, Dict[str, Any]] = {}
        self.intent_fingerprints: Dict[str, Dict[str, Any]] = {}
        self.transitions: List[Dict[str, Any]] = []

    @staticmethod
    def cell_key(risk_class: str, surface: str, actor: str = "anonymous") -> str:
        return f"{str(risk_class or 'generic').lower()}|{str(surface or 'endpoint')[:240]}|{str(actor or 'anonymous').lower()}"

    def ensure_cell(
        self,
        risk_class: str,
        surface: str,
        actor: str = "anonymous",
        *,
        risk_score: int = 0,
        state: str = "open",
        reason: str = "",
        evidence: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        key = self.cell_key(risk_class, surface, actor)
        cell = self.cells.get(key)
        if cell is None:
            cell = {
                "key": key,
                "risk_class": str(risk_class or "generic").lower(),
                "surface": str(surface or "endpoint")[:240],
                "actor": str(actor or "anonymous").lower(),
                "state": state if state in CELL_STATES else "open",
                "risk_score": int(risk_score or 0),
                "attempts": 0,
                "retries": 0,
                "reason": str(reason or ""),
                "evidence": copy.deepcopy(dict(evidence)) if isinstance(evidence, Mapping) else None,
                "fingerprint": _fingerprint(risk_class, surface, actor),
                "created_at": len(self.transitions),
                "updated_at": len(self.transitions),
                "terminal_reason": "",
            }
            self.cells[key] = cell
        else:
            if risk_score:
                cell["risk_score"] = max(int(cell.get("risk_score") or 0), int(risk_score))
        return cell

    def _transition(self, cell: Dict[str, Any], state: str, reason: str = "", evidence: Any = None) -> None:
        cell["state"] = state
        cell["updated_at"] = len(self.transitions)
        if reason:
            cell["reason"] = str(reason)[:300]
        if evidence is not None:
            cell["evidence"] = copy.deepcopy(evidence)
        self.transitions.append(
            {
                "key": cell["key"],
                "state": state,
                "reason": str(reason or "")[:300],
                "has_evidence": _evidence_present(cell.get("evidence")),
            }
        )
        if len(self.transitions) > 1000:
            self.transitions = self.transitions[-1000:]

    def claim(self, cell_key: str) -> Optional[Dict[str, Any]]:
        cell = self.cells.get(cell_key)
        if not isinstance(cell, dict):
            return None
        if cell.get("state") in TERMINAL_STATES or cell.get("state") == "claimed":
            return None
        if int(cell.get("attempts") or 0) >= self.max_attempts:
            cell["state"] = "terminal"
            cell["terminal_reason"] = "max_attempts_exhausted"
            return None
        cell["state"] = "claimed"
        cell["attempts"] = int(cell.get("attempts") or 0) + 1
        cell["updated_at"] = len(self.transitions)
        return copy.deepcopy(cell)

    def mark_verified(
        self,
        cell_key: str,
        *,
        vulnerable: bool,
        evidence: Any,
        reason: str = "",
    ) -> bool:
        cell = self.cells.get(cell_key)
        if not isinstance(cell, dict):
            return False
        if not _evidence_present(evidence):
            self._transition(cell, "blocked", "missing_bound_evidence: " + (reason or "verification requires proof"))
            return False
        state = "vulnerable" if vulnerable else "verified_clean"
        self._transition(cell, state, reason or ("bound finding evidence" if vulnerable else "executed with no signal"), evidence)
        return True

    def mark_terminal(self, cell_key: str, reason: str, *, state: str = "terminal") -> bool:
        cell = self.cells.get(cell_key)
        if not isinstance(cell, dict):
            return False
        if not str(reason or "").strip():
            reason = "terminal_without_reason"
        if state not in ("blocked", "terminal", "verified_clean", "vulnerable"):
            state = "terminal"
        self._transition(cell, state, reason)
        cell["terminal_reason"] = str(reason)[:300]
        return True

    def record_no_progress(
        self,
        cell_key: Optional[str],
        *,
        intent_fingerprint: str = "",
        reason: str = "no_progress",
    ) -> Optional[str]:
        if cell_key and cell_key in self.cells:
            cell = self.cells[cell_key]
            cell["retries"] = int(cell.get("retries") or 0) + 1
            cell["state"] = "open" if int(cell.get("attempts") or 0) < self.max_attempts else "terminal"
            cell["reason"] = str(reason)[:200]
            if cell["state"] == "terminal":
                cell["terminal_reason"] = "max_attempts_exhausted_no_progress"
        fp = str(intent_fingerprint or "")
        if fp:
            rec = self.intent_fingerprints.setdefault(fp, {"attempts": 0, "failures": 0, "last_reason": ""})
            rec["attempts"] = int(rec.get("attempts") or 0) + 1
            rec["failures"] = int(rec.get("failures") or 0) + 1
            rec["last_reason"] = str(reason)[:200]
            if rec["failures"] >= self.max_attempts:
                return "fail_loop_detected"
        return None

    def should_emit_intent(self, fingerprint: str, *, max_repeats: Optional[int] = None) -> bool:
        fp = str(fingerprint or "")
        if not fp:
            return True
        cap = max(1, int(max_repeats or self.max_attempts))
        rec = self.intent_fingerprints.get(fp)
        if not rec:
            return True
        return int(rec.get("attempts") or 0) < cap and int(rec.get("failures") or 0) < cap

    def note_intent(self, fingerprint: str, *, reason: str = "") -> None:
        fp = str(fingerprint or "")
        if not fp:
            return
        rec = self.intent_fingerprints.setdefault(fp, {"attempts": 0, "failures": 0, "last_reason": ""})
        rec["attempts"] = int(rec.get("attempts") or 0) + 1
        if reason:
            rec["last_reason"] = str(reason)[:200]

    def open_cells(self, limit: Optional[int] = None) -> List[Dict[str, Any]]:
        cells = [
            c
            for c in self.cells.values()
            if isinstance(c, dict)
            and c.get("state") in ("open",)
            and int(c.get("attempts") or 0) < self.max_attempts
        ]
        cells.sort(
            key=lambda c: (
                -int(c.get("risk_score") or 0),
                int(c.get("attempts") or 0),
                str(c.get("key") or ""),
            )
        )
        out = [copy.deepcopy(c) for c in cells]
        return out[: max(1, int(limit))] if limit else out

    def stats(self) -> Dict[str, Any]:
        by_state: Dict[str, int] = {s: 0 for s in CELL_STATES}
        for c in self.cells.values():
            st = str(c.get("state") or "open")
            by_state[st] = by_state.get(st, 0) + 1
        return {
            "cells": len(self.cells),
            "by_state": by_state,
            "open": by_state.get("open", 0),
            "terminal": sum(by_state.get(s, 0) for s in TERMINAL_STATES),
            "intent_fingerprints": len(self.intent_fingerprints),
            "fail_loops": sum(
                1 for rec in self.intent_fingerprints.values() if int(rec.get("failures") or 0) >= self.max_attempts
            ),
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": 1,
            "kind": "zipia_coverage_frontier",
            "max_attempts": self.max_attempts,
            "cells": copy.deepcopy(self.cells),
            "intent_fingerprints": copy.deepcopy(self.intent_fingerprints),
            "stats": self.stats(),
            "transitions": copy.deepcopy(self.transitions[-200:]),
        }

    @classmethod
    def from_ledger(cls, ledger_data: Mapping[str, Any], *, max_attempts: int = 3) -> "CoverageFrontier":
        frontier = cls(max_attempts=max_attempts)
        data = ledger_data if isinstance(ledger_data, Mapping) else {}
        endpoints = data.get("endpoints") or {}
        params = data.get("parameters") or {}
        cats = data.get("categories") or {}
        ctxs = data.get("auth_contexts") or {}
        actors = [str(k) for k, v in ctxs.items() if isinstance(v, Mapping) and v.get("authenticated")] or ["anonymous"]
        for pkey, p in params.items():
            if not isinstance(p, Mapping):
                continue
            surface = f"{p.get('method') or 'GET'} {p.get('path') or p.get('endpoint') or ''} [{p.get('location') or 'query'}:{p.get('name') or ''}]"
            risk_classes = list(p.get("desired_categories") or p.get("required_categories") or ["generic"])
            if not risk_classes:
                risk_classes = ["generic"]
            params_cats = p.get("categories") or {}
            for rcat in risk_classes:
                for actor in actors:
                    risk = int(p.get("attempts") or 0)
                    state = "open"
                    reason = "not_tested"
                    evidence = None
                    signal_cat = params_cats.get(rcat) if isinstance(params_cats, Mapping) else None
                    if str(p.get("verification_status") or "") == "verified":
                        state = "vulnerable"
                        reason = "ledger_verified_finding"
                        evidence = {"evidence_id": f"ledger-verification:{pkey}"}
                    elif isinstance(signal_cat, Mapping) and int(signal_cat.get("signals") or 0) > 0:
                        state = "open"
                        reason = "observed_signal_needs_verification"
                    elif isinstance(signal_cat, Mapping) and str(signal_cat.get("status") or "") in ("executed", "completed", "tested"):
                        state = "verified_clean"
                        reason = "executed_no_signal"
                        evidence = {"evidence_id": f"ledger-execution:{pkey}"}
                    elif int(p.get("attempts") or 0) >= max_attempts and str(p.get("execution_status") or "") in ("mapped", "not_tested", "failed"):
                        state = "terminal"
                        reason = "max_attempts_exhausted"
                    frontier.ensure_cell(
                        rcat,
                        surface,
                        actor,
                        risk_score=risk,
                        state=state,
                        reason=reason,
                        evidence=evidence,
                    )
        for ekey, ep in endpoints.items():
            if not isinstance(ep, Mapping):
                continue
            status = ep.get("status")
            if ep.get("reachable") is False or status in (0, 404, 410, None):
                if "status" in ep or ep.get("reachable") is False:
                    surface = f"{ep.get('method') or 'GET'} {ep.get('path') or ep.get('url') or ''}"
                    frontier.ensure_cell(
                        "reachability",
                        surface,
                        "anonymous",
                        state="terminal",
                        reason=f"unreachable_status:{status}",
                    )
        for cname, centry in cats.items():
            if isinstance(centry, Mapping) and int(centry.get("verified") or 0) > 0:
                frontier.ensure_cell(
                    str(cname or "generic"),
                    "category-summary",
                    "anonymous",
                    state="vulnerable",
                    reason="verified_finding_recorded",
                    evidence={"evidence_id": f"category:{cname}"},
                )
        return frontier

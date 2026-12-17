"""Findings workflow store for Zipia agent tasks.

Workflow:
    finding created -> bind request/response evidence -> mark verification/POE
    -> retester re-runs later (Still reproducible / Fixed / Cannot confirm)
    -> reports/exports.

Evidence is attached directly to findings; there is no global traffic capture
or traffic-tracking subsystem.
"""
from __future__ import annotations

import copy
import datetime as dt
import html
import json
import os
import re
import threading
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urlparse

from .graph import atomic_write_json, utcnow

RETEST_STILL_REPRODUCIBLE = "still_reproducible"
RETEST_FIXED = "fixed"
RETEST_CANNOT_CONFIRM = "cannot_confirm"
RETEST_PENDING = "pending"
RETEST_DISPLAY = {
    RETEST_STILL_REPRODUCIBLE: "Still reproducible",
    RETEST_FIXED: "Fixed",
    RETEST_CANNOT_CONFIRM: "Cannot confirm",
    RETEST_PENDING: "Not retested",
}
SENSITIVE_HEADER_RE = re.compile(
    r"(?i)^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token)$"
)
SENSITIVE_VALUE_RE = re.compile(
    r"(?i)(Bearer\s+[A-Za-z0-9_.-]{16,}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|"
    r"(?:password|passwd|secret|token|api[_-]?key)\s*[:=]\s*[\"']?[^\s\"',;}{]{4,})"
)
FLAG_RE = re.compile(r"(?i)flag\{[A-Za-z0-9_-]{4,}\}")
DEFAULT_REFERENCES = [
    {"name": "OWASP WSTG v4.2", "url": "https://github.com/OWASP/wstg"},
    {"name": "OWASP Top 10 2025", "url": "https://owasp.org/Top10/2025/"},
    {"name": "OWASP API Security Top 10 2023", "url": "https://github.com/OWASP/API-Security"},
    {"name": "OWASP Web Security Testing Guide", "url": "https://owasp.org/www-project-web-security-testing-guide/"},
]


def _redact_text(value: Any, limit: Optional[int] = None) -> str:
    text = str(value or "")
    text = FLAG_RE.sub(lambda m: m.group(0), text)  # keep captured flags
    text = SENSITIVE_VALUE_RE.sub("***REDACTED***", text)
    if limit is not None:
        text = text[:limit]
    return text


def redact_headers(headers: Any) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not isinstance(headers, dict):
        return out
    for k, v in headers.items():
        name = str(k)
        val = str(v)
        if SENSITIVE_HEADER_RE.match(name):
            out[name] = "***REDACTED***"
        else:
            out[name] = _redact_text(val, 1000)
    return out


def sanitize_request(req: Any) -> Dict[str, Any]:
    if not isinstance(req, dict):
        return {}
    out = {
        "method": str(req.get("method") or "GET").upper(),
        "url": _redact_text(req.get("url") or "", 2000),
        "headers": redact_headers(req.get("headers") or {}),
    }
    if req.get("body") is not None:
        out["body"] = _redact_text(req.get("body"), 4000)
    return out


def sanitize_response(resp: Any, body_limit: int = 1200) -> Dict[str, Any]:
    if not isinstance(resp, dict):
        return {}
    body = _redact_text(resp.get("body") or resp.get("body_snippet") or "")
    out = {
        "status": resp.get("status"),
        "headers": redact_headers(resp.get("headers") or {}),
        "length": resp.get("length"),
        "content_type": str(resp.get("content_type") or ""),
        "body_snippet": body[:body_limit],
    }
    if resp.get("error"):
        out["error"] = _redact_text(resp.get("error"), 400)
    return out


def _redact_deep(obj: Any) -> Any:
    if isinstance(obj, str):
        return _redact_text(obj, 4000)
    if isinstance(obj, list):
        return [_redact_deep(x) for x in obj[:30]]
    if isinstance(obj, dict):
        return {str(k): _redact_deep(v) for k, v in obj.items()}
    return obj


def normalize_retest_status(raw: Any) -> str:
    text = str(raw or "").strip().lower().replace("-", "_").replace(" ", "_")
    if text in ("still_reproducible", "still_repro", "reproducible", "confirmed", "open"):
        return RETEST_STILL_REPRODUCIBLE
    if text in ("fixed", "resolved", "patched", "not_reproducible", "gone"):
        return RETEST_FIXED
    return RETEST_CANNOT_CONFIRM


class FindingsStore:
    """Per-task findings with bound request/response evidence and retest history."""

    def __init__(self, task_dir: str, task_id: str = "", autosave: bool = True) -> None:
        self.task_dir = os.path.abspath(task_dir)
        self.task_id = str(task_id or "")
        self.autosave = autosave
        self.path = os.path.join(self.task_dir, "findings", "findings_workflow.json")
        self._lock = threading.RLock()
        self.findings: Dict[str, Dict[str, Any]] = {}
        self._finding_counter = 0
        self._evidence_counter = 0
        self._load()
        os.makedirs(os.path.dirname(self.path), exist_ok=True)

    def _load(self) -> None:
        if not os.path.exists(self.path):
            return
        try:
            raw = json.load(open(self.path, "r", encoding="utf-8"))
        except Exception:
            return
        if not isinstance(raw, dict):
            return
        findings = raw.get("findings")
        if isinstance(findings, dict):
            self.findings = findings
        elif isinstance(findings, list):
            self.findings = {str(f.get("id")): f for f in findings if isinstance(f, dict)}
        self._finding_counter = int(raw.get("finding_counter") or 0)
        self._evidence_counter = int(raw.get("evidence_counter") or 0)
        if self.findings and not self._finding_counter:
            self._finding_counter = max(
                [int(str(f.get("id", "f0")).lstrip("f") or 0) for f in self.findings.values()] or [0]
            )

    def to_dict(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "schema_version": 1,
                "kind": "zipia_findings_workflow",
                "task_id": self.task_id,
                "generated_at": utcnow(),
                "finding_counter": self._finding_counter,
                "evidence_counter": self._evidence_counter,
                "findings": copy.deepcopy(list(self.findings.values())),
            }

    def save(self) -> None:
        with self._lock:
            if self.autosave:
                atomic_write_json(self.path, self.to_dict(), mode=0o600)

    def _new_finding_id(self) -> str:
        self._finding_counter += 1
        return f"f{self._finding_counter}"

    def _new_evidence_id(self) -> str:
        self._evidence_counter += 1
        return f"ev{self._evidence_counter}"

    def _finding_path_key(self, evidence_entries: Optional[List[Dict[str, Any]]], data: Optional[Dict[str, Any]]) -> str:
        for ev in evidence_entries or []:
            if isinstance(ev, dict):
                req = ev.get("request") if isinstance(ev.get("request"), dict) else {}
                url = str(req.get("url") or "")
                if url:
                    try:
                        p = urlparse(url)
                        return f"{(p.hostname or '').lower()}{p.path or '/'}"
                    except Exception:
                        pass
        d = data if isinstance(data, dict) else {}
        for key in ("url", "target", "url_template", "endpoint"):
            url = str(d.get(key) or "")
            if url:
                try:
                    p = urlparse(url)
                    return f"{(p.hostname or '').lower()}{p.path or '/'}"
                except Exception:
                    pass
        return ""

    def find_duplicate(
        self,
        *,
        title: str,
        category: str,
        evidence_entries: Optional[List[Dict[str, Any]]] = None,
        data: Optional[Dict[str, Any]] = None,
    ) -> Optional[str]:
        """Return an existing finding id for the same root cause on the same endpoint."""
        root_classes = {
            "sqli",
            "sql-injection",
            "sql_injection",
            "information_disclosure",
            "info_disclosure",
            "error_disclosure",
            "ssti",
            "lfi",
            "command_injection",
            "cmdi",
            "nosql",
            "nosqli",
        }

        def normalize_cat(raw_cat: Any, raw_title: Any = "") -> str:
            text = f"{raw_cat} {raw_title}".lower().replace("-", "_").replace(" ", "_")
            raw_low = str(raw_cat or "").lower().replace("-", "_").replace(" ", "_")
            if any(k in raw_low for k in ("information_disclosure", "info_disclosure", "error_disclosure", "error_based_information")):
                return "information_disclosure"
            if "disclosure" in text and "sql_injection" not in raw_low:
                return "information_disclosure"
            if any(k in raw_low for k in ("sql_injection", "sqli")) or "sql injection" in str(raw_title or "").lower():
                return "sqli"
            if any(k in raw_low for k in ("ssti", "template_injection")):
                return "ssti"
            if any(k in raw_low for k in ("lfi", "path_traversal", "local_file")):
                return "lfi"
            if any(k in raw_low for k in ("command_injection", "cmdi", "rce")):
                return "command_injection"
            if any(k in raw_low for k in ("nosql", "nosqli")):
                return "nosql"
            return raw_low.strip("_") or "generic"

        cat = normalize_cat(category, title)
        title_key = re.sub(r"\W+", " ", str(title or "").lower()).strip()
        path_key = self._finding_path_key(evidence_entries, data)
        for f in self.findings.values():
            fcat = normalize_cat(f.get("category"), f.get("title"))
            f_title = re.sub(r"\W+", " ", str(f.get("title") or "").lower()).strip()
            f_path = self._finding_path_key(f.get("evidence_refs") or [], f.get("data") or {})
            if cat == fcat and title_key and f_title == title_key and (not path_key or not f_path or path_key == f_path):
                return str(f.get("id"))
            if cat == fcat and cat in root_classes and path_key and f_path and path_key == f_path:
                return str(f.get("id"))
        return None

    def set_exploration_node(self, finding_id: str, node_id: str) -> None:
        with self._lock:
            f = self.findings.get(finding_id)
            if f is not None and node_id and not f.get("exploration_node_id"):
                f["exploration_node_id"] = node_id
                self._touch(f)
                self.save()

    def add_finding(
        self,
        *,
        title: str,
        severity: str = "info",
        category: str = "generic",
        summary: str = "",
        payload: str = "",
        evidence: str = "",
        recommendation: str = "",
        confidence: float = 0.5,
        owasp_refs: Optional[List[str]] = None,
        asset_ids: Optional[List[str]] = None,
        exploration_node_id: str = "",
        intent_id: str = "",
        verified: bool = False,
        poe: bool = False,
        reproduce: Optional[Dict[str, Any]] = None,
        data: Optional[Dict[str, Any]] = None,
        evidence_entries: Optional[List[Dict[str, Any]]] = None,
    ) -> str:
        with self._lock:
            duplicate_id = self.find_duplicate(
                title=title,
                category=category,
                evidence_entries=evidence_entries,
                data=data,
            )
            if duplicate_id:
                existing = self.findings.get(duplicate_id)
                if existing is not None:
                    existing.setdefault("occurrences", []).append(
                        {
                            "payload": str(payload or "")[:500],
                            "title": str(title or "")[:300],
                            "intent_id": intent_id or "",
                            "at": utcnow(),
                        }
                    )
                    for ev in evidence_entries or []:
                        self.bind_evidence(
                            duplicate_id,
                            request=ev.get("request") or {},
                            response=ev.get("response") or {},
                            purpose=ev.get("purpose") or "proof",
                            verified=bool(ev.get("verified", verified)),
                            note=ev.get("note") or "",
                            reproduce=ev.get("reproduce"),
                            save=False,
                        )
                    if verified and existing.get("evidence_refs"):
                        existing["verified"] = True
                        existing["status"] = "verified"
                        if poe:
                            existing["poe"] = True
                    self._touch(existing)
                    self.save()
                    return duplicate_id
            fid = self._new_finding_id()
            now = utcnow()
            entry = {
                "id": fid,
                "task_id": self.task_id,
                "title": str(title or "Untitled finding")[:300],
                "severity": str(severity or "info").lower(),
                "category": str(category or "generic")[:100],
                "summary": _redact_text(summary, 2000),
                "payload": str(payload or "")[:1000],
                "evidence": _redact_text(evidence, 4000),
                "recommendation": _redact_text(recommendation, 1000),
                "confidence": max(0.0, min(1.0, float(confidence or 0.0))),
                "owasp_refs": list(owasp_refs or []),
                "asset_ids": list(asset_ids or []),
                "exploration_node_id": exploration_node_id or "",
                "intent_id": intent_id or "",
                "status": "verified" if verified else "candidate",
                "verified": False,
                "poe": False,
                "evidence_refs": [],
                "verification_history": [],
                "retest_status": RETEST_PENDING,
                "retest_display": RETEST_DISPLAY[RETEST_PENDING],
                "retest_history": [],
                "reproduce": copy.deepcopy(reproduce or {}),
                "data": copy.deepcopy(data or {}),
                "created_at": now,
                "updated_at": now,
            }
            self.findings[fid] = entry
            for ev in evidence_entries or []:
                self.bind_evidence(
                    fid,
                    request=ev.get("request") or {},
                    response=ev.get("response") or {},
                    purpose=ev.get("purpose") or "proof",
                    verified=bool(ev.get("verified", verified)),
                    note=ev.get("note") or "",
                    reproduce=ev.get("reproduce"),
                    save=False,
                )
            if verified and not entry.get("evidence_refs"):
                # Verification without bound request/response evidence stays unverified.
                entry["status"] = "candidate"
                entry["verified"] = False
            if verified and entry.get("evidence_refs"):
                entry["verified"] = True
                entry["status"] = "verified"
                if poe or any(r.get("purpose") in ("proof", "poe", "exploit") for r in entry["evidence_refs"]):
                    entry["poe"] = True
            self._touch(entry)
            return fid

    def bind_evidence(
        self,
        finding_id: str,
        *,
        request: Dict[str, Any],
        response: Dict[str, Any],
        purpose: str = "proof",
        verified: bool = True,
        note: str = "",
        reproduce: Optional[Dict[str, Any]] = None,
        save: bool = True,
    ) -> Optional[str]:
        """Bind a request/response evidence snapshot directly to a finding."""
        with self._lock:
            f = self.findings.get(finding_id)
            if not f:
                return None
            eid = self._new_evidence_id()
            now = utcnow()
            ref = {
                "evidence_id": eid,
                "purpose": str(purpose or "proof"),
                "request": copy.deepcopy(request or {}),
                "response": copy.deepcopy(response or {}),
                "verified": bool(verified),
                "bound_at": now,
                "note": str(note or "")[:400],
            }
            f.setdefault("evidence_refs", []).append(ref)
            f["evidence_ids"] = [r.get("evidence_id") for r in f.get("evidence_refs") or []]
            if verified:
                f["verified"] = True
                f["status"] = "verified"
                if str(purpose) in ("proof", "poe", "exploit", "retest"):
                    f["poe"] = True
            if reproduce:
                f.setdefault("reproduce", {})
                for k, v in reproduce.items():
                    if v is not None:
                        f["reproduce"][k] = v
            self._touch(f)
            if save:
                self.save()
            return eid

    def mark_verification(
        self,
        finding_id: str,
        *,
        verified: bool = True,
        poe: bool = True,
        reason: str = "",
        verified_by: str = "worker",
    ) -> bool:
        with self._lock:
            f = self.findings.get(finding_id)
            if not f:
                return False
            if verified and not f.get("evidence_refs"):
                f.setdefault("verification_history", []).append(
                    {"at": utcnow(), "verified": False, "poe": False, "by": verified_by, "reason": "no bound evidence"}
                )
                self._touch(f)
                return False
            f["verified"] = bool(verified)
            f["poe"] = bool(poe and verified)
            f["status"] = "verified" if verified else "candidate"
            f.setdefault("verification_history", []).append(
                {
                    "at": utcnow(),
                    "verified": bool(verified),
                    "poe": bool(poe and verified),
                    "by": verified_by,
                    "reason": str(reason or "")[:400],
                }
            )
            self._touch(f)
            return True

    def set_retest(
        self,
        finding_id: str,
        status: str,
        *,
        note: str = "",
        by: str = "retester",
        evidence: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        with self._lock:
            f = self.findings.get(finding_id)
            if not f:
                return None
            norm = normalize_retest_status(status)
            now = utcnow()
            if evidence:
                self.bind_evidence(
                    finding_id,
                    request=evidence.get("request") or {},
                    response=evidence.get("response") or {},
                    purpose="retest",
                    verified=(norm == RETEST_STILL_REPRODUCIBLE),
                    note=note,
                    save=False,
                )
            record = {
                "at": now,
                "status": norm,
                "display": RETEST_DISPLAY[norm],
                "note": str(note or "")[:500],
                "by": by,
            }
            f["retest_status"] = norm
            f["retest_display"] = RETEST_DISPLAY[norm]
            f.setdefault("retest_history", []).append(record)
            self._touch(f)
            self.save()
            return record

    def _touch(self, f: Dict[str, Any]) -> None:
        f["updated_at"] = utcnow()
        if self.autosave:
            # Callers batch multiple bind calls (save=False) and call save() once.
            if not getattr(self, "_batching", False):
                atomic_write_json(self.path, self.to_dict(), mode=0o600)

    def get(self, finding_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            f = self.findings.get(finding_id)
            return copy.deepcopy(f) if f else None

    def list_findings(
        self,
        *,
        verified: Optional[bool] = None,
        status: Optional[str] = None,
        retest_status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        with self._lock:
            out = []
            for f in self.findings.values():
                if verified is not None and bool(f.get("verified")) != bool(verified):
                    continue
                if status and f.get("status") != status:
                    continue
                if retest_status and f.get("retest_status") != retest_status:
                    continue
                out.append(copy.deepcopy(f))
            return out

    def counts(self) -> Dict[str, Any]:
        with self._lock:
            fs = list(self.findings.values())
            by_retest: Dict[str, int] = {}
            for f in fs:
                key = f.get("retest_display") or RETEST_DISPLAY.get(f.get("retest_status") or RETEST_PENDING, "Not retested")
                by_retest[key] = by_retest.get(key, 0) + 1
            return {
                "total": len(fs),
                "verified": sum(1 for f in fs if f.get("verified")),
                "poe": sum(1 for f in fs if f.get("poe")),
                "with_evidence": sum(1 for f in fs if f.get("evidence_refs")),
                "by_retest_status": by_retest,
            }

    def public_finding(self, f: Dict[str, Any]) -> Dict[str, Any]:
        """Redacted finding shape safe for reports/exports."""
        evidence_refs = []
        for ref in f.get("evidence_refs") or []:
            evidence_refs.append(
                {
                    "evidence_id": ref.get("evidence_id"),
                    "purpose": ref.get("purpose"),
                    "verified": ref.get("verified"),
                    "bound_at": ref.get("bound_at"),
                    "note": ref.get("note") or "",
                    "request": sanitize_request(ref.get("request") or {}),
                    "response": sanitize_response(ref.get("response") or {}),
                }
            )
        out = {
            "id": f.get("id"),
            "title": f.get("title"),
            "severity": f.get("severity"),
            "category": f.get("category"),
            "summary": f.get("summary") or "",
            "payload": f.get("payload") or "",
            "evidence": f.get("evidence") or "",
            "recommendation": f.get("recommendation") or "",
            "confidence": f.get("confidence"),
            "owasp_refs": f.get("owasp_refs") or [],
            "asset_ids": f.get("asset_ids") or [],
            "exploration_node_id": f.get("exploration_node_id") or "",
            "intent_id": f.get("intent_id") or "",
            "status": f.get("status"),
            "verified": bool(f.get("verified")),
            "poe": bool(f.get("poe")),
            "evidence_ids": f.get("evidence_ids") or [],
            "evidence_refs": evidence_refs,
            "verification_history": f.get("verification_history") or [],
            "retest_status": f.get("retest_status") or RETEST_PENDING,
            "retest_display": f.get("retest_display") or RETEST_DISPLAY[RETEST_PENDING],
            "retest_history": f.get("retest_history") or [],
            "reproduce": f.get("reproduce") or {},
            "data": _redact_deep(f.get("data") or {}),
            "created_at": f.get("created_at"),
            "updated_at": f.get("updated_at"),
        }
        return out

    def public_findings(self) -> List[Dict[str, Any]]:
        return [self.public_finding(f) for f in self.list_findings()]

    def write_exports(
        self,
        *,
        base_report: Optional[Dict[str, Any]] = None,
        extra: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, str]:
        """Write findings JSON, workflow JSON, report.json and report.md."""
        with self._lock:
            public = self.public_findings()
            now = utcnow()
            findings_dir = os.path.join(self.task_dir, "findings")
            os.makedirs(findings_dir, exist_ok=True)
            findings_path = os.path.join(findings_dir, "findings.json")
            workflow_path = self.path
            report_json_path = os.path.join(self.task_dir, "report.json")
            report_md_path = os.path.join(self.task_dir, "report.md")
            atomic_write_json(findings_path, public, mode=0o600)
            workflow = self.to_dict()
            workflow["findings"] = [self.public_finding(f) for f in workflow.get("findings") or []]
            atomic_write_json(workflow_path, workflow, mode=0o600)
            report = copy.deepcopy(base_report or {})
            if extra:
                report.update(copy.deepcopy(extra))
            report.setdefault("tool", "zipia")
            report.setdefault("finished_utc", now)
            report.setdefault("goal", "")
            report.setdefault("target", "")
            report["findings"] = public
            report["counts"] = {
                "findings": len(public),
                "verified_findings": sum(1 for f in public if f.get("verified")),
                "poe_findings": sum(1 for f in public if f.get("poe")),
                "candidate_findings": sum(1 for f in public if not f.get("verified")),
            }
            report["findings_workflow"] = {
                "task_id": self.task_id,
                "counts": self.counts(),
                "retest_statuses": sorted({f.get("retest_status") for f in public}),
                "evidence_bound_findings": sum(1 for f in public if f.get("evidence_refs")),
            }
            report.setdefault("references", DEFAULT_REFERENCES)
            atomic_write_json(report_json_path, report, mode=0o600)
            md = render_report_markdown(report)
            with open(report_md_path, "w", encoding="utf-8") as fh:
                fh.write(md)
            try:
                os.chmod(report_md_path, 0o600)
            except OSError:
                pass
            return {
                "findings_json": findings_path,
                "findings_workflow": workflow_path,
                "report_json": report_json_path,
                "report_md": report_md_path,
            }


def render_report_markdown(report: Dict[str, Any]) -> str:
    lines: List[str] = []
    lines.append("# Zipia Agent Task Report")
    lines.append("")
    lines.append("## Overview")
    lines.append("")
    lines.append(f"- **Target**: {report.get('target') or '-'}")
    lines.append(f"- **Goal**: {report.get('goal') or '-'}")
    lines.append(f"- **Task status**: {report.get('task_status') or report.get('status') or 'unknown'}")
    lines.append(f"- **Mode**: event-driven planner + single-intent workers (dual asset/exploration graphs)")
    lines.append(f"- **Finished**: {report.get('finished_utc') or utcnow()}")
    lines.append(f"- **Authorized use only**: yes")
    lines.append("")

    lines.append("## Authentication")
    lines.append("")
    auth = report.get("authentication") or {}
    primary = auth.get("primary") if isinstance(auth, dict) else None
    if isinstance(primary, dict):
        lines.append(
            f"- Primary identity: user={primary.get('username') or '-'} authenticated={primary.get('authenticated')} "
            f"verified={primary.get('verified')} auth_mode={primary.get('auth_mode') or '-'}"
        )
        secondary = auth.get("secondary")
        if isinstance(secondary, dict):
            lines.append(
                f"- Secondary identity: user={secondary.get('username') or '-'} authenticated={secondary.get('authenticated')} "
                f"verified={secondary.get('verified')}"
            )
    else:
        lines.append("- Anonymous / not configured")
    lines.append("")

    coverage = report.get("coverage") or {}
    mapping = report.get("mapping") or coverage
    lines.append("## Coverage")
    lines.append("")
    lines.append(f"- URLs mapped: {mapping.get('urls_mapped', 0)} | URLs tested: {mapping.get('urls_tested', 0)}")
    lines.append(
        f"- Endpoints mapped: {mapping.get('endpoints_mapped', 0)} | Endpoints tested: {mapping.get('endpoints_tested', 0)} "
        f"| Endpoint coverage: {mapping.get('endpoint_coverage', 0)}"
    )
    lines.append(
        f"- URL parameters tested: {mapping.get('url_parameters_tested', mapping.get('url_parameters_mapped', 0))} "
        f"| Parameters mapped: {mapping.get('parameters_mapped', 0)} | Parameters tested: {mapping.get('parameters_tested', 0)} "
        f"| Parameter coverage: {mapping.get('parameter_coverage', 0)}"
    )
    lines.append(
        f"- Asset test coverage: {coverage.get('coverage_pct', 0)}% "
        f"({coverage.get('tested_assets', 0)}/{coverage.get('total_assets', 0)} assets)"
    )
    lines.append(
        f"- Multi-endpoint chain depth: {mapping.get('cross_endpoint_chain_depth', 0)} "
        f"| Multi-endpoint chains verified: {mapping.get('multi_endpoint_chains', 0)}"
    )
    lines.append("")

    lines.append("## Agent Graph")
    lines.append("")
    agent_graph = report.get("agent_graph") or {}
    counts = agent_graph.get("counts") or {}
    lines.append(
        f"- Exploration graph: goals={counts.get('goals', 0)} intents={counts.get('intents', 0)} "
        f"facts={counts.get('facts', 0)} findings={counts.get('findings', 0)} edges={counts.get('edges', 0)}"
    )
    lines.append(
        f"- Planner rounds: {agent_graph.get('planner_rounds', 0)} | Workers used: {agent_graph.get('workers_used', 0)} "
        f"| Worker activities: {agent_graph.get('activity_steps', 0)}"
    )
    lines.append(
        f"- Graph artifacts: `{report.get('artifacts', {}).get('exploration_graph', 'exploration_graph.json')}` (exploration), "
        f"`{report.get('artifacts', {}).get('asset_graph', 'asset_graph.json')}` (shared asset graph + anchors)"
    )
    todos = agent_graph.get("todos") or []
    if todos:
        lines.append("- Planner todolist:")
        for item in todos[:12]:
            mark = {"completed": "x", "in_progress": ">"}.get(str(item.get("status")), " ")
            lines.append(f"  - [{mark}] {item.get('content')}")
    lines.append("")

    lines.append("## Fuzzing Rounds / Worker Intents")
    lines.append("")
    rounds = report.get("rounds") or []
    if rounds:
        lines.append("| Round / Intent | Payloads | Responses | Signals | Findings | Summary |")
        lines.append("| --- | ---: | ---: | ---: | ---: | --- |")
        for r in rounds:
            lines.append(
                f"| {r.get('round') or r.get('intent_id') or '-'} | {r.get('payloads_tested', 0)} | "
                f"{r.get('responses', 0)} | {r.get('signals', 0)} | {r.get('findings_count', 0)} | "
                f"{str(r.get('summary') or '')[:160].replace('|', '/')} |"
            )
    else:
        lines.append("- No fuzzing rounds recorded")
    lines.append("")

    lines.append("## Findings")
    lines.append("")
    public = report.get("findings") or []
    if not public:
        lines.append("No findings recorded.")
    else:
        for idx, f in enumerate(public, 1):
            lines.append(f"### {idx}. {f.get('title')}")
            lines.append("")
            lines.append(f"- Severity: **{str(f.get('severity') or 'info').upper()}** | Category: `{f.get('category')}` | Confidence: {f.get('confidence')}")
            lines.append(f"- Verified: {bool(f.get('verified'))} | POE: {bool(f.get('poe'))} | Retest: {f.get('retest_display')}")
            lines.append(f"- Payload: `{str(f.get('payload') or '')[:240]}`")
            if f.get("summary"):
                lines.append(f"- Summary: {f.get('summary')}")
            lines.append(f"- Evidence: {str(f.get('evidence') or '')[:1200]}")
            if f.get("owasp_refs"):
                lines.append(f"- References: {', '.join(f.get('owasp_refs'))}")
            if f.get("recommendation"):
                lines.append(f"- Recommendation: {f.get('recommendation')}")
            refs = f.get("evidence_refs") or []
            if refs:
                lines.append(f"- Bound evidence: {len(refs)} request/response snapshot(s)")
                for ref in refs[:3]:
                    req = ref.get("request") or {}
                    resp = ref.get("response") or {}
                    lines.append(
                        f"  - `{ref.get('evidence_id')}` ({ref.get('purpose')}): "
                        f"{req.get('method', 'GET')} {str(req.get('url') or '')[:220]} -> HTTP {resp.get('status')} "
                        f"({resp.get('length')}B) :: {str(resp.get('body_snippet') or '')[:260]}"
                    )
            if f.get("retest_history"):
                last = f["retest_history"][-1]
                lines.append(f"- Last retest: {last.get('display')} ({last.get('note') or 'no note'})")
            lines.append("")
    lines.append("")

    lines.append("## Findings Workflow & Retesting")
    lines.append("")
    wf = report.get("findings_workflow") or {}
    wf_counts = wf.get("counts") or {}
    lines.append(
        f"- Workflow: create finding -> bind request/response evidence -> mark verification/POE -> retester re-run "
        f"(Still reproducible / Fixed / Cannot confirm) -> report/export"
    )
    lines.append(
        f"- Total={wf_counts.get('total', 0)} verified={wf_counts.get('verified', 0)} "
        f"POE={wf_counts.get('poe', 0)} evidence-bound={wf.get('evidence_bound_findings', 0)}"
    )
    by_retest = wf_counts.get("by_retest_status") or {}
    if by_retest:
        lines.append("- Retest statuses: " + ", ".join(f"{k}={v}" for k, v in sorted(by_retest.items())))
    lines.append("")

    lines.append("## Chaining")
    lines.append("")
    chaining = report.get("chaining") or {}
    if chaining:
        for k, v in chaining.items():
            lines.append(f"- {k}: {v}")
    else:
        lines.append("- No chain metrics recorded")
    lines.append("")

    lines.append("## Telemetry")
    lines.append("")
    telemetry = report.get("telemetry") or report.get("brain_usage") or {}
    for k in (
        "elapsed_seconds",
        "total_payloads_tested",
        "payloads_per_second",
        "brain_calls",
        "total_tokens",
        "tokens_per_finding",
        "planner_rounds",
        "worker_intents_executed",
        "activity_steps",
    ):
        if k in telemetry:
            lines.append(f"- {k}: {telemetry.get(k)}")
    brain_usage = report.get("brain_usage") or {}
    if brain_usage:
        lines.append(
            f"- Brain usage: calls={brain_usage.get('calls', 0)} total_tokens={brain_usage.get('total_tokens', 0)} "
            f"input={brain_usage.get('input_tokens', 0)} output={brain_usage.get('output_tokens', 0)} "
            f"reasoning={brain_usage.get('reasoning_tokens', 0)}"
        )
    lines.append("")

    lines.append("## Artifacts")
    lines.append("")
    artifacts = report.get("artifacts") or {}
    for k, v in artifacts.items():
        if v:
            lines.append(f"- {k}: `{v}`")
    lines.append("")

    lines.append("## Validation References")
    lines.append("")
    for ref in report.get("references") or DEFAULT_REFERENCES:
        if isinstance(ref, dict):
            lines.append(f"- [{ref.get('name')}]({ref.get('url')})")
        else:
            lines.append(f"- {ref}")
    lines.append("")

    if report.get("errors"):
        lines.append("## Errors")
        lines.append("")
        for err in report.get("errors") or []:
            lines.append(f"- {err}")
        lines.append("")
    if report.get("warnings"):
        lines.append("## Warnings")
        lines.append("")
        for warn in report.get("warnings") or []:
            lines.append(f"- {warn}")
        lines.append("")
    return "\n".join(lines) + "\n"


def render_report_html(report: Dict[str, Any]) -> str:
    md = render_report_markdown(report)
    # Minimal self-contained HTML fallback for report.html exports.
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<title>Zipia Agent Task Report</title>"
        "<style>body{font:15px/1.55 system-ui,sans-serif;max-width:900px;margin:32px auto;padding:0 20px}"
        "pre{white-space:pre-wrap;background:#f6f7f9;padding:16px;border-radius:8px}</style></head><body>"
        f"<pre>{html.escape(md)}</pre></body></html>"
    )

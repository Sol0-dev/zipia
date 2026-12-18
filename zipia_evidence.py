#!/usr/bin/env python3
"""Canonical ZIPIA v7 evidence intelligence.

Standalone, stdlib-only (``requests`` is optional and never imported at module
import time).  Provides:

* request/response evidence binding and deterministic evaluation,
* explicit three-level confidence model (``lead`` / ``likely`` / ``confirmed``)
  mapped onto promotion tiers while preserving compatibility fields
  (``promotion_tier``, ``verified``, ``root_cause_key``, ``occurrences``),
* independent oracle/response corroboration,
* cheap bounded anomaly retesting with injectable request function,
* baseline-drift detection/protection,
* reproduction history, root-cause-aware deduplication,
* outcome feedback + historical precision tracking and retest feedback.
"""
from __future__ import annotations

import copy
import datetime as _dt
import hashlib
import inspect
import json
import os
import re
import tempfile
import threading
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlparse

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

PROMOTION_TIERS = ("rejected", "lead", "needs_revalidation", "observed", "corroborated", "confirmed")
CONFIRMED_PROMOTION_TIERS = ("observed", "corroborated", "confirmed")

CONFIDENCE_LEVELS = ("lead", "likely", "confirmed")
CONFIDENCE_LEVEL_RANK = {"lead": 0, "likely": 1, "confirmed": 2}

POSITIVE_OUTCOMES = {
    "confirmed",
    "reproduced",
    "verified",
    "still_reproducible",
    "success",
    "true_positive",
    "reproducible",
    "observed",
}
NEGATIVE_OUTCOMES = {
    "failed",
    "false_positive",
    "fixed",
    "cannot_confirm",
    "no_signal",
    "not_reproducible",
    "rejected",
    "baseline_drift",
    "timeout",
}
# Outcomes counted in historical precision numerator/denominator.
CONFIRMED_OUTCOMES = {
    "confirmed",
    "true_positive",
    "reproduced",
    "still_reproducible",
    "reproducible",
    "verified",
}
FALSE_POSITIVE_OUTCOMES = {
    "false_positive",
    "not_reproducible",
    "cannot_confirm",
    "rejected",
}

_POSITIVE_OUTCOMES = POSITIVE_OUTCOMES
_NEGATIVE_OUTCOMES = NEGATIVE_OUTCOMES

MAX_RETEST_ATTEMPTS = 5

STRONG_SIGNAL_HINTS = (
    "canary",
    "math_eval",
    "command_injection",
    "uid",
    "private_key",
    "sql_error",
    "lfi_file_content",
    "flag_exposure",
    "credential",
)

_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"(?is)(-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"
    r"|BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY"
    r"|PuTTY-User-Key-File-\d+:"
    r"|-----BEGIN PGP PRIVATE KEY BLOCK-----"
    r"|BEGIN PGP PRIVATE KEY BLOCK)"
    r".*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----"
    r"|END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY"
    r"|END PGP PRIVATE KEY BLOCK|$)"
)
_CRED_KEY_PATTERN = (
    r"(?:AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID|AWS_SESSION_TOKEN|DATABASE_URL|DB_PASSWORD"
    r"|DATABASE_PASSWORD|MYSQL_PASSWORD|POSTGRES_PASSWORD|REDIS_PASSWORD|SMTP_PASSWORD"
    r"|MAIL_PASSWORD|SECRET_KEY|API_SECRET|API_KEY|APIKEY|ACCESS_TOKEN|AUTH_TOKEN"
    r"|REFRESH_TOKEN|CLIENT_SECRET|JWT_SECRET|ENCRYPTION_KEY|PRIVATE_KEY(?:_BASE64)?"
    r"|[A-Z][A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY))"
)
_CREDENTIAL_JSON_REDACT_RE = re.compile(
    r'("(?P<key>(?:[A-Za-z0-9_-]*)(?:password|passwd|secret|token|api[_-]?key|apikey|credential|private_key|encryption_key))"'
    r'\s*:\s*")[^"\r\n]*(")',
    re.I,
)
_CREDENTIAL_ENV_REDACT_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?P<key>" + _CRED_KEY_PATTERN + r")\s*(?P<sep>[=:])\s*"
    r"(?P<quote>['\"]?)(?P<val>[^\s'\"<>&,;]+)(?P=quote)"
)

_TMP_LOCKS: Dict[str, threading.RLock] = {}
_TMP_LOCKS_GUARD = threading.Lock()


def _utc_iso_now(now: Any = None) -> str:
    if now is None:
        return _dt.datetime.now(_dt.timezone.utc).isoformat()
    if isinstance(now, _dt.datetime):
        if now.tzinfo is None:
            now = now.replace(tzinfo=_dt.timezone.utc)
        return now.astimezone(_dt.timezone.utc).isoformat()
    if isinstance(now, (int, float)):
        return _dt.datetime.fromtimestamp(float(now), tz=_dt.timezone.utc).isoformat()
    return str(now)


_utcnow_iso = _utc_iso_now


def _atomic_write(path: str, payload: Any) -> None:
    absolute = os.path.abspath(path)
    parent = os.path.dirname(absolute) or "."
    os.makedirs(parent, exist_ok=True)
    with _TMP_LOCKS_GUARD:
        lock = _TMP_LOCKS.get(absolute)
        if lock is None:
            lock = threading.RLock()
            _TMP_LOCKS[absolute] = lock
    tmp_path = ""
    with lock:
        try:
            fd, tmp_path = tempfile.mkstemp(
                prefix=f".{os.path.basename(absolute)}.", suffix=".tmp", dir=parent
            )
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, ensure_ascii=False, indent=2)
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except Exception:
                    pass
            os.replace(tmp_path, absolute)
            tmp_path = ""
        finally:
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except Exception:
                    pass


def redact_sensitive_text(text: Any) -> Any:
    """Redact private key blocks and secret assignments while keeping markers."""
    if not isinstance(text, str) or not text:
        return text
    out = _PRIVATE_KEY_BLOCK_RE.sub(
        lambda m: f"{m.group(1)} [REDACTED PRIVATE KEY MATERIAL]", text
    )
    out = _CREDENTIAL_JSON_REDACT_RE.sub(lambda m: f"{m.group(1)}***{m.group(3)}", out)
    out = _CREDENTIAL_ENV_REDACT_RE.sub(
        lambda m: f"{m.group('key')}{m.group('sep')}{m.group('quote')}***{m.group('quote')}",
        out,
    )
    return out


def _is_info_disclosure_text(category: str, title: str) -> bool:
    cat = (category or "").lower().strip()
    ttl = (title or "").lower().strip()
    if re.search(r"\b(sql\s+injection|sqli|sql-injection)\b", ttl):
        return False
    if any(
        k in cat
        for k in (
            "info-disclosure",
            "info_disclosure",
            "information-disclosure",
            "information_disclosure",
            "information disclosure",
            "info disclosure",
            "information exposure",
            "information_exposure",
            "error-disclosure",
            "error_disclosure",
            "diagnostic",
            "debug",
        )
    ):
        return True
    return bool(
        re.search(
            r"(verbose|detailed|stack)\s+(?:sql\w*\s+)?(?:error|trace|exception)|"
            r"(?:error|stack|exception|debug|verbose|database)\s+(?:message\s+|trace\s+)?disclosure|"
            r"(?:error|stack|exception)\s+leak|information\s+(?:disclosure|exposure)|"
            r"verbose\s+error|stack\s+trace",
            ttl,
        )
    )


def derive_owasp_refs(category: str, title: str) -> List[str]:
    text = f"{category} {title}".lower()
    if _is_info_disclosure_text(category, title):
        return ["WSTG-v42-ERRH-01", "OWASP-Top10-2025-A02", "CWE-209"]
    if any(k in text for k in ("directory_listing", "directory listing", "index of /")):
        return ["WSTG-v42-CONF-07", "API8:2023", "OWASP-Top10-2025-A02", "CWE-548", "CWE-200"]
    if any(k in text for k in ("private_key", "private key", "key material")):
        return ["WSTG-v42-CONF-07", "API8:2023", "OWASP-Top10-2025-A02", "CWE-538", "CWE-200"]
    if any(k in text for k in ("password hash", "deluxe token", "deluxetoken", "admin role", "embedded user", "embedded object")) and any(
        k in text for k in ("password", "credential", "token", "exposure", "embedded")
    ):
        return [
            "API3:2023",
            "OWASP-Top10-2025-A01",
            "OWASP-Top10-2025-A04",
            "WSTG-v42-ATHZ-02",
            "WSTG-APIT-03",
            "CWE-200",
            "CWE-522",
            "CWE-916",
            "CWE-359",
        ]
    if any(
        k in text
        for k in (
            "sensitive_credential",
            "sensitive credential",
            "credential material",
            "secret material",
            "exposed secret",
            "exposed credential",
            ".env",
        )
    ):
        return [
            "API3:2023",
            "OWASP-Top10-2025-A01",
            "OWASP-Top10-2025-A04",
            "WSTG-v42-ATHZ-02",
            "WSTG-APIT-03",
            "CWE-200",
            "CWE-522",
            "CWE-916",
            "CWE-359",
        ]
    if any(k in text for k in ("nosql", "no-sql", "mongo")):
        return ["WSTG-v42-INPV-05", "OWASP-Top10-2025-A05", "CWE-943"]
    if any(k in text for k in ("sql", "sqli")):
        return ["WSTG-v42-INPV-05", "OWASP-Top10-2025-A05", "CWE-89"]
    if any(k in text for k in ("ssti", "template", "server-side template")):
        return ["WSTG-v42-INPV-18", "OWASP-Top10-2025-A05", "CWE-1336"]
    if "xss" in text or "cross-site scripting" in text:
        return ["WSTG-v42-INPV-01", "WSTG-v42-INPV-02", "OWASP-Top10-2025-A05", "CWE-79"]
    if any(k in text for k in ("lfi", "traversal", "file inclusion", "path traversal", "local file")):
        return ["WSTG-v42-ATHZ-01", "OWASP-Top10-2025-A01", "CWE-22"]
    if any(k in text for k in ("command", "os injection", "remote code execution", "cmdi")) or re.search(
        r"\brce\b", text
    ):
        return ["WSTG-v42-INPV-12", "OWASP-Top10-2025-A05", "CWE-78"]
    if any(k in text for k in ("ssrf", "server-side request forgery")):
        return ["WSTG-v42-INPV-19", "API7:2023", "CWE-918"]
    if any(k in text for k in ("crlf", "header injection", "response splitting")):
        return ["WSTG-v42-INPV-15", "OWASP-Top10-2025-A05", "CWE-113"]
    if "prototype" in text:
        return ["OWASP-Top10-2025-A05", "CWE-1321"]
    if any(k in text for k in ("idor", "bola", "object level", "insecure direct object")):
        return ["WSTG-v42-ATHZ-04", "API1:2023", "OWASP-Top10-2025-A01", "CWE-639"]
    if any(
        k in text
        for k in (
            "bfla",
            "function level",
            "privilege escalation",
            "privilege",
            "access control",
            "access-control",
            "access_control",
            "broken access",
            "authorization",
            "authz",
        )
    ):
        return ["WSTG-v42-ATHZ-02", "API5:2023", "OWASP-Top10-2025-A01", "CWE-285"]
    if "cors" in text or "access-control-allow-origin" in text:
        return ["WSTG-v42-CLNT-07", "OWASP-Top10-2025-A02", "CWE-942"]
    if any(k in text for k in ("auth", "jwt", "session", "credential", "login bypass", "login")):
        return ["API2:2023", "OWASP-Top10-2025-A07", "CWE-287"]
    if any(k in text for k in ("inventory", "documentation", "api-docs", "api docs", "swagger", "openapi")):
        return ["API9:2023", "WSTG-v42-CONF-05", "CWE-200"]
    if any(
        k in text
        for k in (
            "error disclosure",
            "verbose",
            "stack trace",
            "exception",
            "information disclosure",
            "info disclosure",
            "information exposure",
            "error message",
            "debug",
        )
    ):
        return ["WSTG-v42-ERRH-01", "OWASP-Top10-2025-A02", "CWE-209"]
    if any(
        k in text
        for k in ("excessive data", "sensitive data", "sensitive field", "sensitive-field", "data exposure", "exposure")
    ):
        return ["API3:2023", "OWASP-Top10-2025-A01", "CWE-200"]
    if any(k in text for k in ("misconfig", "security misconfiguration", "header")):
        return ["WSTG-v42-CONF-07", "API8:2023", "OWASP-Top10-2025-A02", "CWE-16"]
    if "redirect" in text:
        return ["WSTG-v42-CLNT-04", "CWE-601"]
    if any(k in text for k in ("xxe", "xml external")):
        return ["WSTG-v42-INPV-07", "OWASP-Top10-2025-A05", "CWE-611"]
    if any(k in text for k in ("mass assignment", "property level", "property")):
        return ["API3:2023", "OWASP-Top10-2025-A01", "CWE-915"]
    return ["OWASP-Top10-2025-A05", "WSTG-v42-INPV"]


def finding_family(f: Dict[str, Any]) -> str:
    """Classify a finding into a stable root-cause family."""
    cat = str(f.get("category", "") or "").lower().strip()
    title = str(f.get("title", "") or "").lower().strip()
    text = f"{cat} {title}"
    if any(k in text for k in ("directory_listing", "directory listing", "index of /")):
        return "directory-listing"
    if any(
        k in text
        for k in (
            "private_key",
            "private key",
            "sensitive_credential",
            "sensitive credential",
            "credential material",
            "sensitive_data_exposure",
            "sensitive data exposure",
            "secret material",
            "exposed secret",
            "exposed credential",
            "aws_secret",
        )
    ):
        return "sensitive-data"
    if any(
        k in text
        for k in (
            "idor",
            "bola",
            "object level",
            "bfla",
            "privilege",
            "broken access",
            "access control",
            "access-control",
            "access_control",
            "authorization",
            "authorisation",
            "authz",
        )
    ):
        return "access-control"
    if any(k in text for k in ("crlf", "header injection")):
        return "crlf"
    if "prototype" in text:
        return "prototype"
    if "cors" in text:
        return "cors"
    if _is_info_disclosure_text(
        category=str(f.get("category", "") or ""), title=str(f.get("title", "") or "")
    ):
        return "info"
    explicit_sqli = bool(
        cat in ("sqli", "sql-injection", "sql_injection", "sql injection")
        or re.search(r"\b(sql\s+injection|sqli|sql-injection)\b", title)
    )
    if explicit_sqli:
        return "sqli"
    if "ssti" in text or "template" in text:
        return "ssti"
    if "xss" in text or "cross-site scripting" in text:
        return "xss"
    if any(k in text for k in ("lfi", "traversal", "file inclusion", "local file")):
        return "lfi"
    if any(k in text for k in ("command", "rce", "os injection")):
        return "cmdi"
    if "ssrf" in text:
        return "ssrf"
    if any(k in text for k in ("nosql", "no-sql")) or re.search(r"\bsql(i)?\b|\bsql\s+error\b", text):
        return "sqli"
    if any(k in text for k in ("auth", "login", "jwt", "session", "credential")):
        return "auth"
    if "redirect" in text:
        return "redirect"
    if any(k in text for k in ("misconfig", "disclosure", "verbose", "error", "exposure")):
        return "info"
    return "other"


def normalize_finding(raw: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(raw, dict):
        return None
    title = str(raw.get("title") or raw.get("name") or "").strip()
    if not title:
        return None
    sev = str(raw.get("severity") or "info").lower().strip()
    if sev not in SEVERITY_ORDER:
        sev = "info"
    try:
        conf = float(raw.get("confidence", 0.5))
    except Exception:
        conf = 0.5
    category = str(raw.get("category") or "generic")[:80]
    refs = derive_owasp_refs(category, title)[:8]
    recommendation = str(raw.get("recommendation") or "").strip()
    if not recommendation:
        fam = finding_family({"category": category, "title": title})
        defaults = {
            "sqli": "Use parameterized queries/ORM bindings and never concatenate input into SQL; return generic errors.",
            "ssti": "Render user input only as data, not template source; use sandboxed/allowlisted templates.",
            "xss": "Apply context-aware output encoding and a restrictive Content-Security-Policy.",
            "lfi": "Resolve paths against an allowlisted base directory and reject traversal sequences.",
            "cmdi": "Avoid shell invocation with user input; use argument-array APIs and strict allowlists.",
            "ssrf": "Allowlist outbound destinations and block metadata/link-local ranges.",
            "access-control": "Enforce object-level ownership and role checks server-side for every request.",
            "auth": "Enforce authentication and session integrity server-side; never rely on client-supplied identity.",
            "redirect": "Allowlist redirect targets and reject external/protocol-relative URLs.",
            "cors": "Validate Origin against an exact allowlist; never combine reflected origins with credentials.",
            "info": "Return generic error responses and avoid exposing stack traces or query details.",
        }
        ttl_low = f"{category} {title}".lower()
        if any(
            k in ttl_low
            for k in (
                "password hash",
                "deluxe token",
                "deluxetoken",
                "sensitive credential",
                "credential material",
                "sensitive data exposure",
                "excessive data",
            )
        ):
            recommendation = (
                "Enforce authentication and object-level authorization on the endpoint; replace raw model "
                "serialization with explicit response DTOs/field allowlists; migrate password storage to salted "
                "adaptive hashing (Argon2id/bcrypt/scrypt) instead of unsalted MD5; rotate exposed credentials/tokens; "
                "tighten CORS to explicit trusted origins; add regression tests for the exposure."
            )
        else:
            recommendation = defaults.get(
                fam, "Validate input server-side, apply least privilege, and add regression tests for this case."
            )
    out: Dict[str, Any] = {
        "title": str(redact_sensitive_text(title))[:200],
        "severity": sev,
        "confidence": max(0.0, min(1.0, conf)),
        "category": category,
        "payload": str(raw.get("payload") or "")[:500],
        "identity": str(raw.get("identity") or "")[:60],
        "evidence": str(redact_sensitive_text(str(raw.get("evidence") or "")))[:1000],
        "recommendation": str(redact_sensitive_text(recommendation))[:500],
        "owasp_refs": refs,
        "deterministic": bool(raw.get("deterministic", False)),
    }
    if raw.get("lead_reason"):
        out["lead_reason"] = str(raw.get("lead_reason"))[:160]
    if "ownership_proof" in raw:
        out["ownership_proof"] = bool(raw.get("ownership_proof"))
    if raw.get("ownership_label"):
        out["ownership_label"] = str(raw.get("ownership_label"))[:40]
    if isinstance(raw.get("oast_evidence"), dict):
        oe = raw["oast_evidence"]
        out["oast_evidence"] = {
            "protocol": str(oe.get("protocol") or "")[:40],
            "remote_address": str(oe.get("remote_address") or "")[:200],
            "timestamp": str(oe.get("timestamp") or "")[:120],
            "unique_id": str(oe.get("unique_id") or "")[:200],
            "full_id": str(oe.get("full_id") or "")[:300],
            "nonce": str(oe.get("nonce") or "")[:80],
            "probe_payload": str(oe.get("probe_payload") or "")[:500],
            "raw_snippet": str(oe.get("raw_snippet") or "")[:1200],
        }
    for extra_key in (
        "evidence_refs",
        "traffic",
        "evidence_entries",
        "root_cause_id",
        "root_cause",
        "promotion_tier",
        "reproduction_history",
        "corroboration",
        "baseline_drift",
        "baseline_drift_reasons",
        "verified",
        "poe",
        "reproduce",
        "reproduce_markers",
        "technique",
        "signal_family",
        "confidence_level",
        "data",
        "root_cause_key",
        "occurrences",
    ):
        if extra_key in raw and raw.get(extra_key) is not None:
            out[extra_key] = copy.deepcopy(raw.get(extra_key))
    out.setdefault("root_cause_key", root_cause_key(out))
    endpoints = _affected_endpoints(out)
    if endpoints:
        out["affected_endpoints"] = endpoints
    if raw.get("promotion_tier"):
        out["promotion_tier"] = str(raw.get("promotion_tier"))
    if raw.get("confidence_level"):
        out["confidence_level"] = str(raw.get("confidence_level"))
    return out


def _finding_endpoint_key(f: Dict[str, Any]) -> str:
    """Extract a stable endpoint URL/path for access-control root-cause separation."""
    blobs = [str(f.get("payload") or ""), str(f.get("title") or ""), str(f.get("evidence") or "")]
    url_re = re.compile(r"https?://[^\s'\"<>)\]]+", re.I)
    for blob in blobs:
        urls = sorted({u.rstrip(".,;") for u in url_re.findall(blob)})
        if urls:
            paths = []
            for u in urls:
                parsed = urlparse(u)
                path = (parsed.path or "/").rstrip("/") or "/"
                if parsed.query:
                    path += "?" + parsed.query
                paths.append(path)
            return "|".join(sorted(set(paths))[:3])
    for blob in blobs:
        s = blob.strip()
        if s.startswith("/") and " " not in s:
            return s.rstrip("/") or "/"
        m = re.search(r"(?<![A-Za-z0-9])/[A-Za-z0-9_.\-/]+", blob)
        if m:
            return m.group(0).rstrip("/") or "/"
    return ""


def _occurrence_entry(f: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "title": str(f.get("title") or "")[:200],
        "payload": str(f.get("payload") or "")[:500],
        "evidence": str(f.get("evidence") or "")[:600],
        "identity": str(f.get("identity") or "")[:60],
        "severity": str(f.get("severity") or "info"),
        "confidence": round(float(f.get("confidence", 0.5)), 3),
        "deterministic": bool(f.get("deterministic")),
        "endpoint": _finding_endpoint_key(f)[:240],
    }


def _endpoint_label_key(label: Any) -> str:
    text = str(label or "").strip()
    if not text:
        return ""
    if text.startswith(("http://", "https://")):
        try:
            p = urlparse(text)
            return ((p.path or "/").rstrip("/") or "/").lower()
        except Exception:
            pass
    return (text.split("?", 1)[0].split("#", 1)[0].rstrip("/") or "/").lower()


def _affected_endpoints(f: Dict[str, Any]) -> List[str]:
    """Collect unique endpoint URL/path labels for root-cause grouping."""
    found: List[str] = []
    seen_paths: set = set()

    def add(raw: Any) -> None:
        text = str(raw or "").strip()
        if not text:
            return
        if text.startswith(("http://", "https://")):
            try:
                p = urlparse(text)
                path_key = (p.path or "/").rstrip("/") or "/"
                label = f"{p.scheme}://{p.netloc}{path_key}"
            except Exception:
                path_key = text.split("?", 1)[0].split("#", 1)[0]
                label = text
        else:
            path_key = text.split("?", 1)[0].split("#", 1)[0].rstrip("/") or "/"
            label = text.split("#", 1)[0]
        label = label[:300]
        path_key = path_key.lower()
        if label and path_key not in seen_paths:
            seen_paths.add(path_key)
            found.append(label)

    data = f.get("data") if isinstance(f.get("data"), dict) else {}
    for entry in finding_bound_evidence(f):
        req = entry.get("request") if isinstance(entry.get("request"), dict) else {}
        if req.get("url"):
            add(req.get("url"))
    for key in ("url", "endpoint", "target"):
        if f.get(key) and not str(f.get(key)).endswith("FUZZ"):
            add(f.get(key))
    for key in ("endpoint", "url", "target", "path"):
        if data.get(key):
            add(data.get(key))
    ep = _finding_endpoint_key(f)
    if ep:
        for part in ep.split("|"):
            add(part)
    return found[:25]


def finding_bound_evidence(finding: Any) -> List[Dict[str, Any]]:
    """Return bound request/response evidence entries attached to a finding."""
    if not isinstance(finding, dict):
        return []
    raw_lists: List[Any] = []
    for key in ("evidence_refs", "traffic", "evidence_entries", "traffic_log"):
        val = finding.get(key)
        if isinstance(val, list):
            raw_lists.extend(val)
    if isinstance(finding.get("evidence"), list):
        raw_lists.extend(finding.get("evidence"))
    if isinstance(finding.get("request"), dict) and isinstance(finding.get("response"), dict):
        raw_lists.append({"request": finding.get("request"), "response": finding.get("response")})
    entries: List[Dict[str, Any]] = []
    for entry in raw_lists:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request") if isinstance(entry.get("request"), dict) else None
        resp = entry.get("response") if isinstance(entry.get("response"), dict) else None
        if req is None or resp is None:
            if isinstance(entry.get("source"), str) and entry.get("source") == "observed_hit" and resp:
                req = req or {}
            else:
                continue
        if entry.get("verified") is False:
            continue
        url = str((req or {}).get("url") or (req or {}).get("path") or "")
        method = str((req or {}).get("method") or "").upper()
        status = (resp or {}).get("status")
        try:
            status_i = int(status or 0)
        except Exception:
            status_i = 0
        body = str(
            (resp or {}).get("body")
            or (resp or {}).get("body_snippet")
            or (resp or {}).get("snippet")
            or ""
        )
        length = (resp or {}).get("length")
        if not url and not method:
            continue
        if status_i <= 0 and not body and length in (None, 0):
            continue
        if str((resp or {}).get("error") or "").strip():
            continue
        entries.append(
            {
                "request": req or {},
                "response": resp or {},
                "purpose": entry.get("purpose") or "proof",
                "verified": entry.get("verified", True),
                "payload": entry.get("payload") or finding.get("payload") or "",
                "source": entry.get("source") or "finding",
            }
        )
    return entries


def _observed_hit_acceptable(hit: Any, finding: Optional[Dict[str, Any]] = None) -> bool:
    """Reject baseline-like, not-found, signal-less and mismatched observations."""
    if not isinstance(hit, dict):
        return False
    raw_status = hit.get("status", hit.get("status_code"))
    try:
        status_i = int(raw_status or 0)
    except Exception:
        status_i = 0
    if status_i <= 0 or status_i in (404, 410):
        return False
    signals = [str(s) for s in (hit.get("signals") or []) if str(s or "").strip()]
    if hit.get("baseline_like") and not signals:
        return False
    if finding is not None:
        fp = str(finding.get("payload") or "")
        hp = str(hit.get("payload") or "")
        if fp and hp and fp != hp:
            return False
        if fp and not hp and not signals:
            return False
    if not signals and not hit.get("reflected") and status_i < 500:
        return False
    if not str(hit.get("url") or hit.get("endpoint") or hit.get("target_label") or (finding or {}).get("url") or ""):
        return False
    return True


def _hit_to_evidence_entry(hit: Dict[str, Any], finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if not isinstance(hit, dict):
        return None
    if not _observed_hit_acceptable(hit, finding):
        return None
    status = hit.get("status")
    body = str(hit.get("body_snippet") or hit.get("body") or "")
    if not status and not body:
        return None
    url = str(hit.get("url") or hit.get("endpoint") or hit.get("target_label") or finding.get("url") or "")
    method = str(hit.get("target_method") or hit.get("method") or "GET").upper()
    if not url:
        return None
    return {
        "request": {
            "method": method,
            "url": url,
            "headers": {},
            "body": hit.get("request_body"),
        },
        "response": {
            "status": status,
            "length": hit.get("length"),
            "body": body,
            "content_type": hit.get("content_type") or "",
        },
        "purpose": "observed_hit",
        "verified": True,
        "payload": hit.get("payload") or finding.get("payload") or "",
        "source": "observed_hit",
        "signals": list(hit.get("signals") or []),
    }


def _match_observed_hit(
    finding: Dict[str, Any], observed_hits: Optional[Iterable[Dict[str, Any]]]
) -> Optional[Dict[str, Any]]:
    if not observed_hits or not isinstance(finding, dict):
        return None
    fp = str(finding.get("payload") or "")
    candidates = [h for h in (observed_hits or []) if _observed_hit_acceptable(h, finding)]
    if fp:
        for h in candidates:
            if str(h.get("payload") or "") == fp:
                return h
        return None
    title_ep = _finding_endpoint_key(finding)
    for h in candidates:
        if title_ep and _finding_endpoint_key(
            {
                "payload": h.get("url") or h.get("endpoint") or "",
                "title": h.get("target_label") or "",
                "evidence": "",
            }
        ).startswith(title_ep[:40]):
            if h.get("signals"):
                return h
    return None


def independent_corroboration(
    finding: Dict[str, Any],
    observed_hits: Optional[Iterable[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Count independent reproductions/payloads/oracles supporting a finding."""
    entries = finding_bound_evidence(finding)
    for hit in observed_hits or []:
        if not isinstance(hit, dict):
            continue
        if str(hit.get("payload") or "") == str(finding.get("payload") or "") and finding.get("payload"):
            entry = _hit_to_evidence_entry(hit, finding)
            if entry:
                entries.append(entry)
    payloads: set = set()
    response_sigs: set = set()
    evidence_sigs: set = set()
    oracles: set = set()
    for e in entries:
        p = str(e.get("payload") or "")
        if p:
            payloads.add(p)
        req = e.get("request") or {}
        resp = e.get("response") or {}
        body = str(resp.get("body") or resp.get("body_snippet") or "")
        body_hash = hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()[:16] if body else ""
        sig = (
            str(req.get("url") or ""),
            str(req.get("body") or "")[:100],
            resp.get("status"),
            body_hash or resp.get("length"),
        )
        response_sigs.add(sig)
        evidence_sigs.add((p, sig))
        oracle_name = str(e.get("oracle") or e.get("source") or e.get("purpose") or "")
        if oracle_name and oracle_name not in ("finding",):
            oracles.add(oracle_name.lower())
    for occ in finding.get("occurrences") or []:
        if isinstance(occ, dict) and occ.get("payload"):
            payloads.add(str(occ.get("payload")))
    dcorr = finding.get("data") if isinstance(finding.get("data"), dict) else {}
    for oracle in dcorr.get("oracles") or finding.get("oracles") or []:
        if isinstance(oracle, dict):
            name = str(oracle.get("name") or oracle.get("type") or oracle.get("source") or "")
            if name and oracle.get("confirmed", True):
                oracles.add(name.lower())
                if oracle.get("payload"):
                    payloads.add(str(oracle.get("payload")))
        elif oracle:
            oracles.add(str(oracle).lower())
    distinct = max(len(payloads), len(response_sigs), len(evidence_sigs))
    signals = []
    signals.extend(dcorr.get("signals") or finding.get("signals") or [])
    for e in entries:
        if isinstance(e.get("signals"), (list, tuple)):
            signals.extend(e.get("signals") or [])
    strong = any(
        any(hint in str(s).lower() for hint in STRONG_SIGNAL_HINTS) for s in signals
    )
    return {
        "corroborated": distinct >= 2,
        "independent_count": distinct,
        "distinct_payloads": sorted(payloads)[:8],
        "distinct_responses": len(response_sigs),
        "distinct_oracles": sorted(oracles)[:8],
        "oracle_corroborated": len(oracles) >= 2,
        "strong_deterministic_signal": bool(strong),
        "evidence_entries": len(entries),
    }


def oracle_corroboration(
    finding: Dict[str, Any],
    oracle_observations: Optional[Iterable[Any]] = None,
) -> Dict[str, Any]:
    """Independent oracle corroboration based on explicit oracle observations.

    ``oracle_observations`` may contain strings/dicts like
    ``{"name": "time", "confirmed": True, "payload": "..."}``.  At least two
    distinct confirmed oracles corroborate the finding.
    """
    oracles: Dict[str, Dict[str, Any]] = {}
    sources: List[Any] = []
    if isinstance(finding, dict):
        data = finding.get("data") if isinstance(finding.get("data"), dict) else {}
        sources.extend(data.get("oracles") or finding.get("oracles") or [])
        corr = finding.get("corroboration")
        if isinstance(corr, dict):
            for name in corr.get("distinct_oracles") or []:
                sources.append({"name": name, "confirmed": True})
    if oracle_observations:
        sources.extend(oracle_observations)
    for obs in sources:
        if isinstance(obs, dict):
            name = str(obs.get("name") or obs.get("type") or obs.get("oracle") or obs.get("source") or "").strip().lower()
            if not name or obs.get("confirmed") is False or obs.get("observed") is False:
                continue
            oracles.setdefault(name, copy.deepcopy(obs))
        elif obs:
            name = str(obs).strip().lower()
            if name:
                oracles.setdefault(name, {"name": name, "confirmed": True})
    return {
        "corroborated": len(oracles) >= 2,
        "oracle_corroborated": len(oracles) >= 2,
        "independent_oracles": sorted(oracles.keys()),
        "independent_count": len(oracles),
    }


def _classify_confidence(
    *,
    supported: bool,
    confirmed: bool,
    tier: str,
    deterministic: bool,
    strong: bool,
    independent_count: int,
) -> str:
    if not supported or not confirmed or tier in ("lead", "needs_revalidation", "rejected"):
        return "lead"
    if tier in ("confirmed", "corroborated") or strong or independent_count >= 2:
        return "confirmed"
    if deterministic and tier in CONFIRMED_PROMOTION_TIERS:
        return "confirmed"
    return "likely"


def classify_confidence_level(value: Any) -> str:
    """Return explicit confidence level (``lead`` / ``likely`` / ``confirmed``)."""
    if isinstance(value, str):
        lvl = value.strip().lower()
        if lvl in CONFIDENCE_LEVELS:
            return lvl
        if lvl in ("corroborated",):
            return "confirmed"
        if lvl in ("observed",):
            return "likely"
        return "lead"
    if not isinstance(value, Mapping):
        return "lead"
    explicit = str(value.get("confidence_level") or "").strip().lower()
    if explicit in CONFIDENCE_LEVELS:
        return explicit
    if "supported" in value or "promotion_tier" in value:
        tier = str(value.get("promotion_tier") or "lead").lower()
        supported = bool(value.get("supported", tier not in ("lead", "needs_revalidation", "rejected")))
        confirmed = bool(value.get("confirmed", tier in CONFIRMED_PROMOTION_TIERS))
        corr = value.get("corroboration") if isinstance(value.get("corroboration"), dict) else {}
        strong = bool(corr.get("strong_deterministic_signal"))
        independent = int(value.get("independent_count", corr.get("independent_count") or 0) or 0)
        if not supported or not confirmed:
            return "lead"
        if tier in ("confirmed", "corroborated") or strong or independent >= 2:
            return "confirmed"
        if bool(value.get("deterministic")):
            return "confirmed"
        if tier == "observed":
            return "likely"
        return "likely"
    # Finding-like mapping: evaluate if it has evidence, else use fields.
    if value.get("promotion_tier") or value.get("verified") is not None:
        tier = str(value.get("promotion_tier") or ("confirmed" if value.get("verified") else "lead")).lower()
        if tier in ("lead", "needs_revalidation", "rejected") or not value.get("verified", tier in CONFIRMED_PROMOTION_TIERS):
            return "lead"
        if tier in ("confirmed", "corroborated"):
            return "confirmed"
        return "likely"
    ev = evaluate_evidence(dict(value))
    return str(ev.get("confidence_level") or "lead")


def confidence_level(value: Any) -> str:
    """Alias for :func:`classify_confidence_level`."""
    return classify_confidence_level(value)


def evaluate_evidence(
    finding: Dict[str, Any],
    *,
    observed_hit: Optional[Dict[str, Any]] = None,
    observed_hits: Optional[Iterable[Dict[str, Any]]] = None,
    baseline: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Deterministic evidence evaluation: unsupported evidence is never confirmed."""
    f = finding if isinstance(finding, dict) else {}
    entries = finding_bound_evidence(f)
    rejected_observed_hit = False
    if observed_hit is not None:
        hit_entry = _hit_to_evidence_entry(observed_hit, f)
        if hit_entry:
            entries.append(hit_entry)
        else:
            rejected_observed_hit = True
    elif observed_hits is not None:
        matched = _match_observed_hit(f, observed_hits)
        if matched:
            hit_entry = _hit_to_evidence_entry(matched, f)
            if hit_entry:
                entries.append(hit_entry)
    reasons: List[str] = []
    try:
        base_conf = float(f.get("confidence", 0.5))
    except Exception:
        base_conf = 0.5
    if not entries:
        result = {
            "supported": False,
            "confirmed": False,
            "promotion_tier": "lead",
            "confidence_level": "lead",
            "reasons": (
                ["baseline_or_weak_observed_hit_rejected"]
                if rejected_observed_hit
                else ["missing_bound_request_response_evidence"]
            ),
            "evidence_count": 0,
            "independent_count": 0,
            "confidence": min(0.5, base_conf),
            "deterministic": bool(f.get("deterministic")),
        }
        return result
    if f.get("baseline_drift") or (isinstance(baseline, dict) and baseline.get("drift")):
        reasons.append("baseline_drift_requires_revalidation")
        drift = True
    else:
        drift = False
    corr = independent_corroboration(f, observed_hits=observed_hits)
    try:
        oc = oracle_corroboration(f)
        if oc.get("oracle_corroborated"):
            corr["oracle_corroborated"] = True
            corr["independent_oracles"] = list(oc.get("independent_oracles") or [])
            corr["strong_deterministic_signal"] = True
    except Exception:
        pass
    if observed_hit is not None and _observed_hit_acceptable(observed_hit, f):
        corr["evidence_entries"] = max(1, int(corr.get("evidence_entries") or 0))
        hit_signals = list(observed_hit.get("signals") or [])
        if observed_hit.get("reflected"):
            hit_signals.append("reflected")
        if any(
            any(hint in str(s).lower() for hint in STRONG_SIGNAL_HINTS) for s in hit_signals
        ):
            corr["strong_deterministic_signal"] = True
    deterministic = bool(f.get("deterministic"))
    strong = bool(corr.get("strong_deterministic_signal"))
    if drift:
        tier = "needs_revalidation"
        confirmed = False
        reasons.append("baseline_drift")
        confidence = min(base_conf, 0.45)
    else:
        if strong:
            tier = "confirmed"
        elif corr.get("independent_count", 0) >= 2:
            tier = "confirmed" if (deterministic or base_conf >= 0.75 or strong) else "corroborated"
        elif deterministic:
            tier = "observed"
        else:
            tier = "observed"
        confirmed = tier in CONFIRMED_PROMOTION_TIERS
        if not confirmed:
            reasons.append("insufficient_support")
        confidence = base_conf
        if deterministic:
            confidence += 0.08
        if corr.get("corroborated"):
            confidence += 0.07
        if not confirmed:
            confidence = min(confidence, 0.49)
        confidence = round(max(0.0, min(0.99, confidence)), 3)
    if corr.get("independent_count", 0) >= 2:
        reasons.append("independent_corroboration")
    if len(entries) > 1:
        reasons.append("multiple_evidence_entries")
    level = _classify_confidence(
        supported=True,
        confirmed=confirmed,
        tier=tier,
        deterministic=deterministic,
        strong=strong,
        independent_count=int(corr.get("independent_count") or 0),
    )
    return {
        "supported": True,
        "confirmed": confirmed,
        "promotion_tier": tier,
        "confidence_level": level,
        "reasons": reasons,
        "evidence_count": len(entries),
        "independent_count": int(corr.get("independent_count") or 0),
        "corroboration": corr,
        "confidence": confidence,
        "deterministic": deterministic,
    }


def assign_promotion_tier(
    finding: Dict[str, Any],
    evaluation: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Apply confidence + promotion tier from deterministic evidence evaluation."""
    out = copy.deepcopy(finding) if isinstance(finding, dict) else {}
    ev = evaluation if isinstance(evaluation, dict) else evaluate_evidence(out)
    tier = ev.get("promotion_tier") or "lead"
    out["promotion_tier"] = tier
    out["promotion_tier_rank"] = PROMOTION_TIERS.index(tier) if tier in PROMOTION_TIERS else 0
    out["confidence"] = ev.get("confidence", out.get("confidence", 0.5))
    level = ev.get("confidence_level")
    if not level:
        level = _classify_confidence(
            supported=bool(ev.get("supported")),
            confirmed=bool(ev.get("confirmed")),
            tier=str(tier),
            deterministic=bool(ev.get("deterministic", out.get("deterministic"))),
            strong=bool((ev.get("corroboration") or {}).get("strong_deterministic_signal"))
            if isinstance(ev.get("corroboration"), dict)
            else False,
            independent_count=int(ev.get("independent_count") or 0),
        )
    out["confidence_level"] = level
    out["confidence_level_rank"] = CONFIDENCE_LEVEL_RANK.get(level, 0)
    out["evidence_evaluation"] = {
        "supported": bool(ev.get("supported")),
        "confirmed": bool(ev.get("confirmed")),
        "promotion_tier": tier,
        "confidence_level": level,
        "reasons": list(ev.get("reasons") or []),
        "evidence_count": int(ev.get("evidence_count") or 0),
        "independent_count": int(ev.get("independent_count") or 0),
    }
    if ev.get("confirmed"):
        out["verified"] = True
    elif out.get("promotion_tier") in ("lead", "needs_revalidation"):
        out["verified"] = False
        if not out.get("lead_reason"):
            out["lead_reason"] = "; ".join(ev.get("reasons") or ["unsupported_evidence"])[:160]
    if isinstance(ev.get("corroboration"), dict):
        out["corroboration"] = ev["corroboration"]
    out.setdefault("root_cause_key", root_cause_key(out))
    return out


def baseline_drift_check(
    saved_baseline: Optional[Dict[str, Any]],
    current_baseline: Optional[Dict[str, Any]],
    *,
    length_tolerance: float = 0.25,
) -> Dict[str, Any]:
    """Deterministic baseline-drift comparison between two baseline samples."""
    saved = saved_baseline if isinstance(saved_baseline, dict) else {}
    cur = current_baseline if isinstance(current_baseline, dict) else {}
    if not saved or not cur:
        return {"drift": False, "reasons": [], "saved": saved, "current": cur}
    reasons: List[str] = []
    s_status, c_status = saved.get("status"), cur.get("status")
    if s_status is not None and c_status is not None and s_status != c_status:
        reasons.append("status_changed")
    s_norm, c_norm = str(saved.get("norm_hash") or ""), str(cur.get("norm_hash") or "")
    if s_norm and c_norm and s_norm != c_norm:
        reasons.append("norm_hash_changed")
    s_shape, c_shape = str(saved.get("shape_signature") or ""), str(cur.get("shape_signature") or "")
    if s_shape and c_shape and s_shape != c_shape:
        reasons.append("shape_signature_changed")
    s_len, c_len = saved.get("length"), cur.get("length")
    if s_len is not None and c_len is not None:
        try:
            s_i, c_i = int(s_len), int(c_len)
            threshold = max(48.0, abs(s_i) * float(length_tolerance))
            if abs(c_i - s_i) > threshold and not (s_norm and c_norm and s_norm == c_norm):
                reasons.append(f"length_shift:{s_i}->{c_i}")
        except Exception:
            pass
    return {
        "drift": bool(reasons),
        "reasons": reasons,
        "saved": {k: saved.get(k) for k in ("status", "length", "norm_hash", "shape_signature") if k in saved},
        "current": {k: cur.get(k) for k in ("status", "length", "norm_hash", "shape_signature") if k in cur},
        "length_tolerance": length_tolerance,
    }


class BaselineTracker:
    """Keeps an initial baseline and reports drift on later baseline snapshots."""

    def __init__(
        self, baseline: Optional[Dict[str, Any]] = None, *, length_tolerance: float = 0.25
    ) -> None:
        self.initial = copy.deepcopy(baseline) if isinstance(baseline, dict) else {}
        self.current = copy.deepcopy(self.initial)
        self.length_tolerance = length_tolerance
        self.history: List[Dict[str, Any]] = []

    def update(self, baseline: Optional[Dict[str, Any]], *, now: Any = None) -> Dict[str, Any]:
        current = baseline if isinstance(baseline, dict) else {}
        drift = baseline_drift_check(
            self.current or self.initial, current, length_tolerance=self.length_tolerance
        )
        self.history.append({"at": _utc_iso_now(now), "drift": drift})
        self.current = copy.deepcopy(current)
        return drift


def enforce_baseline_drift_protection(
    findings: List[Dict[str, Any]],
    leads: List[Dict[str, Any]],
    previous_baseline: Optional[Dict[str, Any]],
    current_baseline: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Demote findings to leads when the baseline drifted (needs revalidation)."""
    drift = baseline_drift_check(previous_baseline, current_baseline)
    demoted: List[Dict[str, Any]] = []
    if drift.get("drift"):
        kept: List[Dict[str, Any]] = []
        for f in findings or []:
            if not isinstance(f, dict):
                continue
            item = copy.deepcopy(f)
            item["baseline_drift"] = True
            item["baseline_drift_reasons"] = list(drift.get("reasons") or [])
            item["promotion_tier"] = "needs_revalidation"
            item["promotion_tier_rank"] = PROMOTION_TIERS.index("needs_revalidation")
            item["confidence_level"] = "lead"
            item["confidence_level_rank"] = CONFIDENCE_LEVEL_RANK["lead"]
            item["verified"] = False
            item.setdefault(
                "lead_reason", "baseline_drift: " + ",".join(drift.get("reasons") or [])
            )
            record_reproduction(
                item,
                "baseline_drift",
                note="baseline drifted; finding demoted for revalidation",
            )
            leads.append(item)
            demoted.append(item)
        findings[:] = kept
    return {"drift": drift, "demoted_count": len(demoted), "demoted": demoted}


def reproduction_history(finding: Dict[str, Any]) -> List[Dict[str, Any]]:
    if not isinstance(finding, dict):
        return []
    hist = finding.get("reproduction_history")
    return list(hist) if isinstance(hist, list) else []


def record_reproduction(
    finding: Dict[str, Any],
    outcome: str,
    *,
    status: Any = None,
    note: str = "",
    evidence: Optional[Any] = None,
    confidence: Optional[float] = None,
    now: Any = None,
) -> Dict[str, Any]:
    """Append a bounded reproduction-history record to a finding."""
    if not isinstance(finding, dict):
        return {}
    norm_outcome = str(outcome or "unknown").strip().lower().replace("-", "_").replace(" ", "_")
    entry: Dict[str, Any] = {
        "at": _utc_iso_now(now),
        "outcome": norm_outcome,
        "status": status,
        "note": str(note or "")[:240],
    }
    if confidence is not None:
        try:
            entry["confidence"] = round(float(confidence), 3)
        except Exception:
            pass
    if evidence is not None:
        try:
            entry["evidence_hash"] = hashlib.sha256(
                json.dumps(evidence, sort_keys=True, default=str).encode("utf-8", "replace")
            ).hexdigest()[:16]
        except Exception:
            entry["evidence_hash"] = ""
    hist = list(finding.get("reproduction_history") or [])
    hist.append(entry)
    finding["reproduction_history"] = hist[-20:]
    finding["reproduction_count"] = len(finding["reproduction_history"])
    finding["last_reproduction"] = entry
    if norm_outcome in POSITIVE_OUTCOMES:
        finding["last_reproduced_at"] = entry["at"]
        finding["reproduction_status"] = "reproduced"
    elif norm_outcome in NEGATIVE_OUTCOMES:
        finding["last_failed_reproduction_at"] = entry["at"]
        finding["reproduction_status"] = "not_reproduced"
    return entry


def root_cause_key(finding: Dict[str, Any]) -> str:
    """Deterministic root-cause identity for root-cause-aware dedupe.

    Prefers an explicit ``root_cause_id``/``root_cause``; otherwise groups by
    vulnerability family + parameter + location so the same verified root cause
    across five endpoints is reported once with five ``affected_endpoints``.
    """
    if not isinstance(finding, dict):
        return ""
    fam = finding_family(finding)
    explicit = str(finding.get("root_cause_id") or finding.get("root_cause") or "").strip().lower()
    if explicit:
        return f"{fam}|root:{re.sub(r'[^a-z0-9_.:/-]+', '-', explicit)[:120]}"
    data = finding.get("data") if isinstance(finding.get("data"), dict) else {}
    param = str(data.get("param") or finding.get("param") or "")
    if not param:
        payload = str(finding.get("payload") or "")
        m = re.search(r"[?&]([A-Za-z_][A-Za-z0-9_.-]{0,39})=", payload)
        if m:
            param = m.group(1)
    location = str(data.get("location") or finding.get("location") or "").strip().lower()
    parts = [fam]
    # Access-control/resource findings remain keyed by normalized endpoint so
    # /api/items/1 and /api/items/2 stay separate; injection-class findings
    # group by parameter+location across endpoints and list affected endpoints.
    if fam in ("access-control", "directory-listing", "sensitive-data"):
        ep = _finding_endpoint_key(finding)
        if ep:
            ep = re.sub(r"/\d+(?=/|$|\?)", "/{id}", ep)
            ep = re.sub(r"/[0-9a-f]{8}-[0-9a-f-]{27,}(?=/|$|\?)", "/{id}", ep, flags=re.I)
            parts.append((ep.split("?", 1)[0].rstrip("/") or "/").lower())
    if param:
        parts.append(param.lower())
    if location:
        parts.append(location)
    if len(parts) == 1:
        ep = _finding_endpoint_key(finding)
        if ep:
            ep = re.sub(r"/\d+(?=/|$|\?)", "/{id}", ep)
            ep = re.sub(r"/[0-9a-f]{8}-[0-9a-f-]{27,}(?=/|$|\?)", "/{id}", ep, flags=re.I)
            parts.append((ep.split("?", 1)[0].rstrip("/") or "/").lower())
    return "|".join(parts)


def _same_root_cause(old: Dict[str, Any], new: Dict[str, Any]) -> bool:
    fam = finding_family(new)
    if finding_family(old) != fam:
        return False
    old_explicit = str(old.get("root_cause_id") or old.get("root_cause") or "").strip().lower()
    new_explicit = str(new.get("root_cause_id") or new.get("root_cause") or "").strip().lower()
    if old_explicit or new_explicit:
        if not (old_explicit and new_explicit):
            return False
        return old_explicit == new_explicit
    old_key = str(old.get("root_cause_key") or root_cause_key(old))
    new_key = str(new.get("root_cause_key") or root_cause_key(new))
    if old_key and new_key and old_key != new_key:
        # Legacy keys that still contain an endpoint: compare only family/param/location.
        old_parts = old_key.split("|")
        new_parts = new_key.split("|")
        if len(old_parts) >= 2 and len(new_parts) >= 2 and old_parts[0] != new_parts[0]:
            return False
        if old_parts[:3] != new_parts[:3]:
            return False
    if fam in ("access-control", "directory-listing", "sensitive-data"):
        old_ep = _finding_endpoint_key(old)
        new_ep = _finding_endpoint_key(new)
        if old_ep and new_ep and old_ep != new_ep:
            return False
    return True


def merge_findings(existing: List[Dict[str, Any]], new_raw: Iterable[Any]) -> List[Dict[str, Any]]:
    """Root-cause-aware merge/dedupe preserving occurrences and history."""

    def exact_key(f: Dict[str, Any]) -> Tuple[str, str, str, str, str]:
        return (
            str(f.get("title") or "").lower(),
            str(f.get("payload") or ""),
            str(f.get("category") or "").lower(),
            str(f.get("identity") or ""),
            str(f.get("evidence") or "")[:240],
        )

    seen = {exact_key(f) for f in existing}
    for raw in new_raw:
        f = normalize_finding(raw)
        if not f:
            continue
        if not f.get("root_cause_key"):
            f["root_cause_key"] = root_cause_key(f)
        key = exact_key(f)
        if key in seen:
            for old in existing:
                if exact_key(old) == key:
                    hist = list(old.get("reproduction_history") or [])
                    hist.extend(list(f.get("reproduction_history") or []))
                    if hist:
                        old["reproduction_history"] = hist[-20:]
                        old["reproduction_count"] = len(old["reproduction_history"])
                    new_occ = _occurrence_entry(f)
                    occs = list(old.get("occurrences") or [_occurrence_entry(old)])
                    if not any(
                        o.get("payload") == new_occ["payload"]
                        and o.get("evidence") == new_occ["evidence"]
                        and o.get("identity") == new_occ["identity"]
                        for o in occs
                    ):
                        occs.append(new_occ)
                        old["occurrences"] = occs[:25]
                    break
            continue
        target_idx = None
        for i, old in enumerate(existing):
            if _same_root_cause(old, f):
                target_idx = i
                break
        if target_idx is None:
            f["occurrences"] = [_occurrence_entry(f)]
            seen.add(key)
            existing.append(f)
            continue
        old = existing[target_idx]
        old_occs = list(old.get("occurrences") or [_occurrence_entry(old)])
        new_occ = _occurrence_entry(f)
        if not any(
            o.get("payload") == new_occ["payload"]
            and o.get("evidence") == new_occ["evidence"]
            and o.get("identity") == new_occ["identity"]
            for o in old_occs
        ):
            old_occs.append(new_occ)
        old_occs = old_occs[:25]

        def rank(item: Dict[str, Any]) -> Tuple[int, float, int]:
            return (
                SEVERITY_ORDER.get(item.get("severity"), 9),
                -float(item.get("confidence", 0.5)),
                0 if item.get("deterministic") else 1,
            )

        chosen = f if rank(f) < rank(old) else old
        if chosen is f and old.get("deterministic") and not chosen.get("deterministic"):
            chosen["deterministic"] = True
        if chosen is old and f.get("oast_evidence") and not old.get("oast_evidence"):
            chosen["oast_evidence"] = f["oast_evidence"]
        if chosen is f and old.get("oast_evidence") and not chosen.get("oast_evidence"):
            chosen["oast_evidence"] = old["oast_evidence"]
        refs: List[str] = []
        for r in (old.get("owasp_refs") or []) + (f.get("owasp_refs") or []):
            if r not in refs:
                refs.append(r)
        chosen["owasp_refs"] = refs[:8]
        chosen["occurrences"] = old_occs
        affected: List[str] = []
        seen_eps: set = set()
        for src in (old, f):
            for ep in (src.get("affected_endpoints") or []) + _affected_endpoints(src):
                label = str(ep or "").strip()
                key = _endpoint_label_key(label)
                if label and key not in seen_eps:
                    seen_eps.add(key)
                    affected.append(label[:300])
        if affected:
            chosen["affected_endpoints"] = affected[:50]
        chosen.setdefault("root_cause_key", root_cause_key(chosen))
        merged_hist = list(old.get("reproduction_history") or []) + list(
            f.get("reproduction_history") or []
        )
        if merged_hist:
            chosen["reproduction_history"] = merged_hist[-20:]
            chosen["reproduction_count"] = len(chosen["reproduction_history"])
        if f.get("corroboration") and not chosen.get("corroboration"):
            chosen["corroboration"] = f["corroboration"]
        if f.get("confidence_level") and not chosen.get("confidence_level"):
            chosen["confidence_level"] = f["confidence_level"]
        if old.get("confidence_level") == "confirmed" and chosen.get("confidence_level") != "confirmed":
            chosen["confidence_level"] = "confirmed"
        existing[target_idx] = chosen
        seen.add(key)
    existing.sort(
        key=lambda f: (
            SEVERITY_ORDER.get(f.get("severity"), 9),
            -float(f.get("confidence", 0.5)),
            0 if f.get("deterministic") else 1,
        )
    )
    for f in existing:
        if not f.get("occurrences"):
            f["occurrences"] = [_occurrence_entry(f)]
        affected = list(f.get("affected_endpoints") or [])
        seen_eps = {_endpoint_label_key(x) for x in affected}
        for occ in f.get("occurrences") or []:
            label = str((occ or {}).get("endpoint") or "").strip()
            key = _endpoint_label_key(label)
            if label and key not in seen_eps:
                seen_eps.add(key)
                affected.append(label[:300])
        if affected:
            f["affected_endpoints"] = affected[:50]
    return existing


def apply_evidence_intelligence(
    findings: List[Dict[str, Any]],
    leads: Optional[List[Dict[str, Any]]] = None,
    *,
    observed_hits: Optional[Iterable[Dict[str, Any]]] = None,
    baseline: Optional[Dict[str, Any]] = None,
    baseline_current: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Evaluate all findings deterministically; demote unsupported to leads."""
    lead_list = leads if isinstance(leads, list) else []
    hits = list(observed_hits or [])
    drift = None
    if baseline is not None and baseline_current is not None:
        drift = baseline_drift_check(baseline, baseline_current)
    confirmed: List[Dict[str, Any]] = []
    decisions: List[Dict[str, Any]] = []
    for raw in findings or []:
        if not isinstance(raw, dict):
            continue
        f = copy.deepcopy(raw)
        matched = _match_observed_hit(f, hits)
        ev = evaluate_evidence(f, observed_hit=matched, baseline=drift)
        tiered = assign_promotion_tier(f, ev)
        tiered.setdefault("root_cause_key", root_cause_key(tiered))
        if ev.get("confirmed"):
            if not reproduction_history(tiered):
                record_reproduction(
                    tiered,
                    "confirmed"
                    if ev.get("promotion_tier") in ("confirmed", "corroborated")
                    else "reproduced",
                    status=(matched or {}).get("status"),
                    note=f"evidence tier={ev.get('promotion_tier')}",
                    evidence=(matched or {}).get("signals"),
                )
            confirmed.append(tiered)
        else:
            lead_item = tiered
            lead_item["promotion_tier"] = ev.get("promotion_tier") or "lead"
            lead_item["confidence_level"] = ev.get("confidence_level") or "lead"
            lead_item["confidence_level_rank"] = CONFIDENCE_LEVEL_RANK.get(
                lead_item["confidence_level"], 0
            )
            if not lead_item.get("lead_reason"):
                lead_item["lead_reason"] = "; ".join(
                    ev.get("reasons") or ["unsupported_evidence"]
                )[:160]
            lead_list.append(lead_item)
        decisions.append(
            {
                "title": str(f.get("title") or "")[:120],
                "category": f.get("category"),
                "supported": bool(ev.get("supported")),
                "confirmed": bool(ev.get("confirmed")),
                "promotion_tier": ev.get("promotion_tier"),
                "confidence_level": ev.get("confidence_level"),
                "reasons": list(ev.get("reasons") or []),
            }
        )
    result: Dict[str, Any] = {
        "confirmed": confirmed,
        "leads": lead_list,
        "decisions": decisions,
        "confirmed_count": len(confirmed),
        "lead_count": len(lead_list),
        "baseline_drift": drift,
    }
    if drift and drift.get("drift"):
        enforce_baseline_drift_protection(confirmed, lead_list, baseline, baseline_current)
        result["confirmed"] = confirmed
        result["leads"] = lead_list
        result["confirmed_count"] = len(confirmed)
        result["lead_count"] = len(lead_list)
        result["demoted_by_baseline_drift"] = True
    return result


# ---------------------------------------------------------------------------
# Outcome feedback, retest feedback and historical precision
# ---------------------------------------------------------------------------
def _norm_outcome(outcome: Any) -> str:
    return str(outcome or "unknown").strip().lower().replace("-", "_").replace(" ", "_")


def _precision_bucket(records: Iterable[Mapping[str, Any]]) -> Dict[str, Any]:
    confirmed = 0
    false_positive = 0
    for rec in records or []:
        if not isinstance(rec, Mapping):
            continue
        outcome = _norm_outcome(rec.get("outcome"))
        if outcome in CONFIRMED_OUTCOMES:
            confirmed += 1
        elif outcome in FALSE_POSITIVE_OUTCOMES:
            false_positive += 1
    denom = confirmed + false_positive
    precision = round(confirmed / denom, 4) if denom else 0.0
    return {
        "confirmed": confirmed,
        "false_positive": false_positive,
        "denominator": denom,
        "precision": precision,
    }


def compute_precision(records: Iterable[Mapping[str, Any]]) -> Dict[str, Any]:
    """Historical precision summary: precision = confirmed/(confirmed+false_positive)."""
    recs = [r for r in (records or []) if isinstance(r, Mapping)]
    overall = _precision_bucket(recs)
    by_category: Dict[str, Dict[str, Any]] = {}
    by_technique: Dict[str, Dict[str, Any]] = {}
    by_confidence_level: Dict[str, Dict[str, Any]] = {}
    buckets = {
        "category": by_category,
        "technique": by_technique,
        "confidence_level": by_confidence_level,
    }
    for rec in recs:
        for field, dest in buckets.items():
            key = str(rec.get(field) or "").strip().lower()
            if not key:
                continue
            entry = dest.setdefault(
                key, {"confirmed": 0, "false_positive": 0, "denominator": 0, "precision": 0.0}
            )
            outcome = _norm_outcome(rec.get("outcome"))
            if outcome in CONFIRMED_OUTCOMES:
                entry["confirmed"] += 1
            elif outcome in FALSE_POSITIVE_OUTCOMES:
                entry["false_positive"] += 1
    for dest in buckets.values():
        for entry in dest.values():
            denom = entry["confirmed"] + entry["false_positive"]
            entry["denominator"] = denom
            entry["precision"] = round(entry["confirmed"] / denom, 4) if denom else 0.0
    return {
        "total_outcomes": len(recs),
        **overall,
        "precision_available": overall["denominator"] > 0,
        "by_category": by_category,
        "by_technique": by_technique,
        "by_confidence_level": by_confidence_level,
    }


def precision_summary(source: Any) -> Dict[str, Any]:
    """Precision summary accepting a store, dict payload, or iterable of records."""
    if hasattr(source, "records"):
        return compute_precision(getattr(source, "records") or [])
    if isinstance(source, Mapping):
        records = source.get("records")
        if isinstance(records, list):
            return compute_precision(records)
        return compute_precision([])
    try:
        return compute_precision(list(source or []))
    except Exception:
        return compute_precision([])


class OutcomeFeedbackStore:
    """Persistent outcome feedback that adjusts future candidate prioritization."""

    def __init__(self, path: Optional[str] = None) -> None:
        self.path = path
        self.records: List[Dict[str, Any]] = []
        if path and os.path.exists(path):
            self.load()

    @staticmethod
    def _norm_outcome(outcome: Any) -> str:
        return _norm_outcome(outcome)

    def record(
        self,
        *,
        category: str = "",
        endpoint: str = "",
        param: str = "",
        technique: str = "",
        outcome: str = "unknown",
        weight: float = 1.0,
        note: str = "",
        confidence_level: str = "",
        source: str = "",
        details: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        entry: Dict[str, Any] = {
            "at": _utc_iso_now(),
            "category": str(category or "").lower()[:80],
            "endpoint": str(endpoint or "")[:240],
            "param": str(param or "")[:120],
            "technique": str(technique or "")[:120],
            "outcome": self._norm_outcome(outcome),
            "weight": round(float(weight or 1.0), 3),
            "note": str(note or "")[:200],
        }
        if confidence_level:
            entry["confidence_level"] = str(confidence_level).strip().lower()[:20]
        if source:
            entry["source"] = str(source)[:80]
        if details:
            entry["details"] = copy.deepcopy(dict(details))
        self.records.append(entry)
        if len(self.records) > 1000:
            self.records = self.records[-1000:]
        self.save()
        return entry

    def record_finding(
        self,
        finding: Dict[str, Any],
        outcome: str = "confirmed",
        weight: float = 1.0,
        *,
        note: str = "",
    ) -> Dict[str, Any]:
        if not isinstance(finding, dict):
            return {}
        ep = _finding_endpoint_key(finding)
        data = finding.get("data") if isinstance(finding.get("data"), dict) else {}
        return self.record(
            category=str(finding.get("category") or ""),
            endpoint=ep,
            param=str(data.get("param") or finding.get("param") or ""),
            technique=str(finding.get("technique") or ""),
            outcome=outcome,
            weight=weight,
            note=note,
            confidence_level=str(finding.get("confidence_level") or ""),
            source="finding",
        )

    def record_retest(
        self,
        finding: Dict[str, Any],
        retest_result: Mapping[str, Any],
        *,
        weight: float = 1.0,
        note: str = "",
    ) -> Dict[str, Any]:
        result = retest_result if isinstance(retest_result, Mapping) else {}
        outcome = _normalize_retest_outcome(result)
        f = finding if isinstance(finding, dict) else {}
        data = f.get("data") if isinstance(f.get("data"), dict) else {}
        entry = self.record(
            category=str(f.get("category") or ""),
            endpoint=_finding_endpoint_key(f),
            param=str(data.get("param") or f.get("param") or ""),
            technique=str(f.get("technique") or "cheap_anomaly_retest"),
            outcome=outcome,
            weight=weight,
            note=note or f"retest attempts={result.get('attempts', 0)} reproduced={result.get('reproduced', False)}",
            confidence_level=str(f.get("confidence_level") or ""),
            source="retest",
            details={
                "reproduced": bool(result.get("reproduced")),
                "attempts": int(result.get("attempts") or 0),
                "baseline_drift": bool(result.get("baseline_drift")),
                "reasons": list(result.get("reasons") or []),
            },
        )
        _attach_retest_to_finding(f, result, outcome, note=note or "cheap retest feedback")
        return entry

    def _stats(self) -> Dict[str, Dict[str, Any]]:
        stats: Dict[str, Dict[str, Any]] = {}
        for rec in self.records:
            outcome = rec.get("outcome") or ""
            weight = float(rec.get("weight") or 1.0)
            if outcome in POSITIVE_OUTCOMES:
                delta = 1.0 * weight
            elif outcome in NEGATIVE_OUTCOMES:
                delta = -1.0 * weight
            else:
                delta = 0.0
            keys = []
            if rec.get("category"):
                keys.append("cat:" + rec["category"])
            if rec.get("param"):
                keys.append("param:" + rec["param"].lower())
            if rec.get("endpoint"):
                keys.append("ep:" + rec["endpoint"].lower())
            if rec.get("technique"):
                keys.append("tech:" + rec["technique"].lower())
            exemplar = str(rec.get("technique") or rec.get("category") or rec.get("param") or "")
            for key in keys:
                item = stats.setdefault(
                    key, {"positive": 0.0, "negative": 0.0, "score": 0.0, "count": 0}
                )
                if delta > 0:
                    item["positive"] += delta
                elif delta < 0:
                    item["negative"] += abs(delta)
                item["score"] += delta
                item["count"] += 1
            if exemplar:
                ex_key = "ex:" + exemplar.lower() + ":" + outcome
                item = stats.setdefault(
                    ex_key, {"positive": 0.0, "negative": 0.0, "score": 0.0, "count": 0}
                )
                if delta > 0:
                    item["positive"] += delta
                elif delta < 0:
                    item["negative"] += abs(delta)
                item["score"] += delta
                item["count"] += 1
        return {
            k: {
                **v,
                "score": round(v["score"], 3),
                "success_rate": round(
                    v["positive"] / (v["positive"] + v["negative"]), 3
                )
                if (v["positive"] + v["negative"])
                else 0.5,
            }
            for k, v in stats.items()
        }

    def summary(self, limit: int = 20) -> Dict[str, Any]:
        stats = self._stats()
        precision = compute_precision(self.records)
        return {
            "total": len(self.records),
            "positive": sum(1 for r in self.records if r.get("outcome") in POSITIVE_OUTCOMES),
            "negative": sum(1 for r in self.records if r.get("outcome") in NEGATIVE_OUTCOMES),
            "confirmed": precision["confirmed"],
            "false_positive": precision["false_positive"],
            "precision": precision["precision"],
            "precision_summary": precision,
            "stats": dict(list(stats.items())[:60]),
            "recent": self.records[-max(1, int(limit or 20)):],
        }

    def precision_summary(self) -> Dict[str, Any]:
        return compute_precision(self.records)

    def priority_adjustment(self, candidate: Dict[str, Any]) -> float:
        if not isinstance(candidate, dict):
            return 0.0
        stats = self._stats()
        adj = 0.0
        cat = str(candidate.get("category") or "").lower()
        if cat and f"cat:{cat}" in stats:
            adj += 3.0 * max(-1.5, min(1.5, stats[f"cat:{cat}"]["score"]))
        param = str(candidate.get("param") or candidate.get("parameter") or "").lower()
        if param and f"param:{param}" in stats:
            adj += 2.0 * max(-1.5, min(1.5, stats[f"param:{param}"]["score"]))
        for key in ("endpoint", "url", "path", "target"):
            val = str(candidate.get(key) or "").lower()
            if val and f"ep:{val}" in stats:
                adj += 1.5 * max(-1.5, min(1.5, stats[f"ep:{val}"]["score"]))
                break
        tech = str(candidate.get("technique") or "").lower()
        if tech and f"tech:{tech}" in stats:
            adj += 1.0 * max(-1.0, min(1.0, stats[f"tech:{tech}"]["score"]))
        return round(max(-8.0, min(8.0, adj)), 3)

    def prioritize(self, candidates: Iterable[Any]) -> List[Any]:
        items = list(candidates or [])
        indexed = []
        for idx, cand in enumerate(items):
            try:
                base = (
                    float(
                        (cand or {}).get("priority") or (cand or {}).get("risk_score") or 5
                    )
                    if isinstance(cand, dict)
                    else 5.0
                )
            except Exception:
                base = 5.0
            adj = self.priority_adjustment(cand) if isinstance(cand, dict) else 0.0
            indexed.append((-(base + adj), idx, cand))
        indexed.sort(key=lambda x: (x[0], x[1]))
        return [x[2] for x in indexed]

    def context_summary(self, limit: int = 8) -> Dict[str, Any]:
        s = self.summary(limit=limit)
        return {
            "total_outcomes": s["total"],
            "positive": s["positive"],
            "negative": s["negative"],
            "precision": s["precision"],
            "recent": s["recent"][:limit],
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": 1,
            "kind": "zipia_outcome_ledger",
            "records": list(self.records),
        }

    def save(self) -> None:
        if not self.path:
            return
        try:
            _atomic_write(self.path, self.to_dict())
        except Exception:
            pass

    def load(self) -> None:
        if not self.path or not os.path.exists(self.path):
            return
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict) and isinstance(data.get("records"), list):
                self.records = list(data.get("records") or [])
            elif isinstance(data, list):
                self.records = list(data)
        except Exception:
            return


# ---------------------------------------------------------------------------
# Cheap anomaly retesting (bounded, injectable request function)
# ---------------------------------------------------------------------------
def _response_baseline(resp: Any) -> Dict[str, Any]:
    """Normalize a response mapping / response-like object into baseline fields."""
    if resp is None:
        return {"status": 0, "length": 0, "body": "", "norm_hash": "", "shape_signature": ""}
    if hasattr(resp, "status_code") and not isinstance(resp, Mapping):
        status = getattr(resp, "status_code", 0)
        try:
            body = getattr(resp, "text", "") or ""
        except Exception:
            body = ""
        if not body:
            try:
                content = getattr(resp, "content", b"") or b""
                body = content.decode("utf-8", "replace") if isinstance(content, bytes) else str(content)
            except Exception:
                body = ""
        headers = getattr(resp, "headers", {}) or {}
    elif isinstance(resp, Mapping):
        status = resp.get("status", resp.get("status_code", 0))
        body = str(
            resp.get("body")
            or resp.get("body_snippet")
            or resp.get("text")
            or resp.get("snippet")
            or ""
        )
        headers = resp.get("headers") or {}
    else:
        status = 0
        body = str(resp)
        headers = {}
    try:
        status_i = int(status or 0)
    except Exception:
        status_i = 0
    length = resp.get("length") if isinstance(resp, Mapping) else None
    if length is None:
        length = len(body.encode("utf-8", "replace")) if body else 0
    norm_hash = ""
    if isinstance(resp, Mapping) and resp.get("norm_hash"):
        norm_hash = str(resp.get("norm_hash"))
    elif body:
        normalized = re.sub(r"\s+", " ", body).strip()
        norm_hash = hashlib.sha256(normalized.encode("utf-8", "replace")).hexdigest()[:16]
    shape_signature = ""
    if isinstance(resp, Mapping) and resp.get("shape_signature"):
        shape_signature = str(resp.get("shape_signature"))
    else:
        ctype = ""
        if isinstance(headers, Mapping):
            for k, v in headers.items():
                if str(k).lower() == "content-type":
                    ctype = str(v).split(";", 1)[0].strip().lower()
                    break
        if ctype:
            shape_signature = f"{ctype}:{status_i}"
    return {
        "status": status_i,
        "length": int(length or 0) if str(length or "").strip() != "" else 0,
        "body": body,
        "norm_hash": norm_hash,
        "shape_signature": shape_signature,
    }


def _invoke_request_fn(
    request_fn: Callable[..., Any], req: Dict[str, Any], timeout: float
) -> Any:
    payload = dict(req)
    payload["timeout"] = timeout
    try:
        sig = inspect.signature(request_fn)
    except Exception:
        sig = None
    if sig is not None:
        positional = [
            p
            for p in sig.parameters.values()
            if p.kind
            in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        names = [p.name for p in positional]
        has_var_kw = any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
        )
        if len(positional) == 0 and has_var_kw:
            return request_fn(**payload)
        if len(positional) <= 1:
            if names and names[0] in ("method", "m", "verb") and not has_var_kw:
                return request_fn(payload["method"], url=payload.get("url"), headers=payload.get("headers") or {}, body=payload.get("body"), timeout=timeout)
            return request_fn(payload)
        # Multiple positional parameters -> conventional (method, url, ...) call.
        kwargs: Dict[str, Any] = {}
        for name in ("headers", "body", "timeout", "data"):
            if name in sig.parameters:
                if name == "data":
                    kwargs[name] = payload.get("body")
                elif name == "timeout":
                    kwargs[name] = timeout
                else:
                    kwargs[name] = payload.get(name)
        return request_fn(payload["method"], payload.get("url") or "", **kwargs)
    return request_fn(payload)


def _default_request_fn(req: Dict[str, Any]) -> Dict[str, Any]:
    """Minimal stdlib HTTP request implementation (lazy, never used in tests)."""
    import urllib.error
    import urllib.request

    method = str(req.get("method") or "GET").upper()
    url = str(req.get("url") or "")
    headers = dict(req.get("headers") or {})
    body = req.get("body")
    data = None
    if body is not None:
        data = body.encode("utf-8", "replace") if isinstance(body, str) else body
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    timeout = float(req.get("timeout") or 5.0)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            raw = resp.read()
            text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
            return {
                "status": getattr(resp, "status", 0) or getattr(resp, "code", 0),
                "body": text,
                "headers": dict(getattr(resp, "headers", {}) or {}),
            }
    except urllib.error.HTTPError as exc:
        try:
            text = exc.read().decode("utf-8", "replace")
        except Exception:
            text = ""
        return {"status": getattr(exc, "code", 0), "body": text, "headers": dict(getattr(exc, "headers", {}) or {})}
    except Exception as exc:
        return {"status": 0, "error": str(exc), "body": ""}


def retest_anomaly(
    finding: Dict[str, Any],
    request_fn: Optional[Callable[..., Any]] = None,
    *,
    attempts: int = 2,
    timeout: float = 5.0,
    method: Optional[str] = None,
    url: Optional[str] = None,
    headers: Optional[Mapping[str, str]] = None,
    body: Any = None,
    baseline: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Cheap bounded anomaly retest using bound request/response evidence.

    ``request_fn`` is injectable: it may accept a single request dict
    (``{"method","url","headers","body","timeout"}``) or the conventional
    ``(method, url, headers=..., body=..., timeout=...)`` arguments.  It should
    return a mapping/object with ``status``/``status_code`` and
    ``body``/``text``.  No live network call happens unless ``request_fn`` is
    omitted (then a stdlib urllib fallback is used).
    """
    f = finding if isinstance(finding, dict) else {}
    try:
        bounded = max(1, min(MAX_RETEST_ATTEMPTS, int(attempts or 1)))
    except Exception:
        bounded = 2
    entries = finding_bound_evidence(f)
    if not entries:
        return {
            "attempted": False,
            "attempts": 0,
            "max_attempts": bounded,
            "reproduced": False,
            "consistent": False,
            "baseline_drift": False,
            "drift_reasons": [],
            "outcome": "no_evidence",
            "confidence_level": "lead",
            "reasons": ["missing_bound_request_evidence"],
            "responses": [],
            "evidence_count": 0,
        }
    bound = entries[0]
    req_raw = bound.get("request") if isinstance(bound.get("request"), dict) else {}
    method_final = str(method or req_raw.get("method") or "GET").upper()
    url_final = str(url or req_raw.get("url") or req_raw.get("path") or "")
    headers_final: Dict[str, Any] = {}
    if isinstance(req_raw.get("headers"), Mapping):
        headers_final.update(dict(req_raw.get("headers") or {}))
    if headers:
        headers_final.update(dict(headers))
    body_final = body if body is not None else req_raw.get("body")
    if not url_final:
        return {
            "attempted": False,
            "attempts": 0,
            "max_attempts": bounded,
            "reproduced": False,
            "consistent": False,
            "baseline_drift": False,
            "drift_reasons": [],
            "outcome": "no_evidence",
            "confidence_level": "lead",
            "reasons": ["missing_request_url"],
            "responses": [],
            "evidence_count": len(entries),
        }
    base_fields = (
        _response_baseline(dict(baseline))
        if isinstance(baseline, Mapping)
        else _response_baseline(bound.get("response"))
    )
    req = {
        "method": method_final,
        "url": url_final,
        "headers": headers_final,
        "body": body_final,
        "timeout": float(timeout or 5.0),
    }
    fn = request_fn or _default_request_fn
    responses: List[Dict[str, Any]] = []
    drift_reasons: List[str] = []
    matched = 0
    error_count = 0
    drift_any = False
    for i in range(1, bounded + 1):
        try:
            raw_resp = _invoke_request_fn(fn, req, float(timeout or 5.0))
            fields = _response_baseline(raw_resp)
            if isinstance(raw_resp, Mapping) and str(raw_resp.get("error") or "").strip():
                error_count += 1
                responses.append(
                    {
                        "attempt": i,
                        "error": str(raw_resp.get("error"))[:240],
                        "status": 0,
                        "length": 0,
                        "drift": {"drift": False, "reasons": []},
                    }
                )
                continue
            drift = baseline_drift_check(base_fields, fields)
            if drift.get("drift"):
                drift_any = True
                for r in drift.get("reasons") or []:
                    if r not in drift_reasons:
                        drift_reasons.append(r)
            else:
                matched += 1
            responses.append(
                {
                    "attempt": i,
                    "status": fields.get("status"),
                    "length": fields.get("length"),
                    "norm_hash": fields.get("norm_hash"),
                    "body_snippet": str(fields.get("body") or "")[:240],
                    "drift": {"drift": bool(drift.get("drift")), "reasons": list(drift.get("reasons") or [])},
                }
            )
        except Exception as exc:
            error_count += 1
            responses.append(
                {
                    "attempt": i,
                    "error": str(exc)[:240],
                    "status": 0,
                    "length": 0,
                    "drift": {"drift": False, "reasons": []},
                }
            )
    attempted = len(responses)
    reasons: List[str] = []
    if error_count:
        reasons.append("request_errors")
    if drift_any:
        reasons.append("baseline_drift")
    if matched == attempted and attempted > 0 and error_count == 0 and not drift_any:
        reproduced = True
        consistent = True
        outcome = "confirmed"
        level = "confirmed"
        reasons.append("retest_consistent")
    elif drift_any and matched == 0:
        reproduced = False
        consistent = False
        outcome = "baseline_drift"
        level = "lead"
    elif drift_any:
        reproduced = False
        consistent = False
        outcome = "inconsistent"
        level = "lead"
    elif error_count == attempted:
        reproduced = False
        consistent = False
        outcome = "error"
        level = "lead"
    else:
        reproduced = False
        consistent = False
        outcome = "not_reproduced"
        level = "lead"
    result = {
        "attempted": True,
        "attempts": attempted,
        "max_attempts": bounded,
        "request": {
            "method": method_final,
            "url": url_final,
            "headers": headers_final,
            "body": body_final,
        },
        "baseline": {
            k: base_fields.get(k) for k in ("status", "length", "norm_hash", "shape_signature")
        },
        "responses": responses,
        "reproduced": reproduced,
        "consistent": consistent,
        "baseline_drift": drift_any,
        "drift_reasons": drift_reasons,
        "matched_attempts": matched,
        "outcome": outcome,
        "confidence_level": level,
        "reasons": reasons,
        "evidence_count": len(entries),
    }
    return result


# Friendly alias used in architecture docs.
cheap_anomaly_retest = retest_anomaly


def _normalize_retest_outcome(result: Mapping[str, Any]) -> str:
    outcome = _norm_outcome(result.get("outcome")) if isinstance(result, Mapping) else ""
    if outcome and outcome not in ("unknown",):
        if outcome == "not_reproduced":
            return "not_reproducible"
        return outcome
    if isinstance(result, Mapping) and result.get("reproduced"):
        return "confirmed"
    return "not_reproducible"


def _attach_retest_to_finding(
    finding: Dict[str, Any],
    result: Mapping[str, Any],
    outcome: str,
    *,
    note: str = "",
    now: Any = None,
) -> Optional[Dict[str, Any]]:
    if not isinstance(finding, dict):
        return None
    entry = record_reproduction(
        finding,
        outcome,
        status=(result.get("responses") or [{}])[0].get("status")
        if isinstance(result.get("responses"), list) and result.get("responses")
        else None,
        note=note or f"retest outcome={outcome}",
        evidence={
            "attempts": result.get("attempts"),
            "reproduced": result.get("reproduced"),
            "drift_reasons": result.get("drift_reasons"),
        },
        now=now,
    )
    feedback = finding.get("retest_feedback")
    if not isinstance(feedback, list):
        feedback = []
    feedback.append(
        {
            "at": entry.get("at"),
            "outcome": outcome,
            "reproduced": bool(result.get("reproduced")),
            "attempts": int(result.get("attempts") or 0),
            "baseline_drift": bool(result.get("baseline_drift")),
            "reasons": list(result.get("reasons") or []),
        }
    )
    finding["retest_feedback"] = feedback[-10:]
    finding["last_retest"] = copy.deepcopy(feedback[-1])
    return entry


def record_retest_feedback(
    target: Any,
    finding: Dict[str, Any],
    retest_result: Mapping[str, Any],
    *,
    weight: float = 1.0,
    note: str = "",
) -> Dict[str, Any]:
    """Record retest feedback into a store/path/list and the finding itself.

    ``target`` may be an :class:`OutcomeFeedbackStore`, a file path, a list to
    append to, or a mapping payload with a ``records`` list.  Returns the
    recorded outcome entry.
    """
    result = retest_result if isinstance(retest_result, Mapping) else {}
    f = finding if isinstance(finding, dict) else {}
    outcome = _normalize_retest_outcome(result)
    if isinstance(target, OutcomeFeedbackStore):
        return target.record_retest(f, result, weight=weight, note=note)

    data = f.get("data") if isinstance(f.get("data"), dict) else {}
    entry: Dict[str, Any] = {
        "at": _utc_iso_now(),
        "category": str(f.get("category") or "").lower()[:80],
        "endpoint": _finding_endpoint_key(f)[:240],
        "param": str(data.get("param") or f.get("param") or "")[:120],
        "technique": str(f.get("technique") or "cheap_anomaly_retest")[:120],
        "outcome": outcome,
        "weight": round(float(weight or 1.0), 3),
        "note": str(
            note
            or f"retest attempts={result.get('attempts', 0)} reproduced={result.get('reproduced', False)}"
        )[:200],
        "confidence_level": str(f.get("confidence_level") or "")[:20],
        "source": "retest",
        "details": {
            "reproduced": bool(result.get("reproduced")),
            "attempts": int(result.get("attempts") or 0),
            "baseline_drift": bool(result.get("baseline_drift")),
            "reasons": list(result.get("reasons") or []),
        },
    }
    if hasattr(target, "record") and callable(getattr(target, "record")):
        recorded = target.record(
            category=entry["category"],
            endpoint=entry["endpoint"],
            param=entry["param"],
            technique=entry["technique"],
            outcome=outcome,
            weight=weight,
            note=entry["note"],
            confidence_level=entry["confidence_level"],
            source="retest",
            details=entry["details"],
        )
        _attach_retest_to_finding(f, result, outcome, note=note or "cheap retest feedback")
        return recorded if isinstance(recorded, dict) else entry
    if isinstance(target, str) and target:
        store = OutcomeFeedbackStore(target)
        recorded = store.record(
            category=entry["category"],
            endpoint=entry["endpoint"],
            param=entry["param"],
            technique=entry["technique"],
            outcome=outcome,
            weight=weight,
            note=entry["note"],
            confidence_level=entry["confidence_level"],
            source="retest",
            details=entry["details"],
        )
        _attach_retest_to_finding(f, result, outcome, note=note or "cheap retest feedback")
        return recorded
    if isinstance(target, list):
        target.append(entry)
        if len(target) > 1000:
            del target[: len(target) - 1000]
    elif isinstance(target, dict):
        records = target.get("records")
        if not isinstance(records, list):
            records = []
            target["records"] = records
        records.append(entry)
    _attach_retest_to_finding(f, result, outcome, note=note or "cheap retest feedback")
    return entry


__all__ = [
    "SEVERITY_ORDER",
    "PROMOTION_TIERS",
    "CONFIRMED_PROMOTION_TIERS",
    "CONFIDENCE_LEVELS",
    "CONFIDENCE_LEVEL_RANK",
    "POSITIVE_OUTCOMES",
    "NEGATIVE_OUTCOMES",
    "CONFIRMED_OUTCOMES",
    "FALSE_POSITIVE_OUTCOMES",
    "MAX_RETEST_ATTEMPTS",
    "redact_sensitive_text",
    "derive_owasp_refs",
    "finding_family",
    "normalize_finding",
    "finding_bound_evidence",
    "independent_corroboration",
    "oracle_corroboration",
    "evaluate_evidence",
    "classify_confidence_level",
    "confidence_level",
    "assign_promotion_tier",
    "baseline_drift_check",
    "BaselineTracker",
    "enforce_baseline_drift_protection",
    "reproduction_history",
    "record_reproduction",
    "root_cause_key",
    "merge_findings",
    "apply_evidence_intelligence",
    "compute_precision",
    "precision_summary",
    "OutcomeFeedbackStore",
    "retest_anomaly",
    "cheap_anomaly_retest",
    "record_retest_feedback",
]
